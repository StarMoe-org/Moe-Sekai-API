//! Request coalescing (single-flight) and the response cache behind the
//! cached read endpoints.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::error::AppError;

/// Outcome shared between the callers of one coalesced call: the upstream
/// status and the serialized JSON body.
pub type SharedResponse = Result<(u16, Arc<str>), AppError>;

type CoalescedCell = Arc<tokio::sync::OnceCell<SharedResponse>>;

/// Concurrent callers with the same key share one in-flight execution.
#[derive(Default)]
pub struct RequestCoalescer {
    inflight: Mutex<HashMap<String, CoalescedCell>>,
}

struct InflightGuard<'a> {
    coalescer: &'a RequestCoalescer,
    key: &'a str,
    cell: CoalescedCell,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.coalescer.inflight.lock();
        if inflight
            .get(self.key)
            .is_some_and(|cell| Arc::ptr_eq(cell, &self.cell))
        {
            inflight.remove(self.key);
        }
    }
}

impl RequestCoalescer {
    /// Run `fetch` once for all concurrent callers of `key` and hand every one
    /// of them a clone of its outcome, failures included, so a struggling
    /// upstream sees one attempt per window instead of one per queued caller.
    /// Returns `(outcome, was_leader)`.
    pub async fn coalesce<F, Fut>(&self, key: &str, fetch: F) -> (SharedResponse, bool)
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = SharedResponse>,
    {
        let (cell, is_leader) = {
            let mut inflight = self.inflight.lock();
            match inflight.get(key) {
                Some(cell) => (cell.clone(), false),
                None => {
                    let cell: CoalescedCell = Arc::new(tokio::sync::OnceCell::new());
                    inflight.insert(key.to_string(), cell.clone());
                    (cell, true)
                }
            }
        };
        // Cleanup is tied to the leader's lifetime: if the leader is cancelled
        // mid-fetch the slot is still removed, so a follower that takes over
        // the OnceCell cannot leave a result there forever.
        let _guard = is_leader.then(|| InflightGuard {
            coalescer: self,
            key,
            cell: cell.clone(),
        });
        let outcome = cell.get_or_init(|| async { fetch().await }).await.clone();
        (outcome, is_leader)
    }

    #[cfg(test)]
    fn inflight_len(&self) -> usize {
        self.inflight.lock().len()
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Redis entries are `<fresh_until_ms>|<expires_at_ms>|<json>`: the key's TTL
/// covers the freshness window plus the stale window, the embedded deadlines
/// split them (and let an L1 copy expire with the Redis key).
fn encode_entry(fresh_until_ms: u64, expires_at_ms: u64, json: &str) -> String {
    let mut entry = String::with_capacity(json.len() + 42);
    entry.push_str(&fresh_until_ms.to_string());
    entry.push('|');
    entry.push_str(&expires_at_ms.to_string());
    entry.push('|');
    entry.push_str(json);
    entry
}

fn decode_entry(entry: &str) -> Option<(u64, u64, &str)> {
    let (fresh_until, rest) = entry.split_once('|')?;
    let (expires_at, json) = rest.split_once('|')?;
    Some((fresh_until.parse().ok()?, expires_at.parse().ok()?, json))
}

#[derive(Clone)]
pub struct CachedEntry {
    pub fresh_until_ms: u64,
    pub expires_at_ms: u64,
    pub json: Arc<str>,
}

/// In-process cache bounded by the total size of the cached bodies.
struct LocalCache {
    entries: HashMap<String, CachedEntry>,
    bytes: usize,
    max_bytes: usize,
}

impl LocalCache {
    fn get(&self, key: &str, now: u64) -> Option<CachedEntry> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires_at_ms > now)
            .cloned()
    }

    fn insert(&mut self, key: &str, entry: CachedEntry, now: u64) {
        let size = entry.json.len() + key.len();
        // One body may not take more than a quarter of the budget.
        if size > self.max_bytes / 4 {
            self.remove(key);
            return;
        }
        self.remove(key);
        if self.bytes + size > self.max_bytes {
            self.entries.retain(|_, e| e.expires_at_ms > now);
            self.bytes = self
                .entries
                .iter()
                .map(|(k, e)| k.len() + e.json.len())
                .sum();
        }
        if self.bytes + size > self.max_bytes {
            // Still full of live entries: drop those closest to expiry.
            let mut by_expiry: Vec<(u64, String)> = self
                .entries
                .iter()
                .map(|(k, e)| (e.expires_at_ms, k.clone()))
                .collect();
            by_expiry.sort_unstable();
            for (_, k) in by_expiry {
                if self.bytes + size <= self.max_bytes {
                    break;
                }
                self.remove(&k);
            }
        }
        self.bytes += size;
        self.entries.insert(key.to_string(), entry);
    }

    fn remove(&mut self, key: &str) {
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= key.len() + old.json.len();
        }
    }
}

/// Response cache: an in-process map (always) in front of Redis (optional,
/// for several API processes sharing one cache). The in-process tier answers
/// a hit without a network round trip or a copy of the body.
pub struct ResponseCache {
    redis: Option<redis::aio::ConnectionManager>,
    local: Mutex<LocalCache>,
}

pub const DEFAULT_MAX_MEMORY_BYTES: usize = 32 * 1024 * 1024;

impl ResponseCache {
    pub fn new(redis: Option<redis::aio::ConnectionManager>, max_memory_bytes: usize) -> Self {
        Self {
            redis,
            local: Mutex::new(LocalCache {
                entries: HashMap::new(),
                bytes: 0,
                max_bytes: max_memory_bytes,
            }),
        }
    }

    pub fn backend(&self) -> &'static str {
        if self.redis.is_some() {
            "memory+redis"
        } else {
            "memory"
        }
    }

    pub async fn get(&self, key: &str) -> Option<CachedEntry> {
        let now = now_ms();
        if let Some(entry) = self.local.lock().get(key, now) {
            return Some(entry);
        }
        let redis = self.redis.as_ref()?;
        let mut conn = redis.clone();
        let raw: Option<String> = redis::AsyncCommands::get(&mut conn, key)
            .await
            .ok()
            .flatten();
        let raw = raw?;
        let (fresh_until_ms, expires_at_ms, json) = decode_entry(&raw)?;
        if expires_at_ms <= now {
            return None;
        }
        let entry = CachedEntry {
            fresh_until_ms,
            expires_at_ms,
            json: Arc::from(json),
        };
        self.local.lock().insert(key, entry.clone(), now);
        Some(entry)
    }

    pub async fn set(&self, key: &str, json: &Arc<str>, ttl_secs: f64, max_stale_secs: f64) {
        let now = now_ms();
        let entry = CachedEntry {
            fresh_until_ms: now + (ttl_secs * 1000.0) as u64,
            expires_at_ms: now + ((ttl_secs + max_stale_secs) * 1000.0) as u64,
            json: json.clone(),
        };
        if let Some(redis) = &self.redis {
            let mut conn = redis.clone();
            // Redis only needs second granularity for eviction; the embedded
            // deadlines decide freshness. Round up so a sub-second window is
            // still stored.
            let expiry_secs = ((ttl_secs + max_stale_secs).ceil() as u64).max(1);
            let _: Result<(), redis::RedisError> = redis::AsyncCommands::set_ex(
                &mut conn,
                key,
                encode_entry(entry.fresh_until_ms, entry.expires_at_ms, json),
                expiry_secs,
            )
            .await;
        }
        self.local.lock().insert(key, entry, now);
    }

    #[cfg(test)]
    fn local_len(&self) -> usize {
        self.local.lock().entries.len()
    }

    #[cfg(test)]
    fn local_bytes(&self) -> usize {
        self.local.lock().bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn coalesces_concurrent_callers_to_one_fetch() {
        let coalescer = Arc::new(RequestCoalescer::default());
        let calls = Arc::new(AtomicU32::new(0));
        let mut handles = Vec::new();
        for _ in 0..32 {
            let c = coalescer.clone();
            let calls = calls.clone();
            handles.push(tokio::spawn(async move {
                c.coalesce("k", || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok((200u16, Arc::from("{\"ok\":true}")))
                })
                .await
            }));
        }
        let mut leaders = 0;
        for h in handles {
            let (outcome, leader) = h.await.unwrap();
            let (status, json) = outcome.unwrap();
            assert_eq!(status, 200);
            assert_eq!(&*json, "{\"ok\":true}");
            leaders += usize::from(leader);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(leaders, 1);
        assert_eq!(coalescer.inflight_len(), 0);
    }

    #[tokio::test]
    async fn failures_are_shared_and_not_kept() {
        let coalescer = RequestCoalescer::default();
        let (outcome, leader) = coalescer
            .coalesce("k", || async { Err(AppError::UnderMaintenance) })
            .await;
        assert!(leader);
        assert!(matches!(outcome, Err(AppError::UnderMaintenance)));
        let (outcome, leader) = coalescer
            .coalesce("k", || async { Ok((200, Arc::from("x"))) })
            .await;
        assert!(leader, "a finished window is not a cache");
        assert!(outcome.is_ok());
    }

    #[tokio::test]
    async fn cancelled_leader_does_not_leave_a_permanent_result() {
        let coalescer = Arc::new(RequestCoalescer::default());
        let started = Arc::new(tokio::sync::Notify::new());
        let leader = {
            let coalescer = coalescer.clone();
            let started = started.clone();
            tokio::spawn(async move {
                coalescer
                    .coalesce("k", || async move {
                        started.notify_one();
                        std::future::pending::<()>().await;
                        Ok((200, Arc::from("never")))
                    })
                    .await
            })
        };
        started.notified().await;
        leader.abort();
        let _ = leader.await;
        assert_eq!(coalescer.inflight_len(), 0);
        let (outcome, is_leader) = coalescer
            .coalesce("k", || async { Ok((200, Arc::from("fresh"))) })
            .await;
        assert!(is_leader);
        assert_eq!(&*outcome.unwrap().1, "fresh");
    }

    #[test]
    fn entry_roundtrip_and_garbage() {
        let encoded = encode_entry(123, 456, "{\"a\":\"b|c\"}");
        assert_eq!(decode_entry(&encoded), Some((123, 456, "{\"a\":\"b|c\"}")));
        assert_eq!(decode_entry("nope"), None);
        assert_eq!(decode_entry("1|{}"), None);
        assert_eq!(decode_entry("x|1|{}"), None);
    }

    #[tokio::test]
    async fn memory_cache_serves_until_expiry() {
        let cache = ResponseCache::new(None, DEFAULT_MAX_MEMORY_BYTES);
        assert_eq!(cache.backend(), "memory");
        let json: Arc<str> = Arc::from("{}");
        cache.set("a", &json, 0.05, 0.05).await;
        let hit = cache.get("a").await.unwrap();
        assert!(hit.fresh_until_ms > now_ms());
        assert!(Arc::ptr_eq(&hit.json, &json), "a hit shares the body");
        tokio::time::sleep(Duration::from_millis(70)).await;
        let stale = cache.get("a").await.unwrap();
        assert!(
            stale.fresh_until_ms <= now_ms(),
            "past freshness, still stale-servable"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(cache.get("a").await.is_none());
    }

    #[tokio::test]
    async fn memory_cache_is_bounded_by_bytes() {
        let cache = ResponseCache::new(None, 1000);
        let body: Arc<str> = Arc::from("x".repeat(100));
        for i in 0..50 {
            cache.set(&format!("k{i:02}"), &body, 60.0, 0.0).await;
        }
        assert!(cache.local_bytes() <= 1000);
        assert_eq!(
            cache.local_bytes(),
            cache.local_len() * (100 + 3),
            "byte accounting matches the entries"
        );
        assert!(cache.get("k49").await.is_some(), "newest entry kept");
        // Re-setting a key replaces it without leaking its old size.
        cache
            .set("k49", &Arc::from("y".repeat(10)), 60.0, 0.0)
            .await;
        assert_eq!(cache.local_bytes(), (cache.local_len() - 1) * 103 + 13);
        // A body over a quarter of the budget is not kept at all.
        cache
            .set("big", &Arc::from("z".repeat(300)), 60.0, 0.0)
            .await;
        assert!(cache.get("big").await.is_none());
    }
}

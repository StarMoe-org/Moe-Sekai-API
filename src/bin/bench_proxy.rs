//! Benchmarks for the game-API proxy path.
//!
//! `bench_proxy stages [iterations]`
//!     Offline CPU profile of the per-response work (AES decrypt + msgpack
//!     decode to JSON, then JSON serialization) on synthetic ranking and
//!     profile payloads. No network, accounts or services needed.
//!
//! `bench_proxy e2e <server-bin> [out.json]`
//!     Starts an in-process mock game server (encrypted msgpack responses with
//!     a simulated network latency), writes a throwaway config/accounts/sqlite
//!     database, spawns the API server binary against it and load-tests the
//!     public endpoints. Needs a Redis on 127.0.0.1:$BENCH_REDIS_PORT (6390),
//!     which is flushed before the run.
//!
//! Env knobs: BENCH_DURATION_SECS (10), BENCH_CONCURRENCY (64),
//! BENCH_UPSTREAM_LATENCY_MS (50), BENCH_ACCOUNTS (4), BENCH_REDIS_PORT (6390),
//! BENCH_EXTRA_CONFIG (YAML appended to the generated server config).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::Body,
    extract::{Path as AxPath, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, put},
    Router,
};
use moe_sekai_api::crypto::SekaiCryptor;
use parking_lot::Mutex;
use serde_json::{json, Value};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const KEY_HEX: &str = "00112233445566778899aabbccddeeff";
const IV_HEX: &str = "ffeeddccbbaa99887766554433221100";
const JWT_SECRET: &str = "bench-secret";

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------
// Synthetic payloads shaped like the real responses (same key names / nesting)
// ---------------------------------------------------------------------------

fn ranking_payload() -> Value {
    let rankings: Vec<Value> = (0..100)
        .map(|i| {
            json!({
                "rank": i + 1,
                "score": 98_765_432i64 - i * 13_579,
                "userId": 7_000_000_000_000_000i64 + i * 7919,
                "name": format!("プレイヤー{}号", i),
                "isOwn": false,
                "userCard": {
                    "cardId": 100 + i, "level": 60, "masterRank": 5,
                    "specialTrainingStatus": "done", "defaultImage": "special_training"
                },
                "userProfile": {
                    "userId": 7_000_000_000_000_000i64 + i * 7919,
                    "word": "よろしくお願いします！今日もがんばります。",
                    "honorId1": 1001 + i, "honorLevel1": 3,
                    "honorId2": 2002, "honorLevel2": 1,
                    "honorId3": 3003, "honorLevel3": 2,
                    "twitterId": "", "profileImageType": "leader",
                    "userVirtualLiveTopId": 0
                },
                "userProfileHonors": [
                    {"seq": 1, "profileHonorType": "normal", "honorId": 1001 + i, "honorLevel": 3,
                     "bondsHonorViewType": "none", "bondsHonorWordId": 0},
                    {"seq": 2, "profileHonorType": "bonds", "honorId": 4004, "honorLevel": 2,
                     "bondsHonorViewType": "normal", "bondsHonorWordId": 1234},
                    {"seq": 3, "profileHonorType": "normal", "honorId": 3003, "honorLevel": 2,
                     "bondsHonorViewType": "none", "bondsHonorWordId": 0}
                ],
                "userCheerfulCarnival": {"cheerfulCarnivalTeamId": 11, "teamChangeCount": 0, "registerAt": 1_765_000_000_000i64},
                "userMusicDifficultyClearCount": [
                    {"musicDifficultyType": "easy", "liveClear": 300, "fullCombo": 280, "allPerfect": 200},
                    {"musicDifficultyType": "normal", "liveClear": 300, "fullCombo": 270, "allPerfect": 180},
                    {"musicDifficultyType": "hard", "liveClear": 300, "fullCombo": 250, "allPerfect": 150},
                    {"musicDifficultyType": "expert", "liveClear": 290, "fullCombo": 200, "allPerfect": 90},
                    {"musicDifficultyType": "master", "liveClear": 250, "fullCombo": 120, "allPerfect": 30}
                ],
                "scoreRatio": 0.987_654_321
            })
        })
        .collect();
    json!({"isEventChallengeLive": false, "rankings": rankings,
           "userRankingStatus": "normal", "eventId": 150})
}

fn profile_payload() -> Value {
    let cards: Vec<Value> = (0..900)
        .map(|i| {
            json!({
                "cardId": i + 1, "level": 50 + i % 11, "exp": i * 37, "totalExp": i * 911,
                "skillLevel": 1 + i % 4, "skillExp": 0, "totalSkillExp": i * 5,
                "masterRank": i % 6, "specialTrainingStatus": if i % 2 == 0 { "done" } else { "not_doing" },
                "defaultImage": "original", "duplicateCount": i % 3,
                "createdAt": 1_700_000_000_000i64 + i * 1000,
                "episodes": [
                    {"cardEpisodeId": i * 2, "scenarioStatus": "already_read", "isNotSkipped": false},
                    {"cardEpisodeId": i * 2 + 1, "scenarioStatus": "unreleased", "isNotSkipped": true}
                ]
            })
        })
        .collect();
    let musics: Vec<Value> = (0..450)
        .map(|i| {
            let statuses: Vec<Value> = ["easy", "normal", "hard", "expert", "master"]
                .iter()
                .map(|d| {
                    json!({
                        "musicDifficulty": d, "musicDifficultyStatus": "available",
                        "userMusicResults": [{"playType": "multi", "playResult": "full_combo",
                                              "highScore": 1_200_000 + i, "fullComboFlg": true,
                                              "fullPerfectFlg": i % 3 == 0, "mvpCount": i % 9,
                                              "superStarCount": i % 4}]
                    })
                })
                .collect();
            json!({"musicId": i + 1, "userMusicDifficultyStatuses": statuses})
        })
        .collect();
    let characters: Vec<Value> = (1..=26)
        .map(|i| json!({"characterId": i, "characterRank": 40 + i, "totalExp": i * 100_000}))
        .collect();
    json!({
        "user": {"userId": 7_123_456_789_012_345i64, "name": "ベンチマーク", "deck": 1, "rank": 360},
        "userProfile": {"word": "ベンチ用プロフィール", "honorId1": 1, "honorId2": 2, "honorId3": 3},
        "userCards": cards, "userMusics": musics, "userCharacters": characters,
        "totalPower": {"totalPower": 345_678, "basicCardTotalPower": 300_000, "areaItemBonus": 30_000}
    })
}

fn small_payload() -> Value {
    json!({"serverDate": 1_765_000_000_000i64, "timezone": "Asia/Tokyo",
           "profile": "production", "maintenanceStatus": "maintenance_out",
           "appVersions": [{"systemProfile": "production", "appVersion": "7.1.1",
                            "multiPlayVersion": "miku", "assetVersion": "7.1.0.110",
                            "appVersionStatus": "available"}]})
}

// ---------------------------------------------------------------------------
// stages
// ---------------------------------------------------------------------------

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn time_stage<F: FnMut()>(iterations: usize, mut f: F) -> Value {
    for _ in 0..(iterations / 10).max(3) {
        f();
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    json!({
        "mean_us": (mean * 10.0).round() / 10.0,
        "p50_us": (percentile(&samples, 0.5) * 10.0).round() / 10.0,
        "p99_us": (percentile(&samples, 0.99) * 10.0).round() / 10.0,
    })
}

fn run_stages(iterations: usize) -> Value {
    let cryptor = SekaiCryptor::from_hex(KEY_HEX, IV_HEX).unwrap();
    let mut out = serde_json::Map::new();
    for (name, payload) in [
        ("ranking_top100", ranking_payload()),
        ("profile", profile_payload()),
    ] {
        let encrypted = cryptor.pack(&payload).unwrap();
        let decoded = cryptor.unpack_value(&encrypted).unwrap();
        let serialized = sonic_rs::to_string(&decoded).unwrap();
        let decode = time_stage(iterations, || {
            std::hint::black_box(
                cryptor
                    .unpack_value(std::hint::black_box(&encrypted))
                    .unwrap(),
            );
        });
        let serialize = time_stage(iterations, || {
            std::hint::black_box(sonic_rs::to_string(std::hint::black_box(&decoded)).unwrap());
        });
        let total = time_stage(iterations, || {
            let v = cryptor
                .unpack_value(std::hint::black_box(&encrypted))
                .unwrap();
            std::hint::black_box(sonic_rs::to_string(&v).unwrap());
        });
        out.insert(
            name.to_string(),
            json!({
                "ciphertext_bytes": encrypted.len(),
                "json_bytes": serialized.len(),
                "decrypt_decode": decode,
                "serialize": serialize,
                "total": total,
            }),
        );
    }
    Value::Object(out)
}

// ---------------------------------------------------------------------------
// mock game server
// ---------------------------------------------------------------------------

struct Mock {
    cryptor: SekaiCryptor,
    latency: Duration,
    ranking: Vec<u8>,
    profile: Vec<u8>,
    small: Vec<u8>,
    counts: Mutex<BTreeMap<String, u64>>,
    logins: AtomicU64,
}

impl Mock {
    fn count(&self, key: &str) {
        *self.counts.lock().entry(key.to_string()).or_default() += 1;
    }
}

fn octet(bytes: Vec<u8>, token: Option<String>) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream");
    if let Some(t) = token {
        builder = builder.header("x-session-token", t);
    }
    builder.body(Body::from(bytes)).unwrap()
}

fn check_token(headers: &HeaderMap) -> bool {
    headers
        .get("x-session-token")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with("tok-"))
        .unwrap_or(false)
}

fn forbidden() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("content-type", "application/octet-stream")
        .body(Body::empty())
        .unwrap()
}

async fn mock_login(State(m): State<Arc<Mock>>, AxPath(uid): AxPath<String>) -> Response {
    tokio::time::sleep(m.latency).await;
    let n = m.logins.fetch_add(1, Ordering::SeqCst);
    m.count("login");
    let token = format!("tok-{}-{}", uid, n);
    let body = m
        .cryptor
        .pack(&json!({
            "sessionToken": token, "dataVersion": "7.1.0.110", "assetVersion": "7.1.0.110",
            "assetHash": "bench", "suiteMasterSplitPath": [], "cdnVersion": 0
        }))
        .unwrap();
    octet(body, None)
}

async fn mock_ranking(
    State(m): State<Arc<Mock>>,
    headers: HeaderMap,
    AxPath((_uid, _eid)): AxPath<(String, String)>,
) -> Response {
    if !check_token(&headers) {
        return forbidden();
    }
    m.count("ranking_top100");
    tokio::time::sleep(m.latency).await;
    octet(m.ranking.clone(), None)
}

async fn mock_border(State(m): State<Arc<Mock>>, headers: HeaderMap) -> Response {
    if !check_token(&headers) {
        return forbidden();
    }
    m.count("ranking_border");
    tokio::time::sleep(m.latency).await;
    octet(m.ranking.clone(), None)
}

async fn mock_profile(State(m): State<Arc<Mock>>, headers: HeaderMap) -> Response {
    if !check_token(&headers) {
        return forbidden();
    }
    m.count("profile");
    tokio::time::sleep(m.latency).await;
    octet(m.profile.clone(), None)
}

async fn mock_system(State(m): State<Arc<Mock>>) -> Response {
    m.count("system");
    tokio::time::sleep(m.latency).await;
    octet(m.small.clone(), None)
}

async fn mock_stats(State(m): State<Arc<Mock>>) -> axum::Json<Value> {
    let counts = m.counts.lock().clone();
    axum::Json(json!(counts))
}

async fn start_mock(latency: Duration) -> (String, Arc<Mock>) {
    let cryptor = SekaiCryptor::from_hex(KEY_HEX, IV_HEX).unwrap();
    let mock = Arc::new(Mock {
        ranking: cryptor.pack(&ranking_payload()).unwrap(),
        profile: cryptor.pack(&profile_payload()).unwrap(),
        small: cryptor.pack(&small_payload()).unwrap(),
        cryptor,
        latency,
        counts: Mutex::new(BTreeMap::new()),
        logins: AtomicU64::new(0),
    });
    let app = Router::new()
        .route("/api/user/{uid}/auth", put(mock_login))
        .route("/api/user/{uid}/event/{eid}/ranking", get(mock_ranking))
        .route("/api/event/{eid}/ranking-border", get(mock_border))
        .route("/api/user/{uid}/{target}/profile", get(mock_profile))
        .route("/api/system", get(mock_system))
        .route("/__stats", get(mock_stats))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, mock)
}

// ---------------------------------------------------------------------------
// e2e
// ---------------------------------------------------------------------------

fn fake_cp_credential(user_id: u64) -> String {
    use base64::Engine as _;
    let enc = |v: &Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    };
    format!(
        "{}.{}.{}",
        enc(&json!({"alg": "HS256", "typ": "JWT"})),
        enc(&json!({"userId": user_id.to_string()})),
        "sig"
    )
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ProcStat {
    cpu_ticks: u64,
}

fn proc_cpu_ticks(pid: u32) -> ProcStat {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).unwrap_or_default();
    // Fields after the ")" of the comm field: state is field 3, utime 14, stime 15.
    let after = stat.rsplit_once(')').map(|(_, s)| s).unwrap_or("");
    let fields: Vec<&str> = after.split_whitespace().collect();
    let utime: u64 = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    ProcStat {
        cpu_ticks: utime + stime,
    }
}

fn proc_status_kb(pid: u32, key: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid)).unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

async fn mock_counts(client: &reqwest::Client, mock_url: &str) -> HashMap<String, u64> {
    client
        .get(format!("{}/__stats", mock_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

struct Scenario {
    name: &'static str,
    path: fn(u64) -> String,
}

#[allow(clippy::too_many_arguments)]
async fn run_scenario(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    scenario: &Scenario,
    concurrency: usize,
    duration: Duration,
    pid: u32,
    mock_url: &str,
) -> Value {
    let counter = Arc::new(AtomicU64::new(0));
    // Warm-up (fills pools / caches like steady state would).
    run_load(
        client,
        base,
        token,
        scenario.path,
        concurrency,
        Duration::from_secs(2),
        counter.clone(),
    )
    .await;

    let before_counts = mock_counts(client, mock_url).await;
    let cpu_before = proc_cpu_ticks(pid).cpu_ticks;
    let start = Instant::now();
    let (latencies, statuses) = run_load(
        client,
        base,
        token,
        scenario.path,
        concurrency,
        duration,
        counter,
    )
    .await;
    let elapsed = start.elapsed().as_secs_f64();
    let cpu_after = proc_cpu_ticks(pid).cpu_ticks;
    let after_counts = mock_counts(client, mock_url).await;

    let mut upstream = serde_json::Map::new();
    for (k, v) in &after_counts {
        let delta = v - before_counts.get(k).copied().unwrap_or(0);
        if delta > 0 {
            upstream.insert(k.clone(), json!(delta));
        }
    }
    let mut sorted = latencies;
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = sorted.len();
    let ok = statuses.get(&200).copied().unwrap_or(0);
    let clk_tck = 100.0; // Linux USER_HZ
    let cpu_ms = (cpu_after - cpu_before) as f64 / clk_tck * 1000.0;
    let r = |x: f64| (x * 100.0).round() / 100.0;
    json!({
        "requests": n,
        "ok": ok,
        "statuses": statuses.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
        "rps": r(n as f64 / elapsed),
        "latency_ms": {
            "p50": r(percentile(&sorted, 0.5)),
            "p90": r(percentile(&sorted, 0.9)),
            "p99": r(percentile(&sorted, 0.99)),
            "max": r(sorted.last().copied().unwrap_or(0.0)),
        },
        "server_cpu_ms": r(cpu_ms),
        "server_cpu_us_per_req": if n > 0 { r(cpu_ms * 1000.0 / n as f64) } else { 0.0 },
        "upstream_calls": upstream,
    })
}

async fn run_load(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    path: fn(u64) -> String,
    concurrency: usize,
    duration: Duration,
    counter: Arc<AtomicU64>,
) -> (Vec<f64>, BTreeMap<u16, u64>) {
    let deadline = Instant::now() + duration;
    let mut handles = Vec::new();
    for _ in 0..concurrency {
        let client = client.clone();
        let base = base.to_string();
        let token = token.to_string();
        let counter = counter.clone();
        handles.push(tokio::spawn(async move {
            let mut lat = Vec::new();
            let mut statuses: BTreeMap<u16, u64> = BTreeMap::new();
            while Instant::now() < deadline {
                let i = counter.fetch_add(1, Ordering::Relaxed);
                let url = format!("{}{}", base, path(i));
                let start = Instant::now();
                let status = match client
                    .get(&url)
                    .header("x-moe-sekai-token", &token)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let s = resp.status().as_u16();
                        let _ = resp.bytes().await;
                        s
                    }
                    Err(_) => 0,
                };
                lat.push(start.elapsed().as_secs_f64() * 1000.0);
                *statuses.entry(status).or_default() += 1;
            }
            (lat, statuses)
        }));
    }
    let mut all = Vec::new();
    let mut statuses: BTreeMap<u16, u64> = BTreeMap::new();
    for h in handles {
        let (lat, st) = h.await.unwrap();
        all.extend(lat);
        for (k, v) in st {
            *statuses.entry(k).or_default() += v;
        }
    }
    (all, statuses)
}

fn write_fixture_files(
    dir: &Path,
    mock_url: &str,
    port: u16,
    redis_port: u16,
    accounts: u64,
) -> PathBuf {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("accounts/jp")).unwrap();
    std::fs::create_dir_all(dir.join("versions")).unwrap();
    std::fs::create_dir_all(dir.join("master/jp")).unwrap();
    let accs: Vec<Value> = (0..accounts)
        .map(|i| {
            let uid = 1_000_000 + i;
            json!({"userId": uid.to_string(), "deviceId": format!("device-{}", i),
                   "credential": fake_cp_credential(uid)})
        })
        .collect();
    std::fs::write(
        dir.join("accounts/jp/accounts.json"),
        serde_json::to_vec_pretty(&accs).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.join("versions/jp.json"),
        serde_json::to_vec_pretty(&json!({
            "appVersion": "7.1.1", "appHash": "bench-hash", "dataVersion": "7.1.0.110",
            "assetVersion": "7.1.0.110", "assetHash": "bench", "cdnVersion": 0
        }))
        .unwrap(),
    )
    .unwrap();
    let d = dir.display();
    let config = format!(
        r#"proxy: ""
redis:
  enabled: true
  host: "127.0.0.1"
  port: {redis_port}
  password: ""
backend:
  host: "127.0.0.1"
  port: {port}
  log_level: "warn"
  sekai_user_jwt_signing_key: "{JWT_SECRET}"
database:
  enabled: true
  driver: "sqlite"
  dsn: "sqlite:{d}/app.db?mode=rwc"
  max_connections: 5
servers:
  jp:
    enabled: true
    api_url: "{mock_url}"
    require_cookies: false
    headers:
      Content-Type: "application/octet-stream"
      Accept: "application/octet-stream"
      X-Platform: "iOS"
      X-Unity-Version: "2022.3.21f1"
    aes_key_hex: "{KEY_HEX}"
    aes_iv_hex: "{IV_HEX}"
    account_dir: "{d}/accounts/jp"
    master_dir: "{d}/master/jp"
    version_path: "{d}/versions/jp.json"
    enable_master_updater: false
"#
    );
    // Extra top-level YAML (e.g. a response_cache block) for experiments.
    let config = match std::env::var("BENCH_EXTRA_CONFIG") {
        Ok(extra) if !extra.is_empty() => format!("{}\n{}\n", config, extra),
        _ => config,
    };
    let path = dir.join("config.yaml");
    std::fs::write(&path, config).unwrap();
    path
}

async fn seed_auth_db(dir: &Path) {
    use sea_orm::ConnectionTrait;
    let cfg = moe_sekai_api::config::DatabaseConfig {
        enabled: true,
        driver: "sqlite".to_string(),
        dsn: format!("sqlite:{}/app.db?mode=rwc", dir.display()),
        max_connections: 1,
    };
    let db = moe_sekai_api::db::init_db(&cfg).await.unwrap();
    db.execute_unprepared(
        "INSERT INTO sekai_users (id, credential, remark) VALUES ('bench', 'bench-cred', '');",
    )
    .await
    .unwrap();
    db.execute_unprepared(
        "INSERT INTO sekai_user_servers (user_id, server) VALUES ('bench', 'jp');",
    )
    .await
    .unwrap();
}

fn bench_token() -> String {
    #[derive(serde::Serialize)]
    struct Claims {
        uid: String,
        credential: String,
    }
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &Claims {
            uid: "bench".into(),
            credential: "bench-cred".into(),
        },
        &jsonwebtoken::EncodingKey::from_secret(JWT_SECRET.as_bytes()),
    )
    .unwrap()
}

async fn flush_redis(port: u16) {
    let client = redis::Client::open(format!("redis://127.0.0.1:{}", port)).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let _: () = redis::cmd("FLUSHALL").query_async(&mut conn).await.unwrap();
}

async fn run_e2e(server_bin: &str) -> Value {
    let duration = Duration::from_secs(env_u64("BENCH_DURATION_SECS", 10));
    let concurrency = env_u64("BENCH_CONCURRENCY", 64) as usize;
    let latency = Duration::from_millis(env_u64("BENCH_UPSTREAM_LATENCY_MS", 50));
    let accounts = env_u64("BENCH_ACCOUNTS", 4);
    let redis_port = env_u64("BENCH_REDIS_PORT", 6390) as u16;

    flush_redis(redis_port).await;
    let (mock_url, _mock) = start_mock(latency).await;
    let port = free_port();
    let dir = std::env::temp_dir().join(format!("moe-bench-{}", std::process::id()));
    let config = write_fixture_files(&dir, &mock_url, port, redis_port, accounts);
    seed_auth_db(&dir).await;

    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let mut child = std::process::Command::new(server_bin)
        .env("CONFIG_PATH", &config)
        .env("RUST_LOG", "warn")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("failed to spawn server binary");
    let pid = child.id();
    let base = format!("http://127.0.0.1:{}", port);
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(concurrency * 2)
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(r) = client.get(format!("{}/health", base)).send().await {
            if r.status().is_success() {
                break;
            }
        }
        if Instant::now() > ready_deadline {
            let _ = child.kill();
            panic!(
                "server did not become ready; see {}/server.log",
                dir.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let token = bench_token();
    let rss_idle_kb = proc_status_kb(pid, "VmRSS:");

    let scenarios = [
        Scenario {
            name: "ranking_top100_hot",
            path: |_| "/api/jp/event/150/ranking-top100".to_string(),
        },
        Scenario {
            name: "ranking_border_hot",
            path: |_| "/api/jp/event/150/ranking-border".to_string(),
        },
        Scenario {
            name: "system_hot",
            path: |_| "/api/jp/system".to_string(),
        },
        Scenario {
            name: "ranking_top100_cache_bypass",
            path: |_| "/api/jp/event/150/ranking-top100?cache=false".to_string(),
        },
        Scenario {
            name: "profile_distinct_users",
            path: |i| format!("/api/jp/{}/profile", 20_000_000 + i),
        },
    ];
    let mut results = serde_json::Map::new();
    for s in &scenarios {
        eprintln!("running {} ...", s.name);
        let r = run_scenario(
            &client,
            &base,
            &token,
            s,
            concurrency,
            duration,
            pid,
            &mock_url,
        )
        .await;
        eprintln!("  {}", r);
        results.insert(s.name.to_string(), r);
    }
    let rss_peak_kb = proc_status_kb(pid, "VmHWM:");
    let rss_end_kb = proc_status_kb(pid, "VmRSS:");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    json!({
        "params": {"duration_secs": duration.as_secs(), "concurrency": concurrency,
                   "upstream_latency_ms": latency.as_millis() as u64, "accounts": accounts},
        "server_rss_kb": {"idle": rss_idle_kb, "peak": rss_peak_kb, "end": rss_end_kb},
        "scenarios": results,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("stages");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (result, out) = match mode {
        "stages" => {
            let iterations = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(300);
            (run_stages(iterations), args.get(3).cloned())
        }
        "e2e" => {
            let bin = args
                .get(2)
                .expect("usage: bench_proxy e2e <server-bin> [out.json]");
            (rt.block_on(run_e2e(bin)), args.get(3).cloned())
        }
        other => panic!("unknown mode {}", other),
    };
    let text = serde_json::to_string_pretty(&result).unwrap();
    println!("{}", text);
    if let Some(path) = out {
        std::fs::write(path, text).unwrap();
    }
}

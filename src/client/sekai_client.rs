use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use parking_lot::{Mutex, RwLock};
use reqwest::{Client, Response};
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::config::{ServerConfig, ServerRegion};
use crate::crypto::SekaiCryptor;
use crate::error::{AppError, SekaiHttpStatus};

use super::account::{
    AccountType, SekaiAccount, SekaiAccountCP, SekaiAccountNuverse, DEFAULT_PROXY_ROLE,
    MYSEKAI_PROXY_ROLE,
};
use super::helper::{CookieHelper, VersionHelper, VersionInfo};
use super::session::AccountSession;
use super::token_utils;

pub struct SekaiClient {
    pub region: ServerRegion,
    pub config: ServerConfig,
    pub cookie_helper: Option<Arc<CookieHelper>>,
    pub version_helper: Arc<VersionHelper>,
    pub proxy: Option<String>,
    pub cryptor: SekaiCryptor,
    pub headers: Arc<Mutex<HashMap<String, String>>>,
    pub http_client: Client,

    sessions: Arc<RwLock<Vec<Arc<AccountSession>>>>,
    session_index: AtomicUsize,
    reload_lock: Arc<tokio::sync::Mutex<()>>,
    recovery_started: Arc<AtomicBool>,
    login_status: Arc<RwLock<RegionLoginStatus>>,
    /// Serializes cookie refreshes triggered by concurrent cookie-expired errors.
    cookie_lock: tokio::sync::Mutex<()>,
    /// Pauses relogin recoveries after the game keeps rejecting fresh logins.
    login_gate: Mutex<LoginGate>,
    /// `(dataVersion, assetVersion)` last applied from the version file. A file
    /// re-read only moves the headers when the file itself changed, so it can
    /// never take back newer versions a login put there.
    applied_file_versions: Mutex<Option<(String, String)>>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RegionLoginStatus {
    pub last_login_ok_at: Option<i64>,
    pub last_login_error: Option<String>,
    pub last_login_error_at: Option<i64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RegionHealth {
    pub enabled: bool,
    pub active_sessions: usize,
    pub proxy_configured: bool,
    pub last_login_ok_at: Option<i64>,
    pub last_login_error: Option<String>,
    pub last_login_error_at: Option<i64>,
}

/// What a call was sent with, read under the account's api lock. A recovery
/// compares it with the current state to tell whether another request already
/// did the work (then a plain retry is enough).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sent {
    login_generation: u64,
    data_version: Option<String>,
}

const LOGIN_GATE_BASE: Duration = Duration::from_secs(30);
const LOGIN_GATE_MAX: Duration = Duration::from_secs(300);

/// After a relogin succeeds but the very next call is rejected the same way,
/// another relogin will not help (stale app version, refused IP, ...). Each
/// such futile recovery closes the gate for a doubling backoff (30 s .. 5 min);
/// while it is closed requests fail fast instead of logging in again. Any
/// successful game call, an account reload or a new app version opens it.
#[derive(Debug, Default)]
struct LoginGate {
    futile_streak: u32,
    closed_until: Option<std::time::Instant>,
}

impl LoginGate {
    fn is_closed(&self, now: std::time::Instant) -> bool {
        self.closed_until.is_some_and(|until| now < until)
    }

    fn note_futile(&mut self, now: std::time::Instant) -> Duration {
        self.futile_streak = self.futile_streak.saturating_add(1);
        let factor = 1u32 << (self.futile_streak - 1).min(8);
        let backoff = LOGIN_GATE_BASE.saturating_mul(factor).min(LOGIN_GATE_MAX);
        self.closed_until = Some(now + backoff);
        backoff
    }

    fn reset(&mut self) {
        self.futile_streak = 0;
        self.closed_until = None;
    }
}

fn error_kind(error: &AppError) -> &'static str {
    match error {
        AppError::SessionError => "session",
        AppError::UpgradeRequired => "upgrade",
        _ => "other",
    }
}

/// Only idempotent requests are retried at the network layer: a timed-out
/// POST may already have been executed by the game server.
fn network_attempts(method: &reqwest::Method) -> u32 {
    if *method == reqwest::Method::GET {
        2
    } else {
        1
    }
}

struct RecoveryFlagGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for RecoveryFlagGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SessionPoolReplacement {
    EmptyCandidate { active: usize },
    Replaced { active: usize },
}

struct ParsedAccounts {
    accounts: Vec<AccountType>,
    complete: bool,
}

const INITIAL_RECOVERY_DELAY: Duration = Duration::from_secs(5);
const MAX_RECOVERY_DELAY: Duration = Duration::from_secs(45);

fn unix_timestamp_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn truncate_error_message(msg: &str, max_chars: usize) -> String {
    let mut chars = msg.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", truncated)
    } else {
        truncated
    }
}

fn next_recovery_delay(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_RECOVERY_DELAY)
}

fn try_claim_recovery(flag: &AtomicBool) -> bool {
    flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

fn should_wait_for_complete_parse(parse_complete: bool) -> bool {
    !parse_complete
}

fn is_account_change_event(event: &Result<notify::Event, notify::Error>, region: &str) -> bool {
    use notify::EventKind;

    match event {
        Ok(event) => matches!(
            event.kind,
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
        ),
        Err(e) => {
            error!("{} File watcher error: {}", region, e);
            false
        }
    }
}

fn replace_session_pool(
    sessions: &RwLock<Vec<Arc<AccountSession>>>,
    session_index: &AtomicUsize,
    new_sessions: Vec<Arc<AccountSession>>,
) -> SessionPoolReplacement {
    if new_sessions.is_empty() {
        return SessionPoolReplacement::EmptyCandidate {
            active: sessions.read().len(),
        };
    }

    let mut active_sessions = sessions.write();
    *active_sessions = new_sessions;
    session_index.store(0, Ordering::SeqCst);
    SessionPoolReplacement::Replaced {
        active: active_sessions.len(),
    }
}

impl SekaiClient {
    pub async fn new(
        region: ServerRegion,
        config: ServerConfig,
        proxy: Option<String>,
        jp_cookie_url: Option<String>,
    ) -> Result<Self, AppError> {
        let cryptor = SekaiCryptor::from_hex(&config.aes_key_hex, &config.aes_iv_hex)?;
        let mut headers = HashMap::new();
        for (k, v) in &config.headers {
            headers.insert(k.clone(), v.clone());
        }
        let mut client_builder = Client::builder()
            .timeout(Duration::from_secs(45))
            .pool_max_idle_per_host(20)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(60));
        if let Some(ref proxy_url) = proxy {
            if !proxy_url.is_empty() {
                client_builder =
                    client_builder
                        .proxy(reqwest::Proxy::all(proxy_url).map_err(|e| {
                            AppError::NetworkError(format!("Invalid proxy: {}", e))
                        })?);
            }
        }
        let http_client = client_builder
            .build()
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        let version_helper = Arc::new(VersionHelper::new(&config.version_path));
        let cookie_helper = if region == ServerRegion::Jp && config.require_cookies {
            jp_cookie_url
                .filter(|url| !url.is_empty())
                .map(|url| Arc::new(CookieHelper::new(&url)))
        } else {
            None
        };
        let client = Self {
            region,
            config,
            cookie_helper,
            version_helper,
            proxy,
            cryptor,
            headers: Arc::new(Mutex::new(headers)),
            http_client,
            sessions: Arc::new(RwLock::new(Vec::new())),
            session_index: AtomicUsize::new(0),
            reload_lock: Arc::new(tokio::sync::Mutex::new(())),
            recovery_started: Arc::new(AtomicBool::new(false)),
            login_status: Arc::new(RwLock::new(RegionLoginStatus::default())),
            cookie_lock: tokio::sync::Mutex::new(()),
            login_gate: Mutex::new(LoginGate::default()),
            applied_file_versions: Mutex::new(None),
        };
        Ok(client)
    }

    pub async fn init(&self) -> Result<(), AppError> {
        info!(
            "{} Initializing client...",
            self.region.as_str().to_uppercase()
        );
        if let Some(ref helper) = self.cookie_helper {
            // A cookie-service outage must not drop the region for the whole
            // process lifetime: calls refresh cookies on demand when the game
            // reports them expired.
            match helper.get_cookies(self.proxy.as_deref()).await {
                Ok(cookie) => {
                    self.headers.lock().insert("Cookie".to_string(), cookie);
                }
                Err(e) => warn!(
                    "{} Initial cookie fetch failed, will retry on demand: {}",
                    self.region.as_str().to_uppercase(),
                    e
                ),
            }
        }
        let version = self.version_helper.load().await?;
        self.update_version_headers(&version);
        self.reload_accounts().await?;
        info!(
            "{} Client initialized with {} sessions",
            self.region.as_str().to_uppercase(),
            self.sessions.read().len()
        );
        Ok(())
    }

    async fn build_session_pool(&self, accounts: Vec<AccountType>) -> Vec<Arc<AccountSession>> {
        let mut sessions = Vec::new();
        let mut upgrade_refreshed = false;
        for account in accounts {
            if self.region.is_cp_server() && account.user_id().is_empty() {
                warn!(
                    "{} Skipping account with empty user_id",
                    self.region.as_str().to_uppercase()
                );
                continue;
            }
            let session = Arc::new(AccountSession::new(account));
            match self.login(&session).await {
                Ok(_) => {
                    sessions.push(session);
                }
                Err(AppError::UpgradeRequired) if !upgrade_refreshed => {
                    upgrade_refreshed = true;
                    warn!(
                        "{} Login returned 426 during account reload, refreshing version...",
                        self.region.as_str().to_uppercase()
                    );
                    if let Err(e) = self.refresh_version_from_remote().await {
                        error!(
                            "{} Failed to refresh version: {}",
                            self.region.as_str().to_uppercase(),
                            e
                        );
                        continue;
                    }
                    match self.login(&session).await {
                        Ok(login_resp) => {
                            self.update_version_headers_from_login(&login_resp);
                            sessions.push(session);
                        }
                        Err(AppError::UpgradeRequired) => {
                            warn!(
                                "{} Still 426 after version refresh, waiting for app version update...",
                                self.region.as_str().to_uppercase()
                            );
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            if let Err(e) = self.refresh_version_from_remote().await {
                                error!(
                                    "{} Failed to refresh version after wait: {}",
                                    self.region.as_str().to_uppercase(),
                                    e
                                );
                                continue;
                            }
                            match self.login(&session).await {
                                Ok(login_resp) => {
                                    self.update_version_headers_from_login(&login_resp);
                                    sessions.push(session);
                                }
                                Err(e) => {
                                    error!(
                                        "{} Login failed after waiting for app update: {}",
                                        self.region.as_str().to_uppercase(),
                                        e
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            error!(
                                "{} Re-login after version refresh failed: {}",
                                self.region.as_str().to_uppercase(),
                                e
                            );
                        }
                    }
                }
                Err(e) => {
                    error!(
                        "{} Failed to login account: {}",
                        self.region.as_str().to_uppercase(),
                        e
                    );
                }
            }
        }
        sessions
    }

    /// Apply a version read from the version file (local or remote).
    ///
    /// The app identity is always taken. The data/asset versions are taken only
    /// when the file's values changed since they were last applied from it and
    /// the data version does not go backwards: a login supplies newer versions
    /// than the file (which lags a data update by minutes), and letting a
    /// re-read take them back makes every following call answer 426.
    fn update_version_headers(&self, version: &VersionInfo) {
        let file_versions = (version.data_version.clone(), version.asset_version.clone());
        let mut applied = self.applied_file_versions.lock();
        let mut headers = self.headers.lock();
        let app_changed = headers.get("X-App-Version") != Some(&version.app_version)
            || headers.get("X-App-Hash") != Some(&version.app_hash);
        headers.insert("X-App-Version".to_string(), version.app_version.clone());
        headers.insert("X-App-Hash".to_string(), version.app_hash.clone());
        if applied.as_ref() != Some(&file_versions) {
            let current = headers.get("X-Data-Version").cloned().unwrap_or_default();
            let older = !current.is_empty()
                && !version.data_version.is_empty()
                && super::helper::compare_version(&current, &version.data_version).unwrap_or(false);
            if older {
                debug!(
                    "{} Keeping dataVersion {} over older file value {}",
                    self.region.as_str().to_uppercase(),
                    current,
                    version.data_version
                );
            } else {
                headers.insert("X-Data-Version".to_string(), version.data_version.clone());
                headers.insert("X-Asset-Version".to_string(), version.asset_version.clone());
            }
            *applied = Some(file_versions);
        }
        drop(headers);
        drop(applied);
        if app_changed {
            // A new app identity is exactly what a stuck 426 waits for.
            self.login_gate.lock().reset();
        }
    }

    fn data_version_header(&self) -> Option<String> {
        self.headers.lock().get("X-Data-Version").cloned()
    }

    fn update_version_headers_from_login(&self, login: &LoginResponse) {
        let mut headers = self.headers.lock();
        if !login.data_version.is_empty() {
            headers.insert("X-Data-Version".to_string(), login.data_version.clone());
        }
        if !login.asset_version.is_empty() {
            headers.insert("X-Asset-Version".to_string(), login.asset_version.clone());
        }
        info!(
            "{} Updated version headers from login: dataVersion={}, assetVersion={}",
            self.region.as_str().to_uppercase(),
            login.data_version,
            login.asset_version
        );
    }

    pub async fn refresh_version(&self) -> Result<(), AppError> {
        let version = self.version_helper.load().await?;
        self.update_version_headers(&version);
        Ok(())
    }

    pub async fn refresh_version_from_remote(&self) -> Result<(), AppError> {
        let url = if !self.config.remote_version_url.is_empty() {
            self.config.remote_version_url.clone()
        } else {
            Self::default_remote_version_url(self.region).to_string()
        };
        if url.is_empty() {
            return self.refresh_version().await;
        }
        info!(
            "{} Fetching remote version from {}",
            self.region.as_str().to_uppercase(),
            url
        );
        match self
            .version_helper
            .fetch_and_update_from_remote(&url, self.proxy.as_deref())
            .await
        {
            Ok(version) => {
                info!(
                    "{} Remote version fetched: appVersion={}, appHash={}",
                    self.region.as_str().to_uppercase(),
                    version.app_version,
                    version.app_hash.chars().take(16).collect::<String>()
                );
                self.update_version_headers(&version);
                Ok(())
            }
            Err(e) => {
                warn!(
                    "{} Failed to fetch remote version: {}, falling back to local",
                    self.region.as_str().to_uppercase(),
                    e
                );
                self.refresh_version().await
            }
        }
    }

    fn default_remote_version_url(region: crate::config::ServerRegion) -> &'static str {
        use crate::config::ServerRegion;
        match region {
            ServerRegion::Jp => "https://raw.githubusercontent.com/Team-Haruki/haruki-sekai-master/main/versions/current_version.json",
            ServerRegion::En => "https://raw.githubusercontent.com/Team-Haruki/haruki-sekai-en-master/main/versions/current_version.json",
            ServerRegion::Tw => "https://raw.githubusercontent.com/Team-Haruki/haruki-sekai-tc-master/main/versions/current_version.json",
            ServerRegion::Kr => "https://raw.githubusercontent.com/Team-Haruki/haruki-sekai-kr-master/main/versions/current_version.json",
            ServerRegion::Cn => "https://raw.githubusercontent.com/Team-Haruki/haruki-sekai-sc-master/main/versions/current_version.json",
        }
    }

    pub async fn refresh_cookies(&self) -> Result<(), AppError> {
        if let Some(ref helper) = self.cookie_helper {
            let cookie = helper.get_cookies(self.proxy.as_deref()).await?;
            self.headers.lock().insert("Cookie".to_string(), cookie);
        }
        Ok(())
    }

    pub async fn reload_accounts(&self) -> Result<(), AppError> {
        let _reload_guard = self.reload_lock.lock().await;
        self.reload_accounts_locked().await
    }

    async fn reload_accounts_locked(&self) -> Result<(), AppError> {
        info!(
            "{} Reloading accounts...",
            self.region.as_str().to_uppercase()
        );
        // New or changed accounts deserve a fresh try at logging in.
        self.login_gate.lock().reset();

        let parsed = match self.parse_accounts() {
            Ok(parsed) => parsed,
            Err(e) => {
                warn!(
                    "{} Failed to parse accounts, keeping {} active sessions: {}",
                    self.region.as_str().to_uppercase(),
                    self.session_count(),
                    e
                );
                return Ok(());
            }
        };
        if parsed.accounts.is_empty() {
            warn!(
                "{} No accounts found in {}, keeping {} active sessions",
                self.region.as_str().to_uppercase(),
                self.config.account_dir,
                self.session_count()
            );
            return Ok(());
        }
        if should_wait_for_complete_parse(parsed.complete) {
            warn!(
                "{} Account files were only partially parsed, keeping {} active sessions",
                self.region.as_str().to_uppercase(),
                self.session_count()
            );
            return Ok(());
        }

        let new_sessions = self.build_session_pool(parsed.accounts).await;
        match replace_session_pool(&self.sessions, &self.session_index, new_sessions) {
            SessionPoolReplacement::EmptyCandidate { active } => {
                warn!(
                    "{} No accounts logged in successfully, keeping {} active sessions",
                    self.region.as_str().to_uppercase(),
                    active
                );
            }
            SessionPoolReplacement::Replaced { active } => {
                info!(
                    "{} Accounts reloaded, {} sessions active",
                    self.region.as_str().to_uppercase(),
                    active
                );
            }
        }
        Ok(())
    }

    pub fn session_count(&self) -> usize {
        self.sessions.read().len()
    }

    pub fn health_snapshot(&self) -> RegionHealth {
        let status = self.login_status.read().clone();
        RegionHealth {
            enabled: self.config.enabled,
            active_sessions: self.session_count(),
            proxy_configured: self
                .proxy
                .as_deref()
                .map(|p| !p.trim().is_empty())
                .unwrap_or(false),
            last_login_ok_at: status.last_login_ok_at,
            last_login_error: status.last_login_error,
            last_login_error_at: status.last_login_error_at,
        }
    }

    fn record_login_success(&self) {
        let mut status = self.login_status.write();
        status.last_login_ok_at = Some(unix_timestamp_secs());
        status.last_login_error = None;
    }

    fn record_login_failure(&self, err: &AppError) {
        let mut status = self.login_status.write();
        status.last_login_error = Some(truncate_error_message(&err.to_string(), 512));
        status.last_login_error_at = Some(unix_timestamp_secs());
    }

    pub fn start_empty_pool_recovery(self: &Arc<Self>) {
        if self.session_count() > 0 || !try_claim_recovery(&self.recovery_started) {
            return;
        }

        let client = self.clone();
        let flag_guard = RecoveryFlagGuard {
            flag: self.recovery_started.clone(),
        };
        tokio::spawn(async move {
            let _flag_guard = flag_guard;
            let mut delay = INITIAL_RECOVERY_DELAY;
            loop {
                tokio::time::sleep(delay).await;
                if client.session_count() > 0 {
                    return;
                }

                warn!(
                    "{} Session pool is empty, retrying account login",
                    client.region.as_str().to_uppercase()
                );
                {
                    let _reload_guard = client.reload_lock.lock().await;
                    if client.session_count() > 0 {
                        return;
                    }
                    if let Err(e) = client.reload_accounts_locked().await {
                        error!(
                            "{} Empty session pool recovery failed: {}",
                            client.region.as_str().to_uppercase(),
                            e
                        );
                    }
                }
                if client.session_count() > 0 {
                    info!(
                        "{} Session pool recovered successfully",
                        client.region.as_str().to_uppercase()
                    );
                    return;
                }
                delay = next_recovery_delay(delay);
            }
        });
    }

    pub fn start_file_watcher(self: Arc<Self>) -> Result<(), AppError> {
        use notify::{Config, PollWatcher, RecursiveMode, Watcher};
        use std::sync::mpsc::channel;

        let account_dir = self.config.account_dir.clone();
        if account_dir.is_empty() || !Path::new(&account_dir).exists() {
            warn!(
                "{} Account directory not found: {}, skipping file watcher",
                self.region.as_str().to_uppercase(),
                account_dir
            );
            return Ok(());
        }
        let (tx, rx) = channel();
        let config = Config::default().with_poll_interval(Duration::from_secs(5));
        let mut watcher = PollWatcher::new(tx, config)
            .map_err(|e| AppError::Internal(format!("Failed to create file watcher: {}", e)))?;
        watcher
            .watch(Path::new(&account_dir), RecursiveMode::NonRecursive)
            .map_err(|e| AppError::Internal(format!("Failed to watch directory: {}", e)))?;
        let client = self.clone();
        let region_str = self.region.as_str().to_uppercase();
        std::thread::spawn(move || {
            let _watcher = watcher;
            info!(
                "{} File watcher started for {} (polling mode, 5s interval)",
                region_str, account_dir
            );
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Failed to create tokio runtime for file watcher");
            // Wait longer than one poll interval so a file write spanning polls is stable.
            let settle_duration = Duration::from_secs(6);
            while let Ok(res) = rx.recv() {
                if !is_account_change_event(&res, &region_str) {
                    continue;
                }

                let mut changed_paths = match res {
                    Ok(event) => event.paths,
                    Err(_) => Vec::new(),
                };
                let mut quiet_deadline = std::time::Instant::now() + settle_duration;
                loop {
                    let remaining =
                        quiet_deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match rx.recv_timeout(remaining) {
                        Ok(next) => {
                            if is_account_change_event(&next, &region_str) {
                                if let Ok(event) = next {
                                    changed_paths.extend(event.paths);
                                    quiet_deadline = std::time::Instant::now() + settle_duration;
                                }
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                        | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }

                info!(
                    "{} Account files settled after changes: {:?}",
                    region_str, changed_paths
                );
                let client_clone = client.clone();
                rt.block_on(async {
                    if let Err(e) = client_clone.reload_accounts().await {
                        error!("{} Failed to reload accounts: {}", region_str, e);
                    }
                });
            }
        });
        Ok(())
    }

    fn parse_accounts(&self) -> Result<ParsedAccounts, AppError> {
        let mut accounts = Vec::new();
        let mut complete = true;
        let account_dir = Path::new(&self.config.account_dir);
        if !account_dir.exists() {
            return Ok(ParsedAccounts { accounts, complete });
        }
        let entries = fs::read_dir(account_dir)
            .map_err(|e| AppError::ParseError(format!("Failed to read account dir: {}", e)))?;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    warn!("Failed to read account directory entry: {}", e);
                    complete = false;
                    continue;
                }
            };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let data = match fs::read(&path) {
                Ok(d) => d,
                Err(e) => {
                    warn!("Failed to read {}: {}", path.display(), e);
                    complete = false;
                    continue;
                }
            };
            match self.parse_account_file(&path, &data) {
                Ok((mut parsed, file_complete)) => {
                    accounts.append(&mut parsed);
                    complete &= file_complete;
                }
                Err(e) => {
                    warn!("Failed to parse {}: {}", path.display(), e);
                    complete = false;
                }
            }
        }
        Ok(ParsedAccounts { accounts, complete })
    }

    fn parse_account_file(
        &self,
        path: &Path,
        data: &[u8],
    ) -> Result<(Vec<AccountType>, bool), AppError> {
        let value: serde_json::Value = sonic_rs::from_slice(data)
            .map_err(|e| AppError::ParseError(format!("JSON parse error: {}", e)))?;
        let mut accounts = Vec::new();
        let mut complete = true;
        match value {
            serde_json::Value::Array(arr) => {
                for (idx, item) in arr.into_iter().enumerate() {
                    if let Some(acc) = self.parse_account_value(item, path, Some(idx)) {
                        accounts.push(acc);
                    } else {
                        complete = false;
                    }
                }
            }
            serde_json::Value::Object(_) => {
                if let Some(acc) = self.parse_account_value(value, path, None) {
                    accounts.push(acc);
                } else {
                    complete = false;
                }
            }
            _ => complete = false,
        }
        Ok((accounts, complete))
    }

    fn parse_account_value(
        &self,
        value: serde_json::Value,
        path: &Path,
        idx: Option<usize>,
    ) -> Option<AccountType> {
        let log_prefix = if let Some(i) = idx {
            format!("[{}][{}]", path.display(), i)
        } else {
            format!("[{}]", path.display())
        };

        if self.region.is_cp_server() {
            let json_str = serde_json::to_string(&value).ok()?;
            match sonic_rs::from_str::<SekaiAccountCP>(&json_str) {
                Ok(mut acc) => {
                    if let Ok(user_id) = token_utils::extract_user_id_from_jwt(&acc.credential) {
                        debug!("{} Extracted user_id from JWT: {}", log_prefix, user_id);
                        acc.user_id = user_id;
                    } else if acc.user_id.is_empty() {
                        warn!(
                            "{} Failed to extract user_id from JWT and no fallback",
                            log_prefix
                        );
                    }
                    Some(AccountType::CP(acc))
                }
                Err(e) => {
                    warn!("{} CP unmarshal error: {}", log_prefix, e);
                    None
                }
            }
        } else {
            let json_str = serde_json::to_string(&value).ok()?;
            match sonic_rs::from_str::<SekaiAccountNuverse>(&json_str) {
                Ok(mut acc) => {
                    if let Ok(user_id) =
                        token_utils::extract_user_id_from_nuverse_token(&acc.access_token)
                    {
                        debug!(
                            "{} Extracted user_id from Nuverse token: {}",
                            log_prefix, user_id
                        );
                        acc.user_id = user_id;
                    } else if acc.user_id.is_empty() || acc.user_id == "0" {
                        warn!(
                            "{} Failed to extract user_id from Nuverse token and no fallback",
                            log_prefix
                        );
                    }
                    Some(AccountType::Nuverse(acc))
                }
                Err(e) => {
                    warn!("{} Nuverse unmarshal error: {}", log_prefix, e);
                    None
                }
            }
        }
    }

    #[must_use]
    pub fn get_session(&self) -> Option<Arc<AccountSession>> {
        self.get_session_for_role(DEFAULT_PROXY_ROLE).ok()
    }

    /// Pick an account with `role`, round-robin from the cursor, preferring
    /// one that is not running a call right now. The game rotates the session
    /// token on every response, so each account's calls are serialized;
    /// blind round-robin queues a request behind a busy account while others
    /// sit idle. Falls back to the first matching (busy) account.
    pub fn get_session_for_role(&self, role: &str) -> Result<Arc<AccountSession>, AppError> {
        let sessions = self.sessions.read();
        if sessions.is_empty() {
            return Err(AppError::NoClientAvailable);
        }
        let start = self.session_index.fetch_add(1, Ordering::Relaxed);
        let mut busy = None;
        for offset in 0..sessions.len() {
            let session = &sessions[(start + offset) % sessions.len()];
            if !session.has_proxy_role(role) {
                continue;
            }
            if session.is_idle() {
                return Ok(session.clone());
            }
            busy.get_or_insert(session);
        }
        busy.cloned()
            .ok_or_else(|| AppError::NoProxyAccountForRole(role.to_string()))
    }

    fn prepare_request(
        &self,
        session: &AccountSession,
        method: reqwest::Method,
        url: &str,
    ) -> reqwest::RequestBuilder {
        let token = session.get_session_token();
        self.build_request(method, url, token.as_deref())
    }

    fn build_request(
        &self,
        method: reqwest::Method,
        url: &str,
        token: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let mut req = self.http_client.request(method, url);
        {
            let headers = self.headers.lock();
            for (k, v) in headers.iter() {
                if !k.eq_ignore_ascii_case("x-request-id") {
                    req = req.header(k, v);
                }
            }
        }
        if let Some(token) = token {
            req = req.header("X-Session-Token", token);
        }
        req.header("X-Request-Id", Uuid::new_v4().to_string())
    }

    fn update_session_token(&self, session: &AccountSession, resp: &Response) {
        if let Some(token) = resp.headers().get("x-session-token") {
            if let Ok(token_str) = token.to_str() {
                session.set_session_token(Some(token_str.to_string()));
            }
        }
    }

    /// Send one call on `session` under its api lock. `body` is the already
    /// encrypted request body. Capture the login generation and data version
    /// before sending, while the account is still locked.
    async fn send_api(
        &self,
        session: &AccountSession,
        method: reqwest::Method,
        path: &str,
        body: Option<&[u8]>,
        params: Option<&HashMap<String, String>>,
    ) -> Result<(Response, Sent), AppError> {
        let _lock = session.lock_api().await;
        let token = session.get_session_token();
        let sent = Sent {
            login_generation: session.login_generation(),
            data_version: self.data_version_header(),
        };
        let user_id = session.user_id();
        let url = format!("{}/api{}", self.config.api_url, path).replace("{userId}", &user_id);
        info!("Account #{} {} {}", user_id, method, path);
        let max_attempts = network_attempts(&method);
        let mut last_error = None;
        for attempt in 1..=max_attempts {
            let mut req = self.build_request(method.clone(), &url, token.as_deref());
            if path.contains("/mysekai/") {
                req = req.header("X-User-Execute-Location", "mysekai");
            }
            if let Some(p) = params {
                req = req.query(p);
            }
            if let Some(body) = body {
                req = req.body(body.to_vec());
            }
            match req.send().await {
                Ok(resp) => {
                    self.update_session_token(session, &resp);
                    return Ok((resp, sent));
                }
                Err(e) => {
                    if e.is_timeout() {
                        warn!(
                            "Account #{} {} {} timed out (attempt {}/{})",
                            user_id, method, path, attempt, max_attempts
                        );
                    } else {
                        error!(
                            "request error (attempt {}/{}): server={}, err={}",
                            attempt,
                            max_attempts,
                            self.region.as_str().to_uppercase(),
                            e
                        );
                    }
                    last_error = Some(AppError::NetworkError(e.to_string()));
                }
            }
            if attempt < max_attempts {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        Err(last_error.unwrap_or(AppError::NetworkError(
            "Request failed after retries".to_string(),
        )))
    }

    fn parse_method(method: &str) -> reqwest::Method {
        match method.to_uppercase().as_str() {
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE,
            "PATCH" => reqwest::Method::PATCH,
            _ => reqwest::Method::GET,
        }
    }

    pub async fn call_api<T: serde::Serialize>(
        &self,
        session: &AccountSession,
        method: &str,
        path: &str,
        data: Option<&T>,
        params: Option<&HashMap<String, String>>,
    ) -> Result<Response, AppError> {
        let packed = data.map(|d| self.cryptor.pack(d)).transpose()?;
        self.send_api(
            session,
            Self::parse_method(method),
            path,
            packed.as_deref(),
            params,
        )
        .await
        .map(|(resp, _)| resp)
    }

    pub async fn get(
        &self,
        session: &AccountSession,
        path: &str,
        params: Option<&HashMap<String, String>>,
    ) -> Result<Response, AppError> {
        self.call_api::<()>(session, "GET", path, None, params)
            .await
    }

    pub async fn call_api_with_raw_body(
        &self,
        session: &AccountSession,
        method: &str,
        path: &str,
        body: Vec<u8>,
        params: Option<&HashMap<String, String>>,
    ) -> Result<Response, AppError> {
        self.send_api(
            session,
            Self::parse_method(method),
            path,
            Some(&body),
            params,
        )
        .await
        .map(|(resp, _)| resp)
    }

    pub async fn post<T: serde::Serialize>(
        &self,
        session: &AccountSession,
        path: &str,
        data: Option<&T>,
        params: Option<&HashMap<String, String>>,
    ) -> Result<Response, AppError> {
        self.call_api(session, "POST", path, data, params).await
    }

    pub async fn post_empty_body(
        &self,
        session: &AccountSession,
        path: &str,
        params: Option<&HashMap<String, String>>,
    ) -> Result<Response, AppError> {
        let encrypted = self.cryptor.pack_bytes_allow_empty(&[])?;
        self.call_api_with_raw_body(session, "POST", path, encrypted, params)
            .await
    }

    pub async fn handle_response<T: DeserializeOwned>(
        &self,
        resp: Response,
    ) -> Result<T, AppError> {
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_lowercase();

        let body = resp
            .bytes()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;

        decode_response_with_cryptor(&self.cryptor, status, &content_type, &body)
    }

    pub async fn handle_response_ordered(
        &self,
        resp: reqwest::Response,
    ) -> Result<(IndexMap<String, JsonValue>, u16), AppError> {
        let (value, status) = self.handle_response_value(resp).await?;
        match value {
            JsonValue::Object(map) => Ok((map.into_iter().collect(), status)),
            _ => Err(AppError::CryptoError(
                "Expected object at top level".to_string(),
            )),
        }
    }

    pub async fn handle_response_value(
        &self,
        resp: reqwest::Response,
    ) -> Result<(JsonValue, u16), AppError> {
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp
            .bytes()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        let sekai_status = SekaiHttpStatus::from_code(status)?;

        if content_type.contains("octet-stream") || content_type.contains("binary") {
            return match sekai_status {
                SekaiHttpStatus::Ok
                | SekaiHttpStatus::ClientError
                | SekaiHttpStatus::NotFound
                | SekaiHttpStatus::Conflict
                | SekaiHttpStatus::ServerError => self
                    .cryptor
                    .unpack_value(&body)
                    .map(|data| (data, status))
                    .map_err(|e| {
                        tracing::warn!(
                            status,
                            error = %e,
                            "failed to decode encrypted upstream response"
                        );
                        e
                    }),
                SekaiHttpStatus::SessionError => Err(AppError::SessionError),
                SekaiHttpStatus::GameUpgrade => Err(AppError::UpgradeRequired),
                SekaiHttpStatus::UnderMaintenance => Err(AppError::UnderMaintenance),
            };
        }

        let body_text = String::from_utf8_lossy(&body).trim().to_string();
        if content_type.contains("json") {
            let value = if body_text.is_empty() {
                JsonValue::Null
            } else {
                sonic_rs::from_str(&body_text)?
            };
            return Ok((value, status));
        }

        match sekai_status {
            SekaiHttpStatus::ClientError => Err(AppError::BadRequest(if body_text.is_empty() {
                "Upstream bad request".to_string()
            } else {
                body_text.clone()
            })),
            SekaiHttpStatus::NotFound => Err(AppError::NotFound(if body_text.is_empty() {
                "Upstream resource not found".to_string()
            } else {
                body_text.clone()
            })),
            SekaiHttpStatus::Conflict => Err(AppError::Internal(if body_text.is_empty() {
                "Upstream conflict".to_string()
            } else {
                body_text.clone()
            })),
            SekaiHttpStatus::UnderMaintenance => Err(AppError::UnderMaintenance),
            SekaiHttpStatus::SessionError if content_type.contains("xml") => {
                Err(AppError::CookieExpired)
            }
            SekaiHttpStatus::ServerError => Err(AppError::Unknown {
                status,
                body: body_text,
            }),
            _ => Err(AppError::Unknown {
                status,
                body: body_text,
            }),
        }
    }

    pub async fn login(&self, session: &AccountSession) -> Result<LoginResponse, AppError> {
        match self.login_inner(session).await {
            Ok(resp) => {
                session.record_login_success();
                self.record_login_success();
                Ok(resp)
            }
            Err(err) => {
                self.record_login_failure(&err);
                Err(err)
            }
        }
    }

    async fn login_inner(&self, session: &AccountSession) -> Result<LoginResponse, AppError> {
        let payload = session.dump_account(self.config.login_protocol)?;
        let encrypted = self.cryptor.pack_bytes(&payload)?;
        let (url, method) = if self.region.is_cp_server() {
            let url = format!(
                "{}/api/user/{}/auth?refreshUpdatedResources=False",
                self.config.api_url,
                session.user_id()
            );
            (url, reqwest::Method::PUT)
        } else {
            let url = format!("{}/api/user/auth", self.config.api_url);
            (url, reqwest::Method::POST)
        };
        info!("Account #{} logging in...", session.user_id());
        let mut resp = None;
        let mut last_send_err = None;
        for attempt in 1..=2 {
            let mut req = self.prepare_request(session, method.clone(), &url);
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .header(reqwest::header::ACCEPT, "application/octet-stream")
                .body(encrypted.clone());
            match req.send().await {
                Ok(r) => {
                    resp = Some(r);
                    break;
                }
                Err(e) => {
                    if attempt == 1 {
                        warn!(
                            "Account #{} login transport error (retrying once): {}",
                            session.user_id(),
                            e
                        );
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    last_send_err = Some(e);
                }
            }
        }
        let resp = match resp {
            Some(r) => r,
            None => {
                return Err(AppError::NetworkError(
                    last_send_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "Login request failed".to_string()),
                ));
            }
        };
        self.update_session_token(session, &resp);
        let login_resp: LoginResponse = self.handle_response(resp).await?;
        if !login_resp.session_token.is_empty() {
            session.set_session_token(Some(login_resp.session_token.clone()));
        }
        if !self.region.is_cp_server() {
            if let Some(ref user_reg) = login_resp.user_registration {
                if !user_reg.user_id.is_empty() && user_reg.user_id != "0" {
                    let old_uid = session.user_id();
                    session.set_user_id(user_reg.user_id.clone());
                    info!(
                        "Account #{} -> {} (from login response)",
                        old_uid, user_reg.user_id
                    );
                }
            }
        }
        info!("Account #{} logged in successfully", session.user_id());
        Ok(login_resp)
    }

    #[tracing::instrument(skip(self, params), fields(region = ?self.region))]
    pub async fn get_game_api(
        &self,
        path: &str,
        params: Option<&HashMap<String, String>>,
    ) -> Result<(JsonValue, u16), AppError> {
        self.call_game_api_with_role("GET", path, params, DEFAULT_PROXY_ROLE)
            .await
    }

    #[tracing::instrument(skip(self, params), fields(region = ?self.region, proxy_role = %role))]
    pub async fn get_game_api_with_role(
        &self,
        path: &str,
        params: Option<&HashMap<String, String>>,
        role: &str,
    ) -> Result<(JsonValue, u16), AppError> {
        self.call_game_api_with_role("GET", path, params, role)
            .await
    }

    #[tracing::instrument(skip(self, params), fields(region = ?self.region, proxy_role = %role))]
    pub async fn post_game_api_with_role(
        &self,
        path: &str,
        params: Option<&HashMap<String, String>>,
        role: &str,
    ) -> Result<(JsonValue, u16), AppError> {
        self.call_game_api_with_role("POST", path, params, role)
            .await
    }

    #[tracing::instrument(skip(self, body, params), fields(region = ?self.region, proxy_role = %role))]
    pub async fn post_game_api_with_body_and_role<T: serde::Serialize>(
        &self,
        path: &str,
        body: &T,
        params: Option<&HashMap<String, String>>,
        role: &str,
    ) -> Result<(JsonValue, u16), AppError> {
        let packed = self.cryptor.pack(body)?;
        let session = self.get_session_for_role(role)?;
        self.drive_game_api(&session, reqwest::Method::POST, path, &packed, params)
            .await
    }

    async fn call_game_api_with_role(
        &self,
        method: &str,
        path: &str,
        params: Option<&HashMap<String, String>>,
        role: &str,
    ) -> Result<(JsonValue, u16), AppError> {
        let method = Self::parse_method(method);
        // A POST without a body still carries an encrypted empty payload.
        let packed = if method == reqwest::Method::GET {
            Vec::new()
        } else {
            self.cryptor.pack_bytes_allow_empty(&[])?
        };
        let session = self.get_session_for_role(role)?;
        self.drive_game_api(&session, method, path, &packed, params)
            .await
    }

    /// Shared driver for game-API calls: send, decode, and recover from an
    /// expired session (403), a game/data update (426) or expired cookies.
    ///
    /// Concurrent failures for one login generation share a single relogin
    /// per account. A request logs in again at most once per error
    /// kind: meeting the same rejection right after its own successful relogin
    /// means logging in again will not help, so it gives up and closes the
    /// login gate for a while instead of looping (each loop is a login).
    async fn drive_game_api(
        &self,
        session: &AccountSession,
        method: reqwest::Method,
        path: &str,
        packed: &[u8],
        params: Option<&HashMap<String, String>>,
    ) -> Result<(JsonValue, u16), AppError> {
        let body = (method != reqwest::Method::GET).then_some(packed);
        let max_retries = 4;
        let mut recovered: Option<&'static str> = None;
        for attempt in 1..=max_retries {
            let (resp, sent) = self
                .send_api(session, method.clone(), path, body, params)
                .await?;
            let upstream_status = resp.status().as_u16();
            match self.handle_response_value(resp).await {
                Ok(result) => {
                    self.login_gate.lock().reset();
                    return Ok(result);
                }
                Err(e @ (AppError::SessionError | AppError::UpgradeRequired)) => {
                    let kind = error_kind(&e);
                    if recovered == Some(kind) {
                        return Err(self.futile_recovery(session, e));
                    }
                    let logged_in = if matches!(e, AppError::SessionError) {
                        self.recover_session(session, &sent).await?
                    } else {
                        self.recover_upgrade(session, &sent).await?
                    };
                    // Only a relogin this request performed can be futile; a
                    // retry riding on another request's recovery is not.
                    if logged_in {
                        recovered = Some(kind);
                    }
                }
                Err(AppError::CookieExpired) => self.recover_cookies().await?,
                Err(e) => return Err(e),
            }
            if attempt < max_retries {
                tokio::time::sleep(Duration::from_secs(1)).await;
            } else {
                warn!(
                    region = self.region.as_str(),
                    upstream_status, attempt, "Game API recovery exhausted"
                );
            }
        }
        Err(AppError::NetworkError(
            "Max retry attempts reached".to_string(),
        ))
    }

    fn login_gate_closed(&self) -> bool {
        self.login_gate.lock().is_closed(std::time::Instant::now())
    }

    fn futile_recovery(&self, session: &AccountSession, error: AppError) -> AppError {
        let backoff = self
            .login_gate
            .lock()
            .note_futile(std::time::Instant::now());
        warn!(
            "{} Account #{} still rejected ({}) right after re-login; pausing re-logins for {:?}",
            self.region.as_str().to_uppercase(),
            session.user_id(),
            error,
            backoff
        );
        error
    }

    /// On a 403, skip login only if another request already logged in.
    async fn recover_session(
        &self,
        session: &AccountSession,
        sent: &Sent,
    ) -> Result<bool, AppError> {
        let _login_guard = session.lock_login().await;
        let _api_guard = session.lock_api().await;
        if session.login_generation() != sent.login_generation {
            return Ok(false);
        }
        if self.login_gate_closed() {
            return Err(AppError::SessionError);
        }
        warn!(
            "{} Account #{} session expired, re-logging in...",
            self.region.as_str().to_uppercase(),
            session.user_id()
        );
        self.login(session).await.map(|_| true).map_err(|e| {
            error!(
                "{} Re-login failed: {}",
                self.region.as_str().to_uppercase(),
                e
            );
            AppError::SessionError
        })
    }

    async fn recover_cookies(&self) -> Result<(), AppError> {
        if !self.config.require_cookies {
            return Err(AppError::CookieExpired);
        }
        let cookie_before = self.headers.lock().get("Cookie").cloned();
        let _guard = self.cookie_lock.lock().await;
        if self.headers.lock().get("Cookie").cloned() == cookie_before {
            warn!(
                "{} Cookies expired, refreshing...",
                self.region.as_str().to_uppercase()
            );
            self.refresh_cookies().await?;
        }
        Ok(())
    }

    /// Recover from a 426 on a call sent with `sent`. Returns whether this
    /// call logged in; `false` means the failed call went out with versions
    /// or a login another request has replaced since, so a plain retry is
    /// enough. That keeps a data update to about one relogin per account.
    async fn recover_upgrade(
        &self,
        session: &AccountSession,
        sent: &Sent,
    ) -> Result<bool, AppError> {
        let _login_guard = session.lock_login().await;
        let login = {
            let _api_guard = session.lock_api().await;
            if self.data_version_header() != sent.data_version
                || session.login_generation() != sent.login_generation
            {
                return Ok(false);
            }
            if self.login_gate_closed() {
                return Err(AppError::UpgradeRequired);
            }
            warn!(
                "{} Server upgrade required, refreshing version and re-logging in...",
                self.region.as_str().to_uppercase()
            );
            self.refresh_version_from_remote().await?;
            self.login(session).await
        };
        match login {
            Ok(login) => self.adopt_login_versions(session, login).await,
            Err(AppError::UpgradeRequired) => {
                warn!(
                    "{} Login returned 426, waiting for app version update...",
                    self.region.as_str().to_uppercase()
                );
                tokio::time::sleep(Duration::from_secs(10)).await;
                self.refresh_version_from_remote().await?;
                let login = {
                    let _api_guard = session.lock_api().await;
                    self.login(session).await
                };
                match login {
                    Ok(login) => self.adopt_login_versions(session, login).await,
                    Err(e) => {
                        error!(
                            "{} Re-login after waiting for app update failed: {}",
                            self.region.as_str().to_uppercase(),
                            e
                        );
                        if matches!(e, AppError::UpgradeRequired) {
                            self.futile_recovery(session, AppError::UpgradeRequired);
                        }
                        return Err(AppError::UpgradeRequired);
                    }
                }
            }
            Err(e) => {
                error!(
                    "{} Re-login after version refresh failed: {}",
                    self.region.as_str().to_uppercase(),
                    e
                );
                return Err(AppError::UpgradeRequired);
            }
        }
        Ok(true)
    }

    /// Put the data/asset versions of a fresh login into the request headers.
    /// Nuverse logins since 6.4 no longer carry them; they are read from the
    /// login metadata endpoint instead. Without this a data update leaves the
    /// headers stale: 426, relogin, 426 again, on every request.
    async fn adopt_login_versions(&self, session: &AccountSession, login: LoginResponse) {
        let complete = !login.data_version.is_empty() && !login.asset_version.is_empty();
        if self.region.is_cp_server() || complete {
            self.update_version_headers_from_login(&login);
            return;
        }
        let _api_guard = session.lock_api().await;
        if let Err(e) = self.fetch_nuverse_version_metadata(session).await {
            warn!(
                "{} Could not read versions after re-login: {}",
                self.region.as_str().to_uppercase(),
                e
            );
        }
    }

    /// For the master updater: the login's data/asset/CDN versions, read from
    /// the Nuverse login metadata endpoint when the login itself (6.4+) did not
    /// carry them.
    pub async fn resolve_login_version_metadata(
        &self,
        session: &AccountSession,
        login: LoginResponse,
    ) -> Result<LoginResponse, AppError> {
        if self.region.is_cp_server()
            || (!login.data_version.is_empty()
                && !login.asset_version.is_empty()
                && login.cdn_version > 0)
        {
            return Ok(login);
        }
        let _api_guard = session.lock_api().await;
        self.fetch_nuverse_version_metadata(session).await
    }

    /// `POST /api/user/{id}/login` on a Nuverse server: returns the data /
    /// asset / CDN versions that 6.4 moved out of the auth response. Spends
    /// the session token like any call; the caller holds the api lock.
    async fn fetch_nuverse_version_metadata(
        &self,
        session: &AccountSession,
    ) -> Result<LoginResponse, AppError> {
        if self.region.is_cp_server() {
            return Err(AppError::InvalidServerRegion(
                self.region.as_str().to_string(),
            ));
        }
        let url = format!(
            "{}/api/user/{}/login",
            self.config.api_url,
            session.user_id()
        );
        let mut req = self.http_client.post(&url);
        {
            let headers = self.headers.lock();
            for (key, value) in headers.iter() {
                if !matches!(
                    key.to_ascii_lowercase().as_str(),
                    "x-request-id" | "x-data-version" | "x-asset-version"
                ) {
                    req = req.header(key, value);
                }
            }
        }
        if let Some(token) = session.get_session_token() {
            req = req.header("X-Session-Token", token);
        }
        req = req.header("X-Request-Id", Uuid::new_v4().to_string());
        let empty: HashMap<String, String> = HashMap::new();
        let resp = req
            .body(self.cryptor.pack(&empty)?)
            .send()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        self.update_session_token(session, &resp);
        let metadata: LoginResponse = self.handle_response(resp).await?;
        self.update_version_headers_from_login(&metadata);
        Ok(metadata)
    }

    /// Log `session` in while holding its login and api locks, so it cannot
    /// race a call or a recovery on the same account (used by the updater).
    pub async fn login_exclusive(
        &self,
        session: &AccountSession,
    ) -> Result<LoginResponse, AppError> {
        let _login_guard = session.lock_login().await;
        let _api_guard = session.lock_api().await;
        self.login(session).await
    }

    pub async fn get_cp_mysekai_image(&self, path: &str) -> Result<(Vec<u8>, String), AppError> {
        let session = self.get_session_for_role(MYSEKAI_PROXY_ROLE)?;
        let path_clean = path.trim_start_matches('/');
        let image_url = format!("{}/image/mysekai-photo/{}", self.config.api_url, path_clean);
        let req = self.prepare_request(&session, reqwest::Method::GET, &image_url);
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(AppError::Unknown {
                status,
                body: format!("Failed to fetch image from {}", image_url),
            });
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        Ok((bytes.to_vec(), content_type))
    }

    pub async fn get_cp_mysekai_housing_thumbnail(
        &self,
        path: &str,
    ) -> Result<(Vec<u8>, String), AppError> {
        let session = self.get_session_for_role(MYSEKAI_PROXY_ROLE)?;
        let path_clean = path.trim_start_matches('/');
        let image_url = format!(
            "{}/image/mysekai-housing-competition/thumbnail/{}",
            self.config.api_url, path_clean
        );
        let req = self.prepare_request(&session, reqwest::Method::GET, &image_url);
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(AppError::Unknown {
                status,
                body: format!("Failed to fetch image from {}", image_url),
            });
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        Ok((bytes.to_vec(), content_type))
    }

    pub async fn get_jp_custom_music_score_blob_text(
        &self,
        kind: &str,
        path: &str,
    ) -> Result<String, AppError> {
        if self.region != ServerRegion::Jp {
            return Err(AppError::BadRequest(
                "custom music score blob is only supported for jp".to_string(),
            ));
        }
        if kind != "full" && kind != "preview" {
            return Err(AppError::BadRequest(
                "custom music score blob kind must be full or preview".to_string(),
            ));
        }

        let session = self.get_session().ok_or(AppError::NoClientAvailable)?;
        let path_clean = path.trim_start_matches('/');
        let url = format!(
            "{}/blob/custom-music-score/{}/{}",
            self.config.api_url, kind, path_clean
        );
        let req = self.prepare_request(&session, reqwest::Method::GET, &url);
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        self.update_session_token(&session, &resp);

        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        if status != 200 {
            return Err(AppError::Unknown { status, body });
        }

        Ok(body)
    }

    pub fn decode_custom_music_score_blob_text(blob_text: &str) -> Result<JsonValue, AppError> {
        use base64::Engine as _;

        let compressed = base64::engine::general_purpose::STANDARD
            .decode(blob_text.trim())
            .map_err(|e| AppError::ParseError(format!("base64 decode failed: {}", e)))?;
        let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut decoded = Vec::new();
        decoder
            .read_to_end(&mut decoded)
            .map_err(|e| AppError::ParseError(format!("gzip decompress failed: {}", e)))?;
        sonic_rs::from_slice(&decoded).map_err(AppError::from)
    }

    pub async fn get_nuverse_mysekai_image(
        &self,
        user_id: &str,
        index: &str,
    ) -> Result<Vec<u8>, AppError> {
        let session = self.get_session_for_role(MYSEKAI_PROXY_ROLE)?;
        let path = format!("/user/{}/mysekai/photo/{}", user_id, index);
        let resp = self.get(&session, &path, None).await?;
        let data: std::collections::HashMap<String, serde_json::Value> =
            self.handle_response(resp).await?;
        let thumbnail = data
            .get("thumbnail")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::ParseError("missing thumbnail in response".to_string()))?;
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(thumbnail)
            .map_err(|e| AppError::ParseError(format!("failed to decode base64: {}", e)))?;
        Ok(bytes)
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct LoginResponse {
    #[serde(rename = "sessionToken", default)]
    pub session_token: String,
    #[serde(rename = "dataVersion", default)]
    pub data_version: String,
    #[serde(rename = "assetVersion", default)]
    pub asset_version: String,
    #[serde(rename = "assetHash", default)]
    pub asset_hash: String,
    #[serde(rename = "suiteMasterSplitPath", default)]
    pub suite_master_split_path: Vec<String>,
    #[serde(rename = "cdnVersion", default)]
    pub cdn_version: i32,
    #[serde(rename = "userRegistration", default)]
    pub user_registration: Option<UserRegistration>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct UserRegistration {
    #[serde(
        alias = "userId",
        alias = "userID",
        default,
        deserialize_with = "super::account::null_or_number_to_string"
    )]
    pub user_id: String,
}

fn decode_encrypted_error_body(cryptor: &SekaiCryptor, body: &[u8]) -> String {
    match cryptor.unpack_value(body) {
        Ok(value) => sonic_rs::to_string(&value).unwrap_or_else(|_| value.to_string()),
        Err(err) => format!(
            "undecrypted({} bytes, {}): {}",
            body.len(),
            err,
            String::from_utf8_lossy(body)
        ),
    }
}

fn decode_response_with_cryptor<T: DeserializeOwned>(
    cryptor: &SekaiCryptor,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<T, AppError> {
    let ct = content_type.to_ascii_lowercase();
    let sekai_status = SekaiHttpStatus::from_code(status)?;
    if ct.contains("octet-stream") || ct.contains("binary") {
        match sekai_status {
            SekaiHttpStatus::Ok
            | SekaiHttpStatus::ClientError
            | SekaiHttpStatus::NotFound
            | SekaiHttpStatus::Conflict => cryptor.unpack(body),
            SekaiHttpStatus::SessionError => Err(AppError::SessionError),
            SekaiHttpStatus::GameUpgrade => Err(AppError::UpgradeRequired),
            SekaiHttpStatus::UnderMaintenance => Err(AppError::UnderMaintenance),
            SekaiHttpStatus::ServerError => Err(AppError::Unknown {
                status,
                body: decode_encrypted_error_body(cryptor, body),
            }),
        }
    } else {
        match sekai_status {
            SekaiHttpStatus::UnderMaintenance => Err(AppError::UnderMaintenance),
            SekaiHttpStatus::ServerError => Err(AppError::Unknown {
                status,
                body: String::from_utf8_lossy(body).to_string(),
            }),
            SekaiHttpStatus::SessionError if ct.contains("xml") => Err(AppError::CookieExpired),
            _ => Err(AppError::Unknown {
                status,
                body: String::from_utf8_lossy(body).to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_response_with_cryptor, next_recovery_delay, replace_session_pool,
        should_wait_for_complete_parse, try_claim_recovery, RecoveryFlagGuard, SekaiClient,
        SessionPoolReplacement, INITIAL_RECOVERY_DELAY, MAX_RECOVERY_DELAY,
    };
    use crate::client::account::{AccountType, SekaiAccountCP, DEFAULT_PROXY_ROLE};
    use crate::client::session::AccountSession;
    use crate::crypto::SekaiCryptor;
    use crate::error::AppError;
    use base64::Engine as _;
    use flate2::{write::GzEncoder, Compression};
    use parking_lot::RwLock;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    fn session(user_id: &str, roles: &[&str]) -> Arc<AccountSession> {
        Arc::new(AccountSession::new(AccountType::CP(SekaiAccountCP {
            user_id: user_id.to_string(),
            device_id: "device".to_string(),
            credential: "credential".to_string(),
            proxy_roles: roles.iter().map(|role| (*role).to_string()).collect(),
        })))
    }

    mod recovery {
        use super::super::{LoginGate, SekaiClient, LOGIN_GATE_BASE, LOGIN_GATE_MAX};
        use crate::client::account::{AccountType, SekaiAccountCP};
        use crate::client::helper::VersionInfo;
        use crate::client::session::AccountSession;
        use crate::config::{ServerConfig, ServerRegion};
        use crate::crypto::SekaiCryptor;
        use crate::error::AppError;
        use axum::{
            body::Body,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::Response,
            routing::{get, put},
            Router,
        };
        use serde_json::json;
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const KEY: &str = "00112233445566778899aabbccddeeff";
        const IV: &str = "ffeeddccbbaa99887766554433221100";

        #[derive(Clone, Copy, Default)]
        enum Mode {
            #[default]
            Expired,
            AlwaysUpgrade,
            RotateOnError(StatusCode),
        }

        #[derive(Default)]
        struct Mock {
            logins: AtomicU32,
            calls: AtomicU32,
            mode: Mode,
            version_fetches: AtomicU32,
        }

        fn cryptor() -> SekaiCryptor {
            SekaiCryptor::from_hex(KEY, IV).unwrap()
        }

        fn octet(status: StatusCode, body: Vec<u8>) -> Response {
            Response::builder()
                .status(status)
                .header("content-type", "application/octet-stream")
                .body(Body::from(body))
                .unwrap()
        }

        async fn login(State(m): State<Arc<Mock>>) -> Response {
            let n = m.logins.fetch_add(1, Ordering::SeqCst);
            octet(
                StatusCode::OK,
                cryptor()
                    .pack(&json!({"sessionToken": format!("fresh-{n}"),
                                  "dataVersion": "2.0.0.5", "assetVersion": "2.0.0"}))
                    .unwrap(),
            )
        }

        async fn thing(State(m): State<Arc<Mock>>, headers: HeaderMap) -> Response {
            let call = m.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let fresh = headers
                .get("x-session-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|t| t.starts_with("fresh-"));
            match m.mode {
                Mode::AlwaysUpgrade => octet(StatusCode::UPGRADE_REQUIRED, Vec::new()),
                _ if fresh => octet(
                    StatusCode::OK,
                    cryptor().pack(&json!({"ok": true})).unwrap(),
                ),
                Mode::Expired => octet(StatusCode::FORBIDDEN, Vec::new()),
                Mode::RotateOnError(status) => {
                    let mut response = octet(status, Vec::new());
                    response.headers_mut().insert(
                        "x-session-token",
                        format!("rotated-{call}").parse().unwrap(),
                    );
                    response
                }
            }
        }

        async fn version(State(m): State<Arc<Mock>>) -> axum::Json<serde_json::Value> {
            m.version_fetches.fetch_add(1, Ordering::SeqCst);
            axum::Json(
                json!({"appVersion": "9.9.9", "appHash": "h", "dataVersion": "2.0.0.1",
                              "assetVersion": "2.0.0", "assetHash": "", "cdnVersion": 0}),
            )
        }

        async fn start(mode: Mode) -> (String, Arc<Mock>) {
            let mock = Arc::new(Mock {
                mode,
                ..Default::default()
            });
            let app = Router::new()
                .route("/api/user/{id}/auth", put(login))
                .route("/api/user/{id}/thing", get(thing).post(thing))
                .route("/version", get(version))
                .with_state(mock.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            (url, mock)
        }

        async fn client(url: &str) -> (SekaiClient, std::path::PathBuf) {
            let dir = std::env::temp_dir().join(format!(
                "moe-client-test-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let version_path = dir.join("v.json");
            std::fs::write(
                &version_path,
                serde_json::to_vec(&json!({"appVersion": "9.9.9", "appHash": "h",
                    "dataVersion": "2.0.0.1", "assetVersion": "2.0.0"}))
                .unwrap(),
            )
            .unwrap();
            let yaml = format!(
                "enabled: true\napi_url: \"{url}\"\naes_key_hex: \"{KEY}\"\naes_iv_hex: \"{IV}\"\n\
                 version_path: \"{}\"\nremote_version_url: \"{url}/version\"\n",
                version_path.display()
            );
            let config: ServerConfig = serde_yaml::from_str(&yaml).unwrap();
            let client = SekaiClient::new(ServerRegion::Jp, config, None, None)
                .await
                .unwrap();
            client.refresh_version().await.unwrap();
            (client, dir)
        }

        fn session(id: &str, token: &str) -> Arc<AccountSession> {
            let s = Arc::new(AccountSession::new(AccountType::CP(SekaiAccountCP {
                user_id: id.to_string(),
                device_id: String::new(),
                credential: "c".to_string(),
                proxy_roles: vec![],
            })));
            s.set_session_token(Some(token.to_string()));
            s
        }

        #[tokio::test]
        async fn rotation_on_upgrade_still_refreshes_version_and_logs_in() {
            let (url, mock) = start(Mode::RotateOnError(StatusCode::UPGRADE_REQUIRED)).await;
            let (client, dir) = client(&url).await;
            client.sessions.write().push(session("1", "stale"));
            let result = client.get_game_api("/user/{userId}/thing", None).await;
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(result.unwrap().1, 200);
            assert_eq!(mock.version_fetches.load(Ordering::SeqCst), 1);
            assert_eq!(mock.logins.load(Ordering::SeqCst), 1);
            assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
            assert_eq!(client.data_version_header().as_deref(), Some("2.0.0.5"));
        }

        #[tokio::test]
        async fn rotation_on_forbidden_still_logs_in_once() {
            let (url, mock) = start(Mode::RotateOnError(StatusCode::FORBIDDEN)).await;
            let (client, dir) = client(&url).await;
            client.sessions.write().push(session("1", "stale"));
            let result = client.get_game_api("/user/{userId}/thing", None).await;
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(result.unwrap().1, 200);
            assert_eq!(mock.version_fetches.load(Ordering::SeqCst), 0);
            assert_eq!(mock.logins.load(Ordering::SeqCst), 1);
            assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn concurrent_expired_sessions_relogin_once() {
            assert_single_relogin(Mode::Expired).await;
        }

        #[tokio::test]
        async fn concurrent_rotating_errors_relogin_once() {
            assert_single_relogin(Mode::RotateOnError(StatusCode::FORBIDDEN)).await;
        }

        async fn assert_single_relogin(mode: Mode) {
            let (url, mock) = start(mode).await;
            let (client, dir) = client(&url).await;
            let client = Arc::new(client);
            client.sessions.write().push(session("1", "stale"));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let c = client.clone();
                handles.push(tokio::spawn(async move {
                    c.get_game_api("/user/{userId}/thing", None).await
                }));
            }
            for h in handles {
                let (body, status) = h.await.unwrap().unwrap();
                assert_eq!(status, 200);
                assert_eq!(body, json!({"ok": true}));
            }
            assert_eq!(
                mock.logins.load(Ordering::SeqCst),
                1,
                "one relogin for the burst"
            );
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[tokio::test]
        async fn futile_upgrade_recovery_closes_the_login_gate() {
            let (url, mock) = start(Mode::AlwaysUpgrade).await;
            let (client, dir) = client(&url).await;
            client.sessions.write().push(session("1", "fresh-x"));
            let first = client.get_game_api("/user/{userId}/thing", None).await;
            assert!(matches!(first, Err(AppError::UpgradeRequired)));
            assert_eq!(mock.logins.load(Ordering::SeqCst), 1);
            // The version from the login is kept, not reverted by the file.
            assert_eq!(client.data_version_header().as_deref(), Some("2.0.0.5"));
            assert!(client.login_gate_closed());

            let second = client.get_game_api("/user/{userId}/thing", None).await;
            assert!(matches!(second, Err(AppError::UpgradeRequired)));
            assert_eq!(
                mock.logins.load(Ordering::SeqCst),
                1,
                "a closed gate makes requests fail fast without logging in"
            );
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[tokio::test]
        async fn only_get_is_retried_on_network_errors() {
            // A listener that accepts and immediately drops every connection.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let accepted = Arc::new(AtomicU32::new(0));
            {
                let accepted = accepted.clone();
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                });
            }
            let (client, dir) = client(&url).await;
            let s = session("1", "fresh-x");
            let post = client
                .call_api(
                    &s,
                    "POST",
                    "/user/{userId}/thing",
                    Some(&json!({"a": 1})),
                    None,
                )
                .await;
            assert!(matches!(post, Err(AppError::NetworkError(_))));
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "POST is sent once");
            let get = client.get(&s, "/user/{userId}/thing", None).await;
            assert!(matches!(get, Err(AppError::NetworkError(_))));
            assert_eq!(accepted.load(Ordering::SeqCst), 3, "GET is retried once");
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[tokio::test]
        async fn version_file_rereads_never_take_back_login_versions() {
            let (client, dir) = client("http://127.0.0.1:1").await;
            let file = |data: &str| VersionInfo {
                app_version: "9.9.9".into(),
                app_hash: "h".into(),
                data_version: data.into(),
                asset_version: "2.0.0".into(),
                ..Default::default()
            };
            assert_eq!(client.data_version_header().as_deref(), Some("2.0.0.1"));
            client.update_version_headers_from_login(&super::super::LoginResponse {
                session_token: String::new(),
                data_version: "2.0.0.5".into(),
                asset_version: "2.0.1".into(),
                asset_hash: String::new(),
                suite_master_split_path: vec![],
                cdn_version: 0,
                user_registration: None,
            });
            client.update_version_headers(&file("2.0.0.1"));
            assert_eq!(
                client.data_version_header().as_deref(),
                Some("2.0.0.5"),
                "same file"
            );
            client.update_version_headers(&file("2.0.0.3"));
            assert_eq!(
                client.data_version_header().as_deref(),
                Some("2.0.0.5"),
                "older file"
            );
            client.update_version_headers(&file("2.0.0.9"));
            assert_eq!(
                client.data_version_header().as_deref(),
                Some("2.0.0.9"),
                "newer file"
            );
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[tokio::test]
        async fn session_selection_prefers_idle_accounts() {
            let (client, dir) = client("http://127.0.0.1:1").await;
            let busy = session("1", "t");
            let idle = session("2", "t");
            client.sessions.write().extend([busy.clone(), idle.clone()]);
            let _held = busy.lock_api().await;
            for _ in 0..6 {
                assert_eq!(client.get_session().unwrap().user_id(), "2");
            }
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn login_gate_backoff_doubles_and_caps() {
            let mut gate = LoginGate::default();
            let now = Instant::now();
            assert!(!gate.is_closed(now));
            assert_eq!(gate.note_futile(now), LOGIN_GATE_BASE);
            assert!(gate.is_closed(now));
            assert!(!gate.is_closed(now + LOGIN_GATE_BASE));
            assert_eq!(gate.note_futile(now), LOGIN_GATE_BASE * 2);
            for _ in 0..20 {
                gate.note_futile(now);
            }
            assert_eq!(gate.note_futile(now), LOGIN_GATE_MAX);
            gate.reset();
            assert!(!gate.is_closed(now));
        }
    }

    #[test]
    fn decode_custom_music_score_blob_text_decodes_base64_gzip_json() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(br#"{"MusicId":121,"NoteList":[{"id":1}]}"#)
            .unwrap();
        let compressed = encoder.finish().unwrap();
        let blob = base64::engine::general_purpose::STANDARD.encode(compressed);

        let decoded = SekaiClient::decode_custom_music_score_blob_text(&blob).unwrap();

        assert_eq!(decoded["MusicId"], 121);
        assert_eq!(decoded["NoteList"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn empty_candidate_keeps_active_session_pool() {
        let sessions = RwLock::new(vec![session("old", &[DEFAULT_PROXY_ROLE])]);
        let index = AtomicUsize::new(7);

        let result = replace_session_pool(&sessions, &index, Vec::new());

        assert_eq!(result, SessionPoolReplacement::EmptyCandidate { active: 1 });
        assert_eq!(sessions.read()[0].user_id(), "old");
        assert_eq!(index.load(Ordering::SeqCst), 7);
    }

    #[test]
    fn replacing_session_pool_resets_round_robin_index() {
        let sessions = RwLock::new(vec![session("old", &[DEFAULT_PROXY_ROLE])]);
        let index = AtomicUsize::new(7);

        let result = replace_session_pool(
            &sessions,
            &index,
            vec![session("new", &[DEFAULT_PROXY_ROLE])],
        );

        assert_eq!(result, SessionPoolReplacement::Replaced { active: 1 });
        assert_eq!(sessions.read()[0].user_id(), "new");
        assert_eq!(index.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn partial_success_candidate_replaces_old_session_pool() {
        let sessions = RwLock::new(vec![
            session("old-1", &[DEFAULT_PROXY_ROLE]),
            session("old-2", &[DEFAULT_PROXY_ROLE]),
        ]);
        let index = AtomicUsize::new(7);

        let result = replace_session_pool(
            &sessions,
            &index,
            vec![session("new", &[DEFAULT_PROXY_ROLE])],
        );

        assert_eq!(result, SessionPoolReplacement::Replaced { active: 1 });
        assert_eq!(sessions.read()[0].user_id(), "new");
        assert_eq!(index.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn incomplete_parse_never_replaces_session_pool() {
        assert!(should_wait_for_complete_parse(false));
        assert!(!should_wait_for_complete_parse(true));
    }

    #[test]
    fn recovery_backoff_caps_at_maximum_delay() {
        assert_eq!(
            next_recovery_delay(INITIAL_RECOVERY_DELAY),
            INITIAL_RECOVERY_DELAY * 2
        );
        assert_eq!(next_recovery_delay(MAX_RECOVERY_DELAY), MAX_RECOVERY_DELAY);
    }

    #[test]
    fn recovery_flag_guard_resets_flag_when_dropped() {
        let flag = Arc::new(AtomicBool::new(true));

        drop(RecoveryFlagGuard { flag: flag.clone() });

        assert!(!flag.load(Ordering::SeqCst));
    }

    #[test]
    fn recovery_claim_allows_only_one_worker() {
        let flag = AtomicBool::new(false);

        assert!(try_claim_recovery(&flag));
        assert!(!try_claim_recovery(&flag));
    }

    #[test]
    fn recovery_max_delay_is_45_seconds() {
        assert_eq!(MAX_RECOVERY_DELAY.as_secs(), 45);
    }

    #[test]
    fn handle_response_decrypts_encrypted_500_payload() {
        let cryptor = SekaiCryptor::from_hex(
            "00112233445566778899aabbccddeeff",
            "ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let payload = serde_json::json!({
            "errorCode": "session_or_ip_rejected",
            "result": "failed"
        });
        let encrypted = cryptor.pack(&payload).unwrap();

        let err = decode_response_with_cryptor::<serde_json::Value>(
            &cryptor,
            500,
            "application/octet-stream",
            &encrypted,
        )
        .unwrap_err();

        match err {
            AppError::Unknown { status, body } => {
                assert_eq!(status, 500);
                assert!(body.contains("session_or_ip_rejected"));
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn handle_response_handles_undecryptable_500_payload() {
        let cryptor = SekaiCryptor::from_hex(
            "00112233445566778899aabbccddeeff",
            "ffeeddccbbaa99887766554433221100",
        )
        .unwrap();

        let err = decode_response_with_cryptor::<serde_json::Value>(
            &cryptor,
            500,
            "application/octet-stream",
            b"not-valid-aes",
        )
        .unwrap_err();

        match err {
            AppError::Unknown { status, body } => {
                assert_eq!(status, 500);
                assert!(body.contains("undecrypted"));
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }
}

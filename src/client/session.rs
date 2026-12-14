use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

use super::account::{AccountType, SekaiAccount};

#[derive(Clone)]
pub struct AccountSession {
    pub account: Arc<Mutex<AccountType>>,
    pub session_token: Arc<Mutex<Option<String>>>,
    // Error responses can rotate the token too. Only a completed login counts
    // when deciding whether a concurrent request already recovered.
    login_generation: Arc<AtomicU64>,
    /// Serializes calls on this account: the game rotates the session token
    /// on every response, so two calls cannot share one token.
    api_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes re-logins of this account, so concurrent requests that all
    /// see an expired token log in once instead of each on its own. Taken
    /// before `api_lock` wherever both are held.
    login_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AccountSession {
    pub fn new(account: AccountType) -> Self {
        Self {
            account: Arc::new(Mutex::new(account)),
            session_token: Arc::new(Mutex::new(None)),
            login_generation: Arc::new(AtomicU64::new(0)),
            api_lock: Arc::new(tokio::sync::Mutex::new(())),
            login_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn user_id(&self) -> String {
        self.account.lock().user_id().to_string()
    }

    pub fn set_user_id(&self, user_id: String) {
        self.account.lock().set_user_id(user_id);
    }

    pub fn has_proxy_role(&self, role: &str) -> bool {
        self.account.lock().has_proxy_role(role)
    }

    pub async fn lock_api(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.api_lock.lock().await
    }

    pub async fn lock_login(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.login_lock.lock().await
    }

    /// Whether no call is running on this account right now. Only a hint for
    /// account selection (the real lock is taken later).
    pub fn is_idle(&self) -> bool {
        self.api_lock.try_lock().is_ok()
    }

    pub fn get_session_token(&self) -> Option<String> {
        self.session_token.lock().clone()
    }

    pub fn set_session_token(&self, token: Option<String>) {
        *self.session_token.lock() = token;
    }

    pub(super) fn login_generation(&self) -> u64 {
        self.login_generation.load(Ordering::Relaxed)
    }

    pub(super) fn record_login_success(&self) {
        self.login_generation.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dump_account(
        &self,
        protocol: crate::config::LoginProtocol,
    ) -> Result<Vec<u8>, crate::error::AppError> {
        self.account.lock().dump(protocol)
    }
}

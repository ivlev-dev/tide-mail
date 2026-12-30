use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use parking_lot::RwLock;
use rand_core::OsRng;
use uuid::Uuid;

use unicode_normalization::UnicodeNormalization;

use crate::config::AccountConfig;

#[derive(Debug, Clone)]
pub struct Account {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub password_hash: String,
}

#[derive(Debug, Clone)]
struct Token {
    account_id: String,
    expires_at: i64,
    issued_seq: u64,
}

#[derive(Debug, Clone)]
struct RefreshToken {
    account_id: String,
    expires_at: i64,
    issued_seq: u64,
}

pub const MAX_ACCOUNT_ID_LEN: usize = 254;
pub const MAX_PASSWORD_LEN: usize = 1024;
pub const MAX_REFRESH_TOKEN_LEN: usize = 128;
pub const MAX_DEVICE_ID_LEN: usize = 128;
pub const MAX_DEVICE_NAME_LEN: usize = 256;

const MAX_TOKENS_PER_ACCOUNT: usize = 1024;
const MAX_TOKENS_TOTAL: usize = 4096;
const MAX_REFRESH_TOKENS_PER_ACCOUNT: usize = 1024;
const MAX_REFRESH_TOKENS_TOTAL: usize = 4096;
const REFRESH_TTL_SECONDS: i64 = 30 * 24 * 3600;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("неверный email или пароль")]
    InvalidCredentials,
    #[error("токен недействителен или истёк")]
    InvalidToken,
    #[error("ошибка хеширования пароля: {0}")]
    Hash(String),
}

pub struct Registry {
    accounts: Vec<Account>,
    by_email: HashMap<String, usize>,
    tokens: RwLock<HashMap<String, Token>>,
    refresh_tokens: RwLock<HashMap<String, RefreshToken>>,
    token_ttl_seconds: i64,
    next_token_seq: AtomicU64,
    dummy_password_hash: String,
}

pub(crate) fn normalize_email(email: &str) -> String {
    email.nfc().collect::<String>().to_lowercase()
}

pub(crate) fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

impl Registry {
    pub fn new(configs: &[AccountConfig], token_ttl_hours: u64) -> Result<Arc<Self>, AuthError> {
        let mut accounts = Vec::with_capacity(configs.len());
        let mut by_email = HashMap::new();
        for (index, config) in configs.iter().enumerate() {
            let salt = SaltString::generate(&mut OsRng);
            let password_hash = Argon2::default()
                .hash_password(config.password.as_bytes(), &salt)
                .map_err(|error| AuthError::Hash(error.to_string()))?
                .to_string();
            let email = normalize_email(&config.email);
            accounts.push(Account {
                id: email.clone(),
                email: email.clone(),
                display_name: if config.name.is_empty() {
                    email.clone()
                } else {
                    config.name.clone()
                },
                password_hash,
            });
            by_email.insert(email, index);
        }
        let dummy_salt = SaltString::generate(&mut OsRng);
        let dummy_password_hash = Argon2::default()
            .hash_password(b"tide-dummy-password", &dummy_salt)
            .map_err(|error| AuthError::Hash(error.to_string()))?
            .to_string();
        Ok(Arc::new(Self {
            accounts,
            by_email,
            tokens: RwLock::new(HashMap::new()),
            refresh_tokens: RwLock::new(HashMap::new()),
            token_ttl_seconds: (token_ttl_hours as i64).saturating_mul(3600),
            next_token_seq: AtomicU64::new(1),
            dummy_password_hash,
        }))
    }

    pub fn account(&self, email: &str) -> Option<&Account> {
        if email.is_empty() || email.len() > MAX_ACCOUNT_ID_LEN {
            return None;
        }
        self.by_email
            .get(&normalize_email(email))
            .and_then(|index| self.accounts.get(*index))
    }

    pub fn account_by_id(&self, id: &str) -> Option<&Account> {
        if id.is_empty() || id.len() > MAX_ACCOUNT_ID_LEN {
            return None;
        }
        self.by_email
            .get(&normalize_email(id))
            .and_then(|index| self.accounts.get(*index))
    }

    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    #[cfg(test)]
    pub fn is_local(&self, email: &str) -> bool {
        self.account(email).is_some()
    }

    pub fn authenticate(&self, email: &str, password: &str) -> Result<Account, AuthError> {
        if email.is_empty()
            || email.len() > MAX_ACCOUNT_ID_LEN
            || password.is_empty()
            || password.len() > MAX_PASSWORD_LEN
        {
            return Err(AuthError::InvalidCredentials);
        }
        let Some(account) = self.account(email) else {
            self.verify_password(password, &self.dummy_password_hash)?;
            return Err(AuthError::InvalidCredentials);
        };
        let parsed = PasswordHash::new(&account.password_hash)
            .map_err(|error| AuthError::Hash(error.to_string()))?;
        if Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_err()
        {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(account.clone())
    }

    fn verify_password(&self, password: &str, hash: &str) -> Result<(), AuthError> {
        let parsed = PasswordHash::new(hash).map_err(|error| AuthError::Hash(error.to_string()))?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_| AuthError::InvalidCredentials)
    }

    pub fn issue_token(&self, account_id: &str) -> String {
        let token = Uuid::new_v4().to_string();
        let now = now_millis() / 1000;
        let expires_at = now + self.token_ttl_seconds;
        let issued_seq = self.next_token_seq.fetch_add(1, Ordering::Relaxed);
        let mut tokens = self.tokens.write();
        tokens.retain(|_, entry| entry.expires_at > now);
        let account_count = tokens
            .values()
            .filter(|entry| entry.account_id == account_id)
            .count();
        if account_count >= MAX_TOKENS_PER_ACCOUNT {
            if let Some(oldest) = tokens
                .iter()
                .filter(|(_, entry)| entry.account_id == account_id)
                .min_by_key(|(_, entry)| entry.issued_seq)
                .map(|(key, _)| key.clone())
            {
                tokens.remove(&oldest);
            }
        }
        while tokens.len() >= MAX_TOKENS_TOTAL {
            if let Some(oldest) = tokens
                .iter()
                .min_by_key(|(_, entry)| entry.issued_seq)
                .map(|(key, _)| key.clone())
            {
                tokens.remove(&oldest);
            } else {
                break;
            }
        }
        tokens.insert(
            token.clone(),
            Token {
                account_id: account_id.to_string(),
                expires_at,
                issued_seq,
            },
        );
        token
    }

    pub fn issue_refresh_token(&self, account_id: &str) -> String {
        let token = Uuid::new_v4().to_string();
        let now = now_millis() / 1000;
        let expires_at = now + REFRESH_TTL_SECONDS;
        let issued_seq = self.next_token_seq.fetch_add(1, Ordering::Relaxed);
        let mut tokens = self.refresh_tokens.write();
        tokens.retain(|_, entry| entry.expires_at > now);
        let account_count = tokens
            .values()
            .filter(|entry| entry.account_id == account_id)
            .count();
        if account_count >= MAX_REFRESH_TOKENS_PER_ACCOUNT {
            if let Some(oldest) = tokens
                .iter()
                .filter(|(_, entry)| entry.account_id == account_id)
                .min_by_key(|(_, entry)| entry.issued_seq)
                .map(|(key, _)| key.clone())
            {
                tokens.remove(&oldest);
            }
        }
        while tokens.len() >= MAX_REFRESH_TOKENS_TOTAL {
            if let Some(oldest) = tokens
                .iter()
                .min_by_key(|(_, entry)| entry.issued_seq)
                .map(|(key, _)| key.clone())
            {
                tokens.remove(&oldest);
            } else {
                break;
            }
        }
        tokens.insert(
            token.clone(),
            RefreshToken {
                account_id: account_id.to_string(),
                expires_at,
                issued_seq,
            },
        );
        token
    }

    pub fn refresh(&self, refresh_token: &str) -> Result<(String, String, Account), AuthError> {
        if refresh_token.is_empty() || refresh_token.len() > MAX_REFRESH_TOKEN_LEN {
            return Err(AuthError::InvalidToken);
        }
        let now = now_millis() / 1000;
        let account_id = {
            let mut tokens = self.refresh_tokens.write();
            let entry = tokens
                .get(refresh_token)
                .cloned()
                .ok_or(AuthError::InvalidToken)?;
            if entry.expires_at < now {
                tokens.remove(refresh_token);
                return Err(AuthError::InvalidToken);
            }
            tokens.remove(refresh_token);
            entry.account_id
        };
        let account = self
            .account_by_id(&account_id)
            .cloned()
            .ok_or(AuthError::InvalidToken)?;
        let token = self.issue_token(&account.id);
        let refresh = self.issue_refresh_token(&account.id);
        Ok((token, refresh, account))
    }

    pub fn revoke_account(&self, account_id: &str) {
        self.tokens
            .write()
            .retain(|_, entry| entry.account_id != account_id);
        self.refresh_tokens
            .write()
            .retain(|_, entry| entry.account_id != account_id);
    }

    pub fn validate_token(&self, token: &str) -> Result<Account, AuthError> {
        if token.is_empty() || token.len() > MAX_REFRESH_TOKEN_LEN {
            return Err(AuthError::InvalidToken);
        }
        let tokens = self.tokens.read();
        let entry = tokens.get(token).ok_or(AuthError::InvalidToken)?;
        if entry.expires_at < now_millis() / 1000 {
            return Err(AuthError::InvalidToken);
        }
        self.account_by_id(&entry.account_id)
            .cloned()
            .ok_or(AuthError::InvalidToken)
    }

    pub fn revoke_token(&self, token: &str) {
        self.tokens.write().remove(token);
    }

    pub fn token_ttl_seconds(&self) -> i64 {
        self.token_ttl_seconds
    }
}

pub fn now_millis() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Arc<Registry> {
        Registry::new(
            &[AccountConfig {
                email: "alice@example.com".into(),
                password: "secret".into(),
                name: "Alice".into(),
            }],
            1,
        )
        .unwrap()
    }

    #[test]
    fn authenticates_and_issues_tokens() {
        let registry = registry();
        let account = registry
            .authenticate("alice@example.com", "secret")
            .unwrap();
        assert_eq!(account.id, "alice@example.com");
        assert!(registry.authenticate("alice@example.com", "wrong").is_err());
        let token = registry.issue_token(&account.id);
        assert_eq!(
            registry.validate_token(&token).unwrap().email,
            "alice@example.com"
        );
        registry.revoke_token(&token);
        assert!(registry.validate_token(&token).is_err());
    }

    #[test]
    fn refreshes_tokens_once() {
        let registry = registry();
        let account = registry
            .authenticate("alice@example.com", "secret")
            .unwrap();
        let refresh = registry.issue_refresh_token(&account.id);
        let (token, next_refresh, account) = registry.refresh(&refresh).unwrap();
        assert_eq!(account.email, "alice@example.com");
        assert!(registry.validate_token(&token).is_ok());
        assert!(registry.refresh(&refresh).is_err());
        assert!(registry.refresh(&next_refresh).is_ok());
    }

    #[test]
    fn is_local_is_case_insensitive() {
        let registry = registry();
        assert!(registry.is_local("ALICE@example.com"));
        assert!(!registry.is_local("bob@example.com"));
    }

    #[test]
    fn normalizes_unicode_email() {
        assert_eq!(
            normalize_email("e\u{301}@Example.com"),
            "\u{e9}@example.com"
        );
    }

    #[test]
    fn rejects_oversized_credentials_and_unknown_accounts() {
        let registry = registry();
        let long_email = "a".repeat(MAX_ACCOUNT_ID_LEN + 1);
        assert!(matches!(
            registry.authenticate(&long_email, "secret"),
            Err(AuthError::InvalidCredentials)
        ));
        let long_password = "a".repeat(1024 * 1024);
        assert!(matches!(
            registry.authenticate("alice@example.com", &long_password),
            Err(AuthError::InvalidCredentials)
        ));
        assert!(registry.authenticate("alice@example.com", "").is_err());
        assert!(
            registry
                .authenticate("unknown@example.com", "secret")
                .is_err()
        );
    }

    #[test]
    fn rejects_oversized_refresh_token() {
        let registry = registry();
        let token = "a".repeat(MAX_REFRESH_TOKEN_LEN + 1);
        assert!(matches!(
            registry.refresh(&token),
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            registry.validate_token(&token),
            Err(AuthError::InvalidToken)
        ));
    }

    #[test]
    fn bounds_token_registry_growth() {
        let registry = registry();
        let account = registry
            .authenticate("alice@example.com", "secret")
            .unwrap();
        let mut refresh = registry.issue_refresh_token(&account.id);
        for _ in 0..1200 {
            let (token, next_refresh, _) = registry.refresh(&refresh).unwrap();
            assert!(registry.validate_token(&token).is_ok());
            refresh = next_refresh;
        }
        assert!(registry.tokens.read().len() <= MAX_TOKENS_PER_ACCOUNT);
        assert!(registry.refresh_tokens.read().len() <= MAX_REFRESH_TOKENS_PER_ACCOUNT);
        assert!(!registry.tokens.read().is_empty());
        assert!(!registry.refresh_tokens.read().is_empty());
    }
}

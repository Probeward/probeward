//! Password hashing (Argon2id, PHC strings) and the password policy.

use crate::config::PasswordCost;
use crate::error::FieldError;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};

pub const MIN_LENGTH: usize = 12;
/// Argon2 cost grows with input length only marginally, but a cap keeps request bodies sane.
pub const MAX_LENGTH: usize = 256;

/// Check a new password against the policy. Messages never quote the password.
pub fn check_policy(username: &str, password: &str, field: &str) -> Result<(), FieldError> {
    let len = password.chars().count();
    if len < MIN_LENGTH {
        return Err(FieldError::new(
            field,
            format!("must be at least {MIN_LENGTH} characters"),
        ));
    }
    if len > MAX_LENGTH {
        return Err(FieldError::new(
            field,
            format!("must be at most {MAX_LENGTH} characters"),
        ));
    }
    let lower = password.to_lowercase();
    let user = username.trim().to_lowercase();
    if !user.is_empty() && lower.contains(&user) {
        return Err(FieldError::new(field, "must not contain the username"));
    }
    if password
        .chars()
        .all(|c| c == password.chars().next().unwrap_or(' '))
    {
        return Err(FieldError::new(field, "must not be one repeated character"));
    }
    Ok(())
}

/// Hashes and verifies passwords with fixed cost parameters.
#[derive(Clone, Debug)]
pub struct PasswordHashing {
    params: Params,
    /// A hash of a random password with the same parameters, verified against when the user
    /// does not exist so that an unknown username takes about as long as a wrong password.
    dummy: String,
}

impl PasswordHashing {
    pub fn new(cost: PasswordCost) -> Result<Self, String> {
        let params = Params::new(cost.memory_kib, cost.iterations, cost.parallelism, None)
            .map_err(|e| format!("invalid Argon2 parameters: {e}"))?;
        let mut h = PasswordHashing {
            params,
            dummy: String::new(),
        };
        let mut random = [0u8; 24];
        getrandom::fill(&mut random).map_err(|e| format!("no system randomness: {e}"))?;
        h.dummy = h.hash(&crate::auth::token::hex(&random))?;
        Ok(h)
    }

    fn argon2(&self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    /// A PHC string such as `$argon2id$v=19$m=19456,t=2,p=1$...`.
    pub fn hash(&self, password: &str) -> Result<String, String> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("no system randomness: {e}"))?;
        self.argon2()
            .hash_password_with_salt(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| format!("password hashing failed: {e}"))
    }

    /// True if `password` matches the stored PHC string. The cost parameters come from the
    /// stored hash, so hashes made with older parameters still verify.
    pub fn verify(&self, password: &str, phc: &str) -> bool {
        self.argon2()
            .verify_password(password.as_bytes(), phc)
            .is_ok()
    }

    /// Spend the time of one verification without a user.
    pub fn verify_dummy(&self, password: &str) {
        let _ = self.verify(password, &self.dummy);
    }

    /// Run [`PasswordHashing::hash`] off the async executor.
    pub async fn hash_blocking(&self, password: String) -> Result<String, String> {
        let h = self.clone();
        tokio::task::spawn_blocking(move || h.hash(&password))
            .await
            .map_err(|e| format!("hashing task failed: {e}"))?
    }

    /// Run [`PasswordHashing::verify`] off the async executor. `None` phc burns the time of a
    /// verification and answers false.
    pub async fn verify_blocking(&self, password: String, phc: Option<String>) -> bool {
        let h = self.clone();
        tokio::task::spawn_blocking(move || match phc {
            Some(p) => h.verify(&password, &p),
            None => {
                h.verify_dummy(&password);
                false
            }
        })
        .await
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_verify_and_are_salted() {
        let h = PasswordHashing::new(PasswordCost::for_tests()).unwrap();
        let a = h.hash("correct horse battery").unwrap();
        let b = h.hash("correct horse battery").unwrap();
        assert!(a.starts_with("$argon2id$v=19$"));
        assert_ne!(a, b);
        assert!(h.verify("correct horse battery", &a));
        assert!(!h.verify("wrong horse battery", &a));
        assert!(!h.verify("anything", "not a phc string"));
        // A hash with different parameters still verifies.
        let other = PasswordHashing::new(PasswordCost {
            memory_kib: 512,
            iterations: 2,
            parallelism: 1,
        })
        .unwrap();
        assert!(h.verify(
            "x".repeat(12).as_str(),
            &other.hash(&"x".repeat(12)).unwrap()
        ));
    }

    #[test]
    fn policy() {
        assert!(check_policy("alice", "short", "password").is_err());
        assert!(check_policy("alice", "xxalicexxxxxxx", "password").is_err());
        assert!(check_policy("alice", "ALICE-is-my-name", "password").is_err());
        assert!(check_policy("alice", "aaaaaaaaaaaaaaa", "password").is_err());
        assert!(check_policy("alice", "a fine long passphrase", "password").is_ok());
        let e = check_policy("alice", "short", "new_password").unwrap_err();
        assert_eq!(e.field, "new_password");
        assert!(!e.message.contains("short"));
    }
}

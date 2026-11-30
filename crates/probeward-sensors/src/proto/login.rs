use std::fmt;

/// A user name and password for a mail or file transfer service. Debug output never shows
/// either, so a request that carries one can be logged.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(<redacted>)")
    }
}

impl Login {
    /// A login that cannot be sent in a line-based protocol: a line break would end the command
    /// and let the rest be read as another one.
    pub fn is_sendable(&self) -> bool {
        !self.username.is_empty()
            && !self.username.chars().any(char::is_control)
            && !self.password.chars().any(|c| c.is_control())
    }
}

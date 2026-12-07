//! Taking credential values out of what a Warden sends before anything is stored.
//!
//! The Warden's broker already scrubs what the harness sees and says. The core does it again,
//! against the very values it released for the session, so a broker bug or a harness that
//! echoes a password still never puts one in the database. What was found is counted on the
//! session and never logged.

use probeward_model::Credential;
use zeroize::Zeroizing;

pub const REDACTED: &str = "[redacted]";

/// Lines of a private key at least this long are secrets on their own: a harness may quote
/// one line of a key it read.
pub const MIN_KEY_LINE_CHARS: usize = 16;

/// Every value of a credential that must never be stored: passwords, secrets, private keys and
/// each of their lines of [`MIN_KEY_LINE_CHARS`] or more, passphrases. User names, protocols and
/// certificates are not secret.
pub fn secret_strings(c: &Credential) -> Vec<Zeroizing<String>> {
    let mut out: Vec<Zeroizing<String>> = Vec::new();
    let mut add = |s: &str| {
        if !s.is_empty() {
            out.push(Zeroizing::new(s.to_owned()));
        }
    };
    let add_key = |k: &str, add: &mut dyn FnMut(&str)| {
        add(k);
        for line in k.lines() {
            let line = line.trim();
            // The armour lines say only what kind of key it is, and redacting them would hide
            // every mention of a key type in the report.
            if line.chars().count() >= MIN_KEY_LINE_CHARS && !line.starts_with("-----") {
                add(line);
            }
        }
    };
    match c {
        Credential::SnmpV2c { community } => add(community),
        Credential::SnmpV3 {
            auth_password,
            priv_password,
            ..
        } => {
            for p in [auth_password, priv_password].into_iter().flatten() {
                add(p);
            }
        }
        Credential::SshPassword { password, .. } => add(password),
        Credential::SshKey {
            private_key,
            passphrase,
            ..
        } => {
            add_key(private_key, &mut add);
            if let Some(p) = passphrase {
                add(p);
            }
        }
        Credential::Smtp { password, .. }
        | Credential::Login { password, .. }
        | Credential::Vsphere { password, .. }
        | Credential::Windows { password, .. } => add(password),
        Credential::Secret { value } => add(value),
        // The authority is public; only the token is a secret.
        Credential::Kubernetes { token, .. } => add(token),
        Credential::Radius {
            shared_secret,
            password,
            ..
        } => {
            add(shared_secret);
            add(password);
        }
        Credential::TlsClient { private_key, .. } => add_key(private_key, &mut add),
        Credential::Aws {
            secret_access_key,
            session_token,
            ..
        } => {
            add(secret_access_key);
            if let Some(t) = session_token {
                add(t);
            }
        }
    }
    out
}

/// The secrets of one session, longest first so a whole key goes before one of its lines.
#[derive(Default)]
pub struct Scrubber {
    secrets: Vec<Zeroizing<String>>,
}

impl Scrubber {
    pub fn new<'a>(credentials: impl IntoIterator<Item = &'a Credential>) -> Scrubber {
        let mut secrets: Vec<Zeroizing<String>> =
            credentials.into_iter().flat_map(secret_strings).collect();
        secrets.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_str().cmp(b.as_str()))
        });
        secrets.dedup_by(|a, b| a.as_str() == b.as_str());
        Scrubber { secrets }
    }

    /// `text` with every secret replaced, and how many replacements were made.
    pub fn scrub(&self, text: &str) -> (String, usize) {
        let mut out = text.to_owned();
        let mut n = 0;
        for s in &self.secrets {
            let found = out.matches(s.as_str()).count();
            if found > 0 {
                n += found;
                out = out.replace(s.as_str(), REDACTED);
            }
        }
        (out, n)
    }

    /// Scrubs in place and adds to `count`.
    pub fn scrub_into(&self, text: &mut String, count: &mut usize) {
        let (clean, n) = self.scrub(text);
        if n > 0 {
            *text = clean;
            *count += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n\
        short\n\
        QyNTUxOQAAACBkZXZpY2Uta2V5LWZvci10ZXN0aW5n\n\
        -----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn a_password_a_key_its_long_lines_and_the_passphrase_are_secret() {
        let c = Credential::SshKey {
            username: "deploy".into(),
            private_key: KEY.into(),
            passphrase: Some("open sesame".into()),
        };
        let s: Vec<String> = secret_strings(&c).iter().map(|s| s.to_string()).collect();
        assert!(s.contains(&KEY.to_owned()));
        assert!(s.contains(&"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ".to_owned()));
        assert!(s.contains(&"open sesame".to_owned()));
        assert!(!s.contains(&"short".to_owned()));
        // The whole key is one secret; no armour line is one on its own.
        assert!(
            !s.iter()
                .any(|x| x.starts_with("-----") && !x.contains('\n'))
        );
        assert!(!s.contains(&"deploy".to_owned()));
    }

    #[test]
    fn every_occurrence_is_replaced_and_counted() {
        let pw = Credential::SshPassword {
            username: "root".into(),
            password: "hunter2-canary".into(),
        };
        let key = Credential::SshKey {
            username: "root".into(),
            private_key: KEY.into(),
            passphrase: None,
        };
        let sc = Scrubber::new([&pw, &key]);
        let text = format!(
            "tried hunter2-canary twice: hunter2-canary\n{KEY}\nand one line \
             QyNTUxOQAAACBkZXZpY2Uta2V5LWZvci10ZXN0aW5n"
        );
        let (clean, n) = sc.scrub(&text);
        assert_eq!(n, 4);
        assert!(!clean.contains("hunter2-canary"));
        assert!(!clean.contains("QyNTUxOQAAACBkZXZpY2Uta2V5LWZvci10ZXN0aW5n"));
        assert!(!clean.contains("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"));
        assert_eq!(clean.matches(REDACTED).count(), 4);
        assert_eq!(sc.scrub("nothing here"), ("nothing here".to_owned(), 0));
    }
}

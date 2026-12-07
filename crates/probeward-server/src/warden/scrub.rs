//! The one scrubber every string passes through before it leaves the broker, towards the harness
//! or towards the core: tool results, events, the report and failure reasons.
//!
//! It replaces, in this order: the secret values of the session's credentials (passwords,
//! passphrases, private keys whole and line by line), private key blocks of any kind, the values
//! of `password=` style assignments, bearer and basic authorisation values, the password of a URL
//! with `user:password@`, and the usual shapes of cloud and service access keys. Each becomes
//! `[redacted]`. It errs towards redacting too much: a word that only looks like a secret costs a
//! little readability, a secret that slips through costs a credential.

use probeward_model::Credential;
use regex::Regex;
use std::sync::LazyLock;
use zeroize::Zeroizing;

pub const REDACTED: &str = "[redacted]";

/// Lines of a private key shorter than this are not replaced on their own: the last line of a
/// base64 body can be a few characters, and replacing those everywhere would blank out ordinary
/// text. The whole key and the block rule still catch them in place.
const MIN_KEY_LINE: usize = 8;

/// A cut piece of a secret at the very end of a text shorter than this is not looked for.
const MIN_TAIL_PREFIX: usize = 4;

static KEY_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
    )
    .expect("a fixed pattern compiles")
});

/// `Authorization: Bearer x`, `Proxy-Authorization: Basic x`, also inside JSON and header dumps.
static AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:proxy-)?authorization"?\s*[:=]\s*"?(?:(?:bearer|basic|token|digest|negotiate|ntlm)\s+)?)([^\s",;]+)"#,
    )
    .expect("a fixed pattern compiles")
});

/// A bearer token on its own, as in `curl -H "..."` or a stack trace.
static BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})").expect("a fixed pattern compiles")
});

/// `password=x`, `db_passwd: x`, `"api_key": "x"`, `PGPASSWORD=x`, `client_secret=x`.
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|accountkey|credentials?)[A-Za-z0-9_.-]*"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)"#,
    )
    .expect("a fixed pattern compiles")
});

/// `--password x`, `-p x` is too common a flag to treat this way and is left alone.
static FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(--(?:password|passwd|passphrase|token|secret|api-key|apikey)\s+)(\S+)")
        .expect("a fixed pattern compiles")
});

/// `scheme://user:password@host`: the password goes, the rest stays.
static URL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]*:)([^/\s@]+)(@)")
        .expect("a fixed pattern compiles")
});

/// Shapes of access keys that mean something on their own, without a name beside them: cloud
/// access key ids, API keys of a few large platforms, chat and source hosting tokens, and the
/// Warden's own token.
static KEY_SHAPES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{20,}|pww_[A-Za-z0-9_-]{8,})",
    )
    .expect("a fixed pattern compiles")
});

/// The scrubber of one session. Holds the secret values it looks for in memory only, wiped when
/// it is dropped.
#[derive(Default)]
pub struct Scrubber {
    /// Longest first, so a secret that contains another is replaced whole.
    secrets: Vec<Zeroizing<String>>,
}

impl Scrubber {
    pub fn new() -> Scrubber {
        Scrubber::default()
    }

    /// Look for `value` from now on. Empty values are ignored; anything else, however short,
    /// is replaced wherever it appears.
    pub fn add_secret(&mut self, value: &str) {
        if value.is_empty() || self.secrets.iter().any(|s| s.as_str() == value) {
            return;
        }
        self.secrets.push(Zeroizing::new(value.to_owned()));
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    /// A private key or other multi-line secret: whole, and each of its lines that is long
    /// enough to be recognised on its own, since a log may print one line of it.
    pub fn add_multiline_secret(&mut self, value: &str) {
        self.add_secret(value);
        self.add_secret(value.trim());
        for line in value.lines() {
            let line = line.trim();
            if line.len() >= MIN_KEY_LINE && !line.starts_with("-----") {
                self.add_secret(line);
            }
        }
    }

    /// Every secret value of a credential. User names are not secret and stay readable.
    pub fn add_credential(&mut self, c: &Credential) {
        match c {
            Credential::SshPassword { password, .. } => self.add_secret(password),
            Credential::SshKey {
                private_key,
                passphrase,
                ..
            } => {
                self.add_multiline_secret(private_key);
                if let Some(p) = passphrase {
                    self.add_secret(p);
                }
            }
            Credential::SnmpV2c { community } => self.add_secret(community),
            Credential::SnmpV3 {
                auth_password,
                priv_password,
                ..
            } => {
                for p in [auth_password, priv_password].into_iter().flatten() {
                    self.add_secret(p);
                }
            }
            Credential::Smtp { password, .. }
            | Credential::Login { password, .. }
            | Credential::Windows { password, .. }
            | Credential::Vsphere { password, .. } => self.add_secret(password),
            Credential::Secret { value } => self.add_multiline_secret(value),
            // The authority is public; only the token is a secret.
            Credential::Kubernetes { token, .. } => self.add_secret(token),
            Credential::Radius {
                shared_secret,
                password,
                ..
            } => {
                self.add_secret(shared_secret);
                self.add_secret(password);
            }
            Credential::TlsClient { private_key, .. } => self.add_multiline_secret(private_key),
            Credential::Aws {
                secret_access_key,
                session_token,
                ..
            } => {
                self.add_secret(secret_access_key);
                if let Some(t) = session_token {
                    self.add_secret(t);
                }
            }
        }
    }

    /// The text with every secret and every secret-shaped value replaced.
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for s in &self.secrets {
            if out.contains(s.as_str()) {
                out = out.replace(s.as_str(), REDACTED);
            }
        }
        let out = KEY_BLOCK.replace_all(&out, REDACTED);
        let out = AUTH_HEADER.replace_all(&out, |c: &regex::Captures<'_>| {
            format!("{}{REDACTED}", &c[1])
        });
        let out = BEARER.replace_all(&out, |c: &regex::Captures<'_>| {
            format!("{}{REDACTED}", &c[1])
        });
        let out = ASSIGNMENT.replace_all(&out, |c: &regex::Captures<'_>| {
            format!("{}{REDACTED}", &c[1])
        });
        let out = FLAG.replace_all(&out, |c: &regex::Captures<'_>| {
            format!("{}{REDACTED}", &c[1])
        });
        let out = URL_PASSWORD.replace_all(&out, |c: &regex::Captures<'_>| {
            format!("{}{REDACTED}{}", &c[1], &c[3])
        });
        KEY_SHAPES.replace_all(&out, REDACTED).into_owned()
    }

    /// For output that was cut before it reached the Warden (the SSH client keeps at most a
    /// megabyte): a secret cut in half at the very end would not match whole, so a tail that is
    /// the beginning of a secret goes too. Then [`Scrubber::scrub`].
    pub fn scrub_cut(&self, text: &str) -> String {
        let mut end = text.len();
        for s in &self.secrets {
            let s = s.as_str();
            let mut k = s.len().saturating_sub(1).min(text.len());
            while k >= MIN_TAIL_PREFIX {
                if s.is_char_boundary(k) && text.ends_with(&s[..k]) {
                    end = end.min(text.len() - k);
                    break;
                }
                k -= 1;
            }
        }
        if end < text.len() {
            let mut t = text[..end].to_owned();
            t.push_str(REDACTED);
            self.scrub(&t)
        } else {
            self.scrub(text)
        }
    }
}

/// `text` cut to at most `max` bytes on a character boundary, keeping the start.
pub fn cut_head(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// `text` cut to at most `max` bytes on a character boundary, keeping the end.
pub fn cut_tail(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    (&text[start..], true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
        b3BlbnNzaC1rZXktdjEAAAAAQ2FuYXJ5S2V5Tm90UmVhbEJ1dExvbmdFbm91Z2g=\n\
        Q2FuYXJ5S2V5U2Vjb25kTGluZU5vdFJlYWxFaXRoZXJBdEFsbDEyMzQ1Ng==\n\
        AAAA\n\
        -----END OPENSSH PRIVATE KEY-----\n";

    fn session() -> Scrubber {
        let mut s = Scrubber::new();
        s.add_credential(&Credential::SshPassword {
            username: "monitor".into(),
            password: "Canary-Pw-41x".into(),
        });
        s.add_credential(&Credential::SshKey {
            username: "monitor".into(),
            private_key: KEY.into(),
            passphrase: Some("canary passphrase".into()),
        });
        s
    }

    #[test]
    fn the_session_secrets_go_wherever_they_are() {
        let s = session();
        let out = s.scrub("login monitor with Canary-Pw-41x failed; phrase canary passphrase!");
        assert_eq!(
            out,
            "login monitor with [redacted] failed; phrase [redacted]!"
        );
    }

    #[test]
    fn a_private_key_goes_whole_and_line_by_line() {
        let s = session();
        assert!(!s.scrub(KEY).contains("b3BlbnNz"));
        let line =
            "debug: read Q2FuYXJ5S2V5U2Vjb25kTGluZU5vdFJlYWxFaXRoZXJBdEFsbDEyMzQ1Ng== from disk";
        assert_eq!(s.scrub(line), "debug: read [redacted] from disk");
    }

    #[test]
    fn any_private_key_block_goes_even_a_foreign_or_cut_one() {
        let s = Scrubber::new();
        let text = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nxyz\n-----END RSA PRIVATE KEY-----\nafter";
        assert_eq!(s.scrub(text), "before\n[redacted]\nafter");
        let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----";
        assert_eq!(s.scrub(pgp), "[redacted]");
        let cut = "x -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        assert_eq!(s.scrub(cut), "x [redacted]");
        let public = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----";
        assert_eq!(s.scrub(public), public);
    }

    #[test]
    fn assignments_keep_their_name() {
        let s = Scrubber::new();
        for (input, want) in [
            ("password=hunter2", "password=[redacted]"),
            ("db_passwd: hunter2", "db_passwd: [redacted]"),
            ("PGPASSWORD=hunter2 psql", "PGPASSWORD=[redacted] psql"),
            ("secret = 's p a c e'", "secret = [redacted]"),
            (
                r#"{"api_key": "abc123", "x": 1}"#,
                r#"{"api_key": [redacted], "x": 1}"#,
            ),
            ("token=abc&next=1", "token=[redacted]&next=1"),
            ("API-KEY: abc", "API-KEY: [redacted]"),
            ("client_secret=xyz", "client_secret=[redacted]"),
            (
                "mysql --password hunter2 -u x",
                "mysql --password [redacted] -u x",
            ),
        ] {
            assert_eq!(s.scrub(input), want, "{input}");
        }
    }

    #[test]
    fn authorisation_headers_lose_their_value() {
        let s = Scrubber::new();
        assert_eq!(
            s.scrub("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.x"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(
            s.scrub("proxy-authorization: Basic dXNlcjpwYXNz"),
            "proxy-authorization: Basic [redacted]"
        );
        assert_eq!(
            s.scrub(r#"{"Authorization":"Basic dXNlcjpwYXNz"}"#),
            r#"{"Authorization":"Basic [redacted]"}"#
        );
        assert_eq!(
            s.scrub("curl -H 'bearer abcdefgh12345'"),
            "curl -H 'bearer [redacted]'"
        );
    }

    #[test]
    fn a_url_keeps_its_user_and_loses_its_password() {
        let s = Scrubber::new();
        assert_eq!(
            s.scrub("connecting to postgres://app:s3cr3t@db.example.org:5432/shop"),
            "connecting to postgres://app:[redacted]@db.example.org:5432/shop"
        );
        assert_eq!(
            s.scrub("https://example.org/a:b@c"),
            "https://example.org/a:b@c"
        );
    }

    #[test]
    fn access_key_shapes_go() {
        let s = Scrubber::new();
        for key in [
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyA-1234567890abcdefghijklmnopqrstu",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "xoxb-1234567890-abcdefghij",
            "sk-abcdefghijklmnopqrstuvwx",
            "glpat-abcdefghijklmnopqrstu",
            "pww_abcdefghijkl",
        ] {
            let out = s.scrub(&format!("key {key} end"));
            assert_eq!(out, "key [redacted] end", "{key}");
        }
    }

    #[test]
    fn ordinary_output_is_left_alone() {
        let s = session();
        let text = "Filesystem Size Used Avail Use% Mounted on\n/dev/sda1 20G 5G 15G 25% /\n\
                    nginx.service - A high performance web server\n   Active: active (running)";
        assert_eq!(s.scrub(text), text);
    }

    #[test]
    fn a_secret_cut_at_the_end_goes_too() {
        let s = session();
        assert_eq!(
            s.scrub_cut("the log said Canary-P"),
            "the log said [redacted]"
        );
        assert_eq!(s.scrub_cut("ends with Can"), "ends with Can");
    }

    #[test]
    fn the_scrubber_never_panics() {
        let s = session();
        let rng = ring::rand::SystemRandom::new();
        for len in [0usize, 1, 7, 64, 513, 4096] {
            for _ in 0..50 {
                let mut buf = vec![0u8; len];
                ring::rand::SecureRandom::fill(&rng, &mut buf).expect("random");
                let text = String::from_utf8_lossy(&buf);
                let _ = s.scrub(&text);
                let _ = s.scrub_cut(&text);
                let _ = cut_head(&text, len / 2);
                let _ = cut_tail(&text, len / 3);
            }
        }
        for weird in [
            "-----BEGIN",
            "password=",
            "://:@",
            "Bearer ",
            "\u{0}\u{ffff}é",
        ] {
            let _ = s.scrub(weird);
            let _ = s.scrub_cut(weird);
        }
    }

    #[test]
    fn cuts_respect_characters() {
        assert_eq!(cut_head("ééé", 3), ("é", true));
        assert_eq!(cut_tail("ééé", 3), ("é", true));
        assert_eq!(cut_head("abc", 5), ("abc", false));
    }
}

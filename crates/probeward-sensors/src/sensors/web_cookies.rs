//! The cookies one transaction keeps between its requests.
//!
//! The jar lives for one poll and is never stored, so no session outlives it. It follows the
//! rules of RFC 6265 that matter for a test of a login: host-only and domain cookies, paths,
//! `Secure`, `Max-Age` and `Expires` (a cookie set in the past is a deletion). It does not know
//! the public suffix list, so a cookie with a `Domain` of a whole suffix is accepted by the
//! host it came from. Values are never shown anywhere: the `Debug` output counts them.

use url::Url;

const MAX_COOKIES: usize = 100;
const MAX_COOKIE_BYTES: usize = 4096;

#[derive(Clone)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    /// Unix seconds; `None` for a session cookie.
    expires: Option<i64>,
}

#[derive(Default)]
pub(crate) struct CookieJar {
    cookies: Vec<Cookie>,
}

impl std::fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CookieJar({} cookies)", self.cookies.len())
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    request_path == cookie_path
        || (request_path.starts_with(cookie_path)
            && (cookie_path.ends_with('/')
                || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}

fn default_path(request_path: &str) -> String {
    match request_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(i) => request_path[..i].to_owned(),
    }
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[')
}

impl CookieJar {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Remember what a `Set-Cookie` header says, as the response to a request for `url`. A
    /// header that cannot be read, or that names another site, is ignored.
    pub(crate) fn store(&mut self, url: &Url, header: &str, now: i64) {
        let mut parts = header.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            return;
        };
        let (name, value) = (name.trim(), value.trim().trim_matches('"'));
        if name.is_empty()
            || name.chars().any(|c| c.is_control() || c == ' ')
            || name.len() + value.len() > MAX_COOKIE_BYTES
        {
            return;
        }
        let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
            return;
        };
        let mut domain = None;
        let mut path = None;
        let mut secure = false;
        let mut max_age = None;
        let mut expires = None;
        for attr in parts {
            let (k, v) = attr.split_once('=').unwrap_or((attr, ""));
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "domain" => {
                    domain = Some(v.trim_start_matches('.').to_ascii_lowercase())
                        .filter(|d| !d.is_empty());
                }
                "path" if v.starts_with('/') => path = Some(v.to_owned()),
                "secure" => secure = true,
                "max-age" => max_age = v.parse::<i64>().ok(),
                "expires" => {
                    expires = chrono::DateTime::parse_from_rfc2822(v)
                        .ok()
                        .map(|d| d.timestamp());
                }
                _ => {}
            }
        }
        let (domain, host_only) = match domain {
            Some(d) if domain_matches(&host, &d) && !is_ip(&host) => (d, false),
            // A `Domain` the host does not belong to, or on an address: not accepted as a
            // domain cookie. An address keeps the cookie to itself.
            Some(d) if d != host => return,
            _ => (host, true),
        };
        let expires = match max_age {
            Some(n) if n <= 0 => Some(now - 1),
            Some(n) => Some(now.saturating_add(n)),
            None => expires,
        };
        let path = path.unwrap_or_else(|| default_path(url.path()));
        self.cookies
            .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
        if expires.is_some_and(|e| e <= now) || self.cookies.len() >= MAX_COOKIES {
            return;
        }
        self.cookies.push(Cookie {
            name: name.to_owned(),
            value: value.to_owned(),
            domain,
            host_only,
            path,
            secure,
            expires,
        });
    }

    /// The `Cookie` header value for a request to `url`, if any cookie applies.
    pub(crate) fn header_for(&self, url: &Url, now: i64) -> Option<String> {
        let host = url.host_str()?.to_ascii_lowercase();
        let https = url.scheme() == "https";
        let mut hits: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                (if c.host_only {
                    c.domain == host
                } else {
                    domain_matches(&host, &c.domain)
                }) && path_matches(url.path(), &c.path)
                    && (https || !c.secure)
                    && c.expires.is_none_or(|e| e > now)
            })
            .collect();
        if hits.is_empty() {
            return None;
        }
        // The longest path first, as browsers send them.
        hits.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        Some(
            hits.iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).expect("url")
    }

    #[test]
    fn a_cookie_goes_back_to_its_host_and_path_only() {
        let mut jar = CookieJar::default();
        jar.store(
            &u("http://app.example.org/realms/x/auth"),
            "sid=abc; Path=/realms/x/; HttpOnly",
            100,
        );
        jar.store(&u("http://app.example.org/a/b"), "t=1", 100);
        assert_eq!(
            jar.header_for(&u("http://app.example.org/realms/x/login"), 100)
                .as_deref(),
            Some("sid=abc")
        );
        assert_eq!(
            jar.header_for(&u("http://app.example.org/realms/y/login"), 100),
            None
        );
        // The default path of `/a/b` is `/a`.
        assert_eq!(
            jar.header_for(&u("http://app.example.org/a/c"), 100)
                .as_deref(),
            Some("t=1")
        );
        assert_eq!(
            jar.header_for(&u("http://other.example.org/a/c"), 100),
            None
        );
        assert_eq!(jar.len(), 2);
    }

    #[test]
    fn domain_secure_and_expiry_rules() {
        let mut jar = CookieJar::default();
        let at = u("https://www.example.org/");
        jar.store(&at, "d=1; Domain=.example.org; Path=/; Secure", 100);
        jar.store(&at, "e=1; Max-Age=10", 100);
        jar.store(&at, "other=1; Domain=example.com", 100);
        assert_eq!(
            jar.header_for(&u("https://api.example.org/x"), 105)
                .as_deref(),
            Some("d=1")
        );
        assert_eq!(jar.header_for(&u("http://api.example.org/x"), 105), None);
        assert_eq!(
            jar.header_for(&u("https://www.example.org/"), 105)
                .as_deref(),
            Some("d=1; e=1")
        );
        // After its Max-Age a cookie is gone, and a cookie set in the past deletes.
        assert_eq!(
            jar.header_for(&u("https://www.example.org/"), 111)
                .as_deref(),
            Some("d=1")
        );
        jar.store(
            &at,
            "d=gone; Domain=example.org; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            200,
        );
        assert_eq!(jar.header_for(&u("https://www.example.org/"), 201), None);
    }

    #[test]
    fn a_cookie_on_an_address_stays_with_that_address() {
        let mut jar = CookieJar::default();
        jar.store(&u("http://192.0.2.7:8080/a"), "s=1; Domain=192.0.2.7", 0);
        assert_eq!(
            jar.header_for(&u("http://192.0.2.7:9090/a"), 0).as_deref(),
            Some("s=1")
        );
        assert_eq!(jar.header_for(&u("http://192.0.2.8/a"), 0), None);
    }

    #[test]
    fn debug_never_shows_a_value() {
        let mut jar = CookieJar::default();
        jar.store(&u("http://h.example.org/"), "sid=SECRETVALUE", 0);
        assert!(!format!("{jar:?}").contains("SECRETVALUE"));
    }
}

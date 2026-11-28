//! What a device host name may be.
//!
//! Sensors put the host name into URLs and protocol targets and connect to the device's stored
//! address. That address is what the credential reach rules check, so the host name must never
//! be able to name another place to connect to: no IP address in any spelling a URL parser
//! accepts, no user information, port, path or anything else a URL would read as structure.

/// The longest DNS name, without a trailing dot.
pub const MAX_HOSTNAME_CHARS: usize = 253;

const MAX_LABEL_CHARS: usize = 63;

/// The rule for a device host name, as a field error message on failure.
///
/// Accepted: dot-separated labels of ASCII letters, digits, hyphens and underscores, with an
/// optional trailing dot. Underscores are not valid in DNS host names but appear in real
/// Windows and internal names and cannot change where a URL points.
///
/// Refused: anything a URL parser would read as an IP address (dotted, decimal, octal and
/// hexadecimal IPv4, IPv6 with or without brackets), and anything with characters outside the
/// labels, such as `@`, `:`, `/`, `\`, `#`, `?`, whitespace or control characters.
pub fn check_hostname(name: &str) -> Result<(), &'static str> {
    const SHAPE: &str = "must be a DNS name of letters, digits, hyphens and dots, \
         without a port, user name or path";
    let body = name.strip_suffix('.').unwrap_or(name);
    if body.is_empty() || body.len() > MAX_HOSTNAME_CHARS {
        return Err("must be 1 to 253 characters");
    }
    let mut last = "";
    for label in body.split('.') {
        if label.is_empty()
            || label.len() > MAX_LABEL_CHARS
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(SHAPE);
        }
        last = label;
    }
    if is_numeric_label(last) {
        return Err("must be a DNS name, not an IP address: put addresses in the address field");
    }
    Ok(())
}

/// The URL standard treats a host whose last label is a number (decimal, or hexadecimal with
/// `0x`) as an IPv4 address, so `3405803842`, `0xcb007142` and `203.0.113.066` all name one.
fn is_numeric_label(label: &str) -> bool {
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_dns_names_are_accepted() {
        for ok in [
            "localhost",
            "pve1",
            "pve1.lab.example.org",
            "pve1.lab.example.org.",
            "xn--bcher-kva.example",
            "WIN_SRV01.corp.example",
            "a-b.c-d",
            "1host.example",
            "host.example1",
            "0xhost.example",
            "123abc",
            &"a".repeat(63),
            &format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61)
            ),
        ] {
            assert_eq!(check_hostname(ok), Ok(()), "{ok}");
        }
    }

    #[test]
    fn ip_addresses_in_any_spelling_are_refused() {
        for bad in [
            "203.0.113.66",
            "203.0.113.66.",
            "127.1",
            "3405803842",
            "0xcb007142",
            "0XCB007142",
            "0xcb.0.0x71.66",
            "203.0.113.066",
            "0313.0.0161.0102",
            "0x",
            "host.123",
            "::1",
            "[::1]",
            "2001:db8::1",
            "[2001:db8::1]",
            "::ffff:203.0.113.66",
        ] {
            assert!(check_hostname(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn url_structure_and_odd_characters_are_refused() {
        for bad in [
            "",
            ".",
            "x@203.0.113.66",
            "user:pass@host.example",
            "host.example:8443",
            "host.example/path",
            "host.example\\path",
            "host.example#frag",
            "host.example?q",
            "host example",
            " host.example",
            "host.example\n",
            "host\u{0}.example",
            "host\t.example",
            "host..example",
            ".host.example",
            "host.example..",
            "%32%30%33.0.113.66",
            "ｈｏｓｔ.example",
            "２０３.0.113.66",
            "bücher.example",
            &"a".repeat(64),
            &format!("{}.example", "a.".repeat(125)),
        ] {
            assert!(check_hostname(bad).is_err(), "{bad:?}");
        }
    }
}

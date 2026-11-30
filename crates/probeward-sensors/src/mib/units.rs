//! Names, units and scales for objects, worked out from what the MIB says about them.

use crate::sensors::snmp_custom::StateHealth;

/// A unit symbol and the factor that turns the raw value into that unit.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct UnitScale {
    pub unit: Option<String>,
    pub scale: f64,
}

/// The factor named by a leading fraction word, and the text after it.
fn fraction_prefix(t: &str) -> (f64, &str) {
    const PREFIXES: &[(&str, f64)] = &[
        ("1/10 of a ", 0.1),
        ("1/10 of ", 0.1),
        ("1/10 ", 0.1),
        ("tenths of a ", 0.1),
        ("tenths of ", 0.1),
        ("tenth of a ", 0.1),
        ("tenth of ", 0.1),
        ("tenths ", 0.1),
        ("0.1 ", 0.1),
        ("deci-", 0.1),
        ("deci", 0.1),
        ("1/100 of a ", 0.01),
        ("1/100 of ", 0.01),
        ("1/100 ", 0.01),
        ("hundredths of a ", 0.01),
        ("hundredths of ", 0.01),
        ("hundredths ", 0.01),
        ("0.01 ", 0.01),
        ("centi-", 0.01),
        ("centi", 0.01),
        ("1/1000 of a ", 0.001),
        ("1/1000 of ", 0.001),
        ("1/1000 ", 0.001),
        ("thousandths of a ", 0.001),
        ("thousandths of ", 0.001),
        ("0.001 ", 0.001),
    ];
    for (p, f) in PREFIXES {
        if let Some(rest) = t.strip_prefix(p) {
            return (*f, rest.trim());
        }
    }
    (1.0, t)
}

fn symbol(t: &str) -> Option<&'static str> {
    Some(match t {
        "degrees celsius" | "degree celsius" | "degrees c" | "celsius" | "degrees centigrade"
        | "degrees" | "deg c" | "°c" => "°C",
        "degrees fahrenheit" | "degree fahrenheit" | "fahrenheit" | "°f" => "°F",
        "percent" | "percentage" | "%" | "percent of capacity" => "%",
        "second" | "seconds" | "secs" | "sec" | "s" => "s",
        "millisecond" | "milliseconds" | "msec" | "msecs" | "ms" | "milli-seconds" => "ms",
        "microsecond" | "microseconds" | "usec" | "micro-seconds" => "µs",
        "minute" | "minutes" | "min" | "mins" => "min",
        "hour" | "hours" => "h",
        "day" | "days" => "d",
        "byte" | "bytes" | "octet" | "octets" => "B",
        "kilobyte" | "kilobytes" | "kbyte" | "kbytes" | "kilo-bytes" | "kb" | "kbytes." => "kB",
        "megabyte" | "megabytes" | "mbyte" | "mbytes" | "mega-bytes" | "mb" => "MB",
        "gigabyte" | "gigabytes" | "gbyte" | "gbytes" | "giga-bytes" | "gb" => "GB",
        "terabyte" | "terabytes" | "tbytes" => "TB",
        "bit" | "bits" => "bit",
        "bits per second" | "bits/second" | "bits/sec" | "bps" | "bit/s" => "bit/s",
        "kilobits per second" | "kbps" | "kilobits/second" => "kbit/s",
        "megabits per second" | "mbps" | "megabits/second" => "Mbit/s",
        "volt" | "volts" | "v" | "vdc" | "vac" => "V",
        "millivolt" | "millivolts" | "mv" | "milli-volts" => "mV",
        "ampere" | "amperes" | "amp" | "amps" | "a" => "A",
        "milliampere" | "milliamperes" | "milliamps" | "ma" | "milli-amperes" => "mA",
        "watt" | "watts" | "w" => "W",
        "milliwatt" | "milliwatts" | "mw" => "mW",
        "kilowatt" | "kilowatts" | "kw" => "kW",
        "watt-hours" | "watt hours" | "wh" => "Wh",
        "hertz" | "hz" => "Hz",
        "rpm" | "revolutions per minute" | "rotations per minute" => "rpm",
        "packet" | "packets" => "packets",
        "frame" | "frames" => "frames",
        "dbm" | "decibel-milliwatts" => "dBm",
        "decibel" | "decibels" | "db" => "dB",
        _ => return None,
    })
}

/// What a `UNITS` clause says: the unit symbol and, when it names a fraction ("tenths of a
/// volt", "centi-degrees"), the factor.
pub(crate) fn interpret_units(text: &str) -> UnitScale {
    let t = text.trim().to_lowercase();
    let (scale, rest) = fraction_prefix(&t);
    let rest = rest.trim_end_matches('.');
    // "volts DC", "degrees Celsius (C)": drop a bracketed note.
    let rest = rest.split('(').next().unwrap_or(rest).trim();
    let unit = match symbol(rest) {
        Some(s) => Some(s.to_owned()),
        None if rest.is_empty() || rest.chars().count() > 20 => None,
        // An unknown unit is shown as the MIB wrote it, which is the best name there is.
        None => Some(text.trim().to_owned()).filter(|u| u.chars().count() <= 20 && scale == 1.0),
    };
    UnitScale { unit, scale }
}

/// The factor a `DISPLAY-HINT` such as `d-1` or `d-2` stands for.
pub(crate) fn hint_scale(hint: &str) -> Option<f64> {
    let h = hint.trim();
    let n: i32 = h.strip_prefix("d-")?.trim().parse().ok()?;
    (1..=6).contains(&n).then(|| 10f64.powi(-n))
}

/// Split a name such as `ifInOctets` or `cpmCPUTotal5secRev` into words: a lower to upper
/// change starts a word, as does a run of capitals followed by a lower case letter, and digits
/// stay with the word before them.
fn words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c == '-' || c == '_' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
        let next = chars.get(i + 1).copied();
        let boundary = match prev {
            Some(p) if p.is_lowercase() && c.is_uppercase() => true,
            Some(p) if p.is_uppercase() && c.is_uppercase() => next.is_some_and(char::is_lowercase),
            _ => false,
        };
        if boundary && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A name for people: `ifInOctets` becomes `If in octets`, acronyms stay as they are.
pub(crate) fn humanise(name: &str) -> String {
    let mut out = String::new();
    for (i, w) in words(name).iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let acronym = w.chars().count() > 1
            && w.chars()
                .filter(|c| c.is_alphabetic())
                .all(char::is_uppercase);
        if acronym {
            out.push_str(w);
        } else if i == 0 {
            let mut cs = w.chars();
            if let Some(f) = cs.next() {
                out.extend(f.to_uppercase());
                out.push_str(cs.as_str());
            }
        } else {
            out.push_str(&w.to_lowercase());
        }
    }
    out
}

/// A channel key: lower case words joined by `_`, at most 40 characters.
pub(crate) fn channel_key(name: &str) -> String {
    let mut k = words(name)
        .iter()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join("_");
    k.retain(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if k.is_empty() || !k.starts_with(|c: char| c.is_ascii_lowercase()) {
        k.insert_str(0, "c_");
    }
    k.truncate(40);
    k
}

/// The health a state name suggests, for state objects. Names that say nothing about health
/// get none, so that they do not turn a sensor Warning on a guess.
pub(crate) fn health_of_state(label: &str) -> Option<StateHealth> {
    const DOWN: &[&str] = &[
        "critical",
        "fail",
        "failed",
        "failure",
        "fault",
        "faulty",
        "down",
        "error",
        "dead",
        "offline",
        "nonrecoverable",
        "shutdown",
        "alarm",
        "lost",
        "absent",
        "notfunctioning",
        "major",
        "bad",
    ];
    const WARN: &[&str] = &[
        "warning",
        "warn",
        "degraded",
        "minor",
        "noncritical",
        "low",
        "high",
        "limited",
        "partial",
        "rebuilding",
    ];
    const UP: &[&str] = &[
        "ok",
        "normal",
        "healthy",
        "online",
        "running",
        "good",
        "optimal",
        "active",
        "operational",
        "enabled",
        "ready",
        "present",
        "up",
    ];
    let w: Vec<String> = words(label).iter().map(|w| w.to_lowercase()).collect();
    // "nonCritical" is a warning and "nonRecoverable" is not, though both start with "non".
    if w.windows(2).any(|p| p[0] == "non" && p[1] == "critical") {
        return Some(StateHealth::Warning);
    }
    if w.windows(2).any(|p| p[0] == "non" && p[1] == "recoverable") {
        return Some(StateHealth::Down);
    }
    let any = |set: &[&str]| w.iter().any(|t| set.contains(&t.as_str()));
    // "notFunctioning" and "notOk" are bad; other negations ("notPresent") say nothing.
    if w.windows(2)
        .any(|p| p[0] == "not" && matches!(p[1].as_str(), "functioning" | "ok" | "operational"))
    {
        return Some(StateHealth::Down);
    }
    if w.iter().any(|t| t == "not" || t == "no") {
        return None;
    }
    if any(DOWN) {
        Some(StateHealth::Down)
    } else if any(WARN) {
        Some(StateHealth::Warning)
    } else if any(UP) {
        Some(StateHealth::Up)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_with_fractions_give_a_scale() {
        assert_eq!(
            interpret_units("centi-degrees Celsius"),
            UnitScale {
                unit: Some("°C".into()),
                scale: 0.01
            }
        );
        assert_eq!(
            interpret_units("tenths of a volt"),
            UnitScale {
                unit: Some("V".into()),
                scale: 0.1
            }
        );
        assert_eq!(interpret_units("1/10 degrees Celsius").scale, 0.1);
        assert_eq!(interpret_units("milliseconds").unit.as_deref(), Some("ms"));
        assert_eq!(interpret_units("percent").unit.as_deref(), Some("%"));
        assert_eq!(interpret_units("widgets").unit.as_deref(), Some("widgets"));
        assert_eq!(interpret_units("").unit, None);
    }

    #[test]
    fn display_hints_give_a_scale() {
        assert_eq!(hint_scale("d-1"), Some(0.1));
        assert_eq!(hint_scale("d-2"), Some(0.01));
        assert_eq!(hint_scale("d"), None);
        assert_eq!(hint_scale("255a"), None);
        assert_eq!(hint_scale("d-99"), None);
    }

    #[test]
    fn names_for_people_and_keys() {
        assert_eq!(humanise("ifInOctets"), "If in octets");
        assert_eq!(humanise("cpmCPUTotal5secRev"), "Cpm CPU total5sec rev");
        assert_eq!(humanise("sysUpTime"), "Sys up time");
        assert_eq!(channel_key("ifInOctets"), "if_in_octets");
        assert_eq!(channel_key("hrSWRunPerfCPU"), "hr_sw_run_perf_cpu");
        assert!(channel_key("9lives").starts_with("c_"));
        assert!(channel_key(&"aB".repeat(100)).len() <= 40);
    }

    #[test]
    fn state_names_get_a_health_when_they_say_one() {
        assert_eq!(health_of_state("normal"), Some(StateHealth::Up));
        assert_eq!(health_of_state("critical"), Some(StateHealth::Down));
        assert_eq!(health_of_state("nonCritical"), Some(StateHealth::Warning));
        assert_eq!(health_of_state("other"), None);
        assert_eq!(health_of_state("notPresent"), None);
        assert_eq!(health_of_state("notFunctioning"), Some(StateHealth::Down));
        assert_eq!(health_of_state("testing"), None);
    }
}

//! The Windows counterpart of mode 0700 on the state directory: a protected access list that
//! lets in only SYSTEM, the Administrators group, the account the probe runs as and service
//! SIDs (`NT SERVICE\...`). Files created inside inherit it.
//!
//! The list is set and read with `icacls`, which ships with every Windows version the probe
//! supports, rather than through the security API, which would need `unsafe` calls.
//! What it says is checked by [`sddl_problem`], a pure function, so the rule is tested
//! everywhere.

/// SYSTEM.
pub const SYSTEM: &str = "S-1-5-18";
/// BUILTIN\Administrators.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";

/// The SDDL aliases icacls writes for well-known SIDs we accept.
fn alias(sid: &str) -> &str {
    match sid {
        "SY" => SYSTEM,
        "BA" => ADMINISTRATORS,
        other => other,
    }
}

/// Why a directory's SDDL is not private enough, or `None` when it is. `me` is the SID of the
/// account the probe runs as.
pub fn sddl_problem(sddl: &str, me: Option<&str>) -> Option<String> {
    let Some(start) = sddl.find("D:") else {
        return Some("it has no access list, so everyone may use it".into());
    };
    let dacl = &sddl[start + 2..];
    // The DACL ends where a SACL starts, if one is there.
    let dacl = dacl.split("S:").next().unwrap_or(dacl);
    let flags: String = dacl.chars().take_while(|c| *c != '(').collect();
    if !flags.contains('P') {
        return Some("it inherits permissions from its parent directory".into());
    }
    let mut strangers = Vec::new();
    for ace in dacl.split('(').skip(1) {
        let ace = ace.split(')').next().unwrap_or(ace);
        let fields: Vec<&str> = ace.split(';').collect();
        let (Some(kind), Some(trustee)) = (fields.first(), fields.get(5)) else {
            return Some(format!(
                "its access list has an entry that cannot be read: ({ace})"
            ));
        };
        // Deny entries only take access away.
        if *kind != "A" {
            continue;
        }
        let sid = alias(trustee);
        let allowed = sid == SYSTEM
            || sid == ADMINISTRATORS
            || sid.starts_with("S-1-5-80-")
            || me.is_some_and(|m| m.eq_ignore_ascii_case(sid));
        if !allowed {
            strangers.push((*trustee).to_owned());
        }
    }
    if strangers.is_empty() {
        None
    } else {
        Some(format!("it is open to {}", strangers.join(", ")))
    }
}

/// The SID in the output of `whoami /user /fo csv /nh`: `"nt authority\system","S-1-5-18"`.
pub fn sid_from_whoami(out: &str) -> Option<String> {
    out.lines()
        .find(|l| !l.trim().is_empty())?
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| s.starts_with("S-1-"))
}

/// The SDDL line in the output of `icacls <path> /save <file>`, which is UTF-16 with the path
/// on one line and the descriptor on the next.
pub fn sddl_from_save(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let text = String::from_utf16_lossy(&units);
    text.lines()
        .map(|l| l.trim_start_matches('\u{feff}').trim())
        .find(|l| l.starts_with("D:") || l.starts_with("O:") || l.starts_with("G:"))
        .map(str::to_owned)
}

#[cfg(windows)]
mod system {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn tool(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join(name)
    }

    fn run(cmd: &mut Command, what: &str) -> Result<Vec<u8>, String> {
        let out = cmd
            .output()
            .map_err(|e| format!("cannot run {what}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{what} failed: {}",
                String::from_utf8_lossy(&out.stdout).trim()
            ));
        }
        Ok(out.stdout)
    }

    /// The SID of the account this process runs as.
    pub fn current_sid() -> Result<String, String> {
        let out = run(
            Command::new(tool("whoami.exe")).args(["/user", "/fo", "csv", "/nh"]),
            "whoami",
        )?;
        sid_from_whoami(&String::from_utf8_lossy(&out))
            .ok_or_else(|| "whoami did not report a SID".to_owned())
    }

    /// Replace the access list of `dir` with the private one.
    pub fn protect(dir: &Path, extra: &[String]) -> Result<(), String> {
        let mut grants = vec![
            format!("*{SYSTEM}:(OI)(CI)F"),
            format!("*{ADMINISTRATORS}:(OI)(CI)F"),
        ];
        for sid in extra {
            if sid != SYSTEM && sid != ADMINISTRATORS {
                grants.push(format!("*{sid}:(OI)(CI)F"));
            }
        }
        let mut cmd = Command::new(tool("icacls.exe"));
        cmd.arg(dir)
            .args(["/inheritance:r", "/grant:r"])
            .args(&grants);
        run(&mut cmd, "icacls")?;
        Ok(())
    }

    /// The access list of `dir` as SDDL.
    pub fn read(dir: &Path) -> Result<String, String> {
        let tmp = std::env::temp_dir().join(format!("probeward-acl-{}.txt", uuid::Uuid::now_v7()));
        let r = run(
            Command::new(tool("icacls.exe"))
                .arg(dir)
                .arg("/save")
                .arg(&tmp),
            "icacls",
        )
        .and_then(|_| std::fs::read(&tmp).map_err(|e| format!("{}: {e}", tmp.display())));
        let _ = std::fs::remove_file(&tmp);
        sddl_from_save(&r?).ok_or_else(|| "icacls did not report an access list".to_owned())
    }

    /// Create `dir` private, or check that an existing one is.
    pub fn private_dir(dir: &Path) -> Result<(), String> {
        let me = current_sid()?;
        if !dir.exists() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            protect(dir, std::slice::from_ref(&me))?;
        }
        let sddl = read(dir)?;
        match sddl_problem(&sddl, Some(&me)) {
            None => Ok(()),
            Some(why) => Err(format!(
                "{} is not private to the probe: {why}. Run `probeward service configure` as an \
                 administrator, or reset it with `icacls \"{}\" /inheritance:r /grant:r \
                 *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F`",
                dir.display(),
                dir.display()
            )),
        }
    }
}

#[cfg(windows)]
pub use system::{current_sid, private_dir, protect, read};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_system_administrators_the_probe_and_services_may_be_in_it() {
        let ok = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        assert_eq!(sddl_problem(ok, None), None);
        let svc = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-80-1-2-3-4-5)";
        assert_eq!(sddl_problem(svc, None), None);
        let me = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)";
        assert_eq!(sddl_problem(me, Some("S-1-5-21-1-2-3-1001")), None);
        assert!(sddl_problem(me, None).is_some());
        // Denying someone is fine.
        let deny = "D:P(D;OICI;FA;;;WD)(A;OICI;FA;;;SY)";
        assert_eq!(sddl_problem(deny, None), None);
    }

    #[test]
    fn inherited_or_open_access_lists_are_refused() {
        let inherited = "O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)";
        assert!(
            sddl_problem(inherited, None)
                .expect("refused")
                .contains("inherits")
        );
        let users = "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;FA;;;AU)";
        let why = sddl_problem(users, None).expect("refused");
        assert!(why.contains("BU") && why.contains("AU"), "{why}");
        assert!(sddl_problem("O:BAG:SY", None).is_some());
        let with_sacl = "D:P(A;OICI;FA;;;SY)S:AI(AU;SA;FA;;;WD)";
        assert_eq!(sddl_problem(with_sacl, None), None);
    }

    #[test]
    fn tool_output_is_read() {
        assert_eq!(
            sid_from_whoami("\"nt authority\\system\",\"S-1-5-18\"\r\n").as_deref(),
            Some("S-1-5-18")
        );
        assert_eq!(sid_from_whoami("garbage"), None);
        let text = "\u{feff}state\r\nD:PAI(A;OICI;FA;;;SY)\r\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            sddl_from_save(&bytes).as_deref(),
            Some("D:PAI(A;OICI;FA;;;SY)")
        );
    }
}

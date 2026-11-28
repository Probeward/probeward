use super::ssh_common as common;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_mount() -> String {
    "/".into()
}

/// Parameters of the `ssh_disk` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshDiskParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// Mount point to watch, exactly as `df` prints it.
    #[serde(default = "default_mount")]
    pub mount: String,
}

pub struct SshDisk;

impl KindSpec for SshDisk {
    const KIND: &'static str = "ssh_disk";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SshDiskParams;

    fn validate(p: &SshDiskParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        if !p.mount.starts_with('/') || p.mount.chars().any(char::is_control) {
            return Err(ParamError::field(
                "mount",
                "must be an absolute path such as `/` or `/var`",
            ));
        }
        Ok(())
    }

    fn identity(p: &SshDiskParams) -> String {
        format!("ssh_disk:{}", p.mount)
    }

    fn build(p: SshDiskParams) -> Box<dyn Sensor> {
        Box::new(DiskSensor(p))
    }
}

struct DiskSensor(SshDiskParams);

/// The C locale keeps the column layout and number format fixed. `env` rather than a
/// `VAR=x cmd` prefix so it works whatever the login shell is.
///
/// Only the watched path is asked for. A bare `df` statistics every mounted filesystem, and
/// one stalled network or FUSE mount anywhere on the host would then hang every disk sensor
/// of that host.
pub(crate) fn df_command(mount: &str) -> String {
    format!("env LC_ALL=C df -Pk '{}'", mount.replace('\'', r"'\''"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DfRow {
    pub filesystem: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub mount: String,
}

/// Parse `df -Pk` output. A record whose device name wrapped onto its own line is joined
/// with the next line; records that cannot be understood are skipped. Returns the rows and
/// how many records were skipped.
pub fn parse_df(output: &str) -> (Vec<DfRow>, usize) {
    let mut rows = Vec::new();
    let mut skipped = 0;
    let mut pending: Vec<&str> = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if pending.is_empty() && trimmed.starts_with("Filesystem") {
            continue;
        }
        pending.push(trimmed);
        let record = pending.join(" ");
        match parse_record(&record) {
            Some(row) => {
                rows.push(row);
                pending.clear();
            }
            // Only a lone device name can be the first half of a wrapped record.
            None if pending.len() >= 2 || pending[0].split_whitespace().count() != 1 => {
                skipped += 1;
                pending.clear();
            }
            None => {}
        }
    }
    if !pending.is_empty() {
        skipped += 1;
    }
    (rows, skipped)
}

/// `<fs...> <blocks> <used> <avail> <capacity%> <mount...>`: find the three numbers and the
/// percentage, which pins down where the device name ends and the mount point begins.
fn parse_record(record: &str) -> Option<DfRow> {
    let t: Vec<&str> = record.split_whitespace().collect();
    if t.len() < 6 {
        return None;
    }
    for i in 1..t.len().saturating_sub(4) {
        let (Ok(total), Ok(used), Ok(avail)) = (
            t[i].parse::<u64>(),
            t[i + 1].parse::<u64>(),
            t[i + 2].parse::<u64>(),
        ) else {
            continue;
        };
        let cap = t[i + 3];
        if !(cap == "-"
            || cap
                .strip_suffix('%')
                .is_some_and(|n| n.parse::<u32>().is_ok()))
        {
            continue;
        }
        let mount = t[i + 4..].join(" ");
        if !mount.starts_with('/') {
            continue;
        }
        return Some(DfRow {
            filesystem: t[..i].join(" "),
            total_kb: total,
            used_kb: used,
            avail_kb: avail,
            mount,
        });
    }
    None
}

#[async_trait]
impl Sensor for DiskSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let command = df_command(&self.0.mount);
        let (result, state) = match common::run(ctx, self.0.port, &command, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let (rows, skipped) = parse_df(&result.stdout);
        if rows.is_empty() {
            if result.exit_status.is_some_and(|s| s != 0) {
                return common::command_failed(&result, "df", &previous);
            }
            return PollOutput::failed(
                FailureKind::Protocol,
                "df printed nothing that looks like a filesystem table",
                Some(state),
            );
        }
        // A mount point can be covered by a later mount; the last one is what is visible.
        let Some(row) = rows.iter().rev().find(|r| r.mount == self.0.mount) else {
            let mut known: Vec<&str> = rows.iter().map(|r| r.mount.as_str()).collect();
            known.dedup();
            known.truncate(12);
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "mount point {} not found on the target (df reported: {})",
                    self.0.mount,
                    known.join(", ")
                ),
                Some(state),
            );
        };
        let kb = 1024.0;
        let capacity = (row.used_kb + row.avail_kb) as f64;
        let used_pct = if capacity > 0.0 {
            ChannelValue::new("used_pct", row.used_kb as f64 / capacity * 100.0)
        } else {
            ChannelValue::unknown("used_pct")
        };
        let message = format!(
            "{} on {}: {:.1} GiB free of {:.1} GiB{}",
            row.mount,
            row.filesystem,
            row.avail_kb as f64 / (1024.0 * 1024.0),
            row.total_kb as f64 / (1024.0 * 1024.0),
            if skipped > 0 {
                format!(" ({skipped} unreadable df line(s) ignored)")
            } else {
                String::new()
            }
        );
        PollOutput::ok(
            vec![
                used_pct,
                ChannelValue::new("free_bytes", row.avail_kb as f64 * kb),
                ChannelValue::new("total_bytes", row.total_kb as f64 * kb),
            ],
            None,
            Some(message),
            Some(state),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_output() {
        let out = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
                   /dev/sda1          1000000    250000    750000      25% /\n\
                   tmpfs                 8000         0      8000       0% /dev/shm\n";
        let (rows, skipped) = parse_df(out);
        assert_eq!(skipped, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].mount, "/");
        assert_eq!(rows[0].avail_kb, 750_000);
    }

    #[test]
    fn long_device_name_wrapped_onto_its_own_line() {
        let out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                   /dev/mapper/vg0-a-very-long-logical-volume-name\n\
                   \x20                  5000 1000 4000 20% /var/lib/data\n\
                   /dev/sdb1 10 5 5 50% /mnt/b\n";
        let (rows, skipped) = parse_df(out);
        assert_eq!(skipped, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].filesystem,
            "/dev/mapper/vg0-a-very-long-logical-volume-name"
        );
        assert_eq!(rows[0].mount, "/var/lib/data");
        assert_eq!(rows[1].mount, "/mnt/b");
    }

    #[test]
    fn mount_point_with_spaces() {
        let (rows, _) = parse_df("Filesystem a b c d e\n/dev/sdc1 100 10 90 10% /mnt/my disk\n");
        assert_eq!(rows[0].mount, "/mnt/my disk");
    }

    #[test]
    fn garbage_is_skipped_not_fatal() {
        let out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                   df: /proc/foo: Permission denied\n\
                   %%%% not a table at all\n\
                   garbage line three\n\
                   /dev/sda1 100 50 50 50% /\n";
        let (rows, skipped) = parse_df(out);
        assert_eq!(rows.len(), 1);
        assert!(skipped >= 1);
        let (rows, skipped) = parse_df("total nonsense\n");
        assert!(rows.is_empty());
        assert_eq!(skipped, 1);
    }
}

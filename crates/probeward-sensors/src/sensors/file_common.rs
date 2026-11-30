//! What the FTP and SFTP sensors have in common: which file or folder to look at, and what a
//! listing says about it. The meaning follows the Windows file sensor: a missing item is a
//! reading (`exists` is 0), not a failed poll, and the age is that of the last write.

use super::win_common::duration_text;
use super::win_file::{bytes_text, glob, validate_filter};
use crate::proto::remote::{RemoteFile, RemoteItem, RemoteTarget};
use crate::registry::ParamError;
use probeward_model::ChannelValue;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Item {
    /// One file: its existence, size and age.
    File,
    /// The files directly in a folder, not those in its sub-folders.
    Folder,
}

const MAX_PATH: usize = 1024;

/// The checks of the item parameters: both or neither of `item` and `path`, a path the protocol
/// can carry, and a filter only for a folder.
pub(crate) fn validate_item(
    item: Option<Item>,
    path: &Option<String>,
    filter: &Option<String>,
) -> Result<(), ParamError> {
    match (item, path) {
        (None, None) => {}
        (Some(_), None) => {
            return Err(ParamError::field(
                "path",
                "is needed with item: the file or folder to look at",
            ));
        }
        (None, Some(_)) => {
            return Err(ParamError::field(
                "item",
                "is needed with path: say whether it is a file or a folder",
            ));
        }
        (Some(_), Some(p)) => {
            if p.trim().is_empty()
                || p.chars().count() > MAX_PATH
                || p.chars().any(char::is_control)
            {
                return Err(ParamError::field(
                    "path",
                    format!("must be 1 to {MAX_PATH} characters with no control characters"),
                ));
            }
        }
    }
    if let Some(f) = filter {
        if item != Some(Item::Folder) {
            return Err(ParamError::field(
                "filter",
                "applies to a folder only; a file is named by its path",
            ));
        }
        validate_filter(f).map_err(|m| ParamError::field("filter", m))?;
    }
    Ok(())
}

pub(crate) fn target(item: Option<Item>, path: &Option<String>) -> RemoteTarget {
    match (item, path) {
        (Some(Item::File), Some(p)) => RemoteTarget::File(p.trim().to_owned()),
        (Some(Item::Folder), Some(p)) => RemoteTarget::Folder(p.trim().to_owned()),
        _ => RemoteTarget::Nothing,
    }
}

/// What a look at the item came to.
pub(crate) struct Reading {
    pub channels: Vec<ChannelValue>,
    /// A sentence about the item, to follow the one about the connection.
    pub message: String,
}

/// Why the item cannot be judged: the path is not what the sensor was told it is.
pub(crate) struct WrongKind(pub String);

fn age_seconds(now: i64, modified: i64) -> f64 {
    // A file stamped in the future, by a clock that runs ahead of the probe's, is as new as
    // can be.
    (now - modified).max(0) as f64
}

fn size_or_unknown(size: Option<f64>) -> ChannelValue {
    size.map_or_else(
        || ChannelValue::unknown("size_bytes"),
        |s| ChannelValue::new("size_bytes", s),
    )
}

/// Read what the server said about the target. `now` is the probe's clock in Unix seconds:
/// neither protocol tells the time on the server, so a probe whose clock is wrong makes every
/// age wrong.
pub(crate) fn read(
    target: &RemoteTarget,
    found: &RemoteItem,
    filter: Option<&str>,
    now: i64,
) -> Result<Reading, WrongKind> {
    match (target, found) {
        (RemoteTarget::Nothing, _) => Ok(Reading {
            channels: Vec::new(),
            message: String::new(),
        }),
        (RemoteTarget::File(path), RemoteItem::File(None)) => Ok(Reading {
            channels: vec![
                ChannelValue::new("exists", 0.0),
                ChannelValue::unknown("size_bytes"),
                ChannelValue::unknown("age_s"),
            ],
            message: format!("the file {path} does not exist, or the account cannot see it"),
        }),
        (RemoteTarget::File(path), RemoteItem::File(Some(f))) => {
            if f.is_dir {
                return Err(WrongKind(format!(
                    "{path} is a folder; set item to folder to count its files"
                )));
            }
            let age = f.modified.map(|m| age_seconds(now, m));
            let mut message = format!(
                "{path}: {}",
                f.size
                    .map_or("size unknown".into(), |s| bytes_text(s as f64))
            );
            match age {
                Some(a) => message.push_str(&format!(", last written {} ago", duration_text(a))),
                None => message.push_str(", last write time unknown"),
            }
            Ok(Reading {
                channels: vec![
                    ChannelValue::new("exists", 1.0),
                    size_or_unknown(f.size.map(|s| s as f64)),
                    age.map_or_else(
                        || ChannelValue::unknown("age_s"),
                        |a| ChannelValue::new("age_s", a),
                    ),
                ],
                message,
            })
        }
        (RemoteTarget::Folder(path), RemoteItem::Folder(None)) => Ok(Reading {
            channels: vec![
                ChannelValue::new("exists", 0.0),
                ChannelValue::new("file_count", 0.0),
                ChannelValue::unknown("size_bytes"),
                ChannelValue::unknown("age_s"),
            ],
            message: format!("the folder {path} does not exist, or the account cannot see it"),
        }),
        (RemoteTarget::Folder(path), RemoteItem::Folder(Some(entries))) => {
            let files: Vec<&RemoteFile> = entries.iter().filter(|e| !e.is_dir).collect();
            let kept: Vec<&&RemoteFile> = files
                .iter()
                .filter(|f| filter.is_none_or(|pat| glob(pat, &f.name)))
                .collect();
            let size: u64 = kept.iter().filter_map(|f| f.size).sum();
            let newest = kept
                .iter()
                .filter_map(|f| Some((f.modified?, f.name.as_str())))
                .max_by_key(|(m, _)| *m);
            let age = newest.map(|(m, _)| age_seconds(now, m));
            let what = filter.map_or_else(String::new, |f| format!(" matching {f}"));
            let message = match (kept.len(), newest) {
                (0, _) if !files.is_empty() => {
                    format!("{path} holds {} file(s) but none{what}", files.len())
                }
                (0, _) => format!("{path} holds no files{what}"),
                (n, Some((_, name))) => format!(
                    "{path}: {n} file(s){what}, {}; newest is {name}, written {} ago",
                    bytes_text(size as f64),
                    duration_text(age.unwrap_or(0.0))
                ),
                (n, None) => format!(
                    "{path}: {n} file(s){what}, {}; no write time could be read",
                    bytes_text(size as f64)
                ),
            };
            Ok(Reading {
                channels: vec![
                    ChannelValue::new("exists", 1.0),
                    ChannelValue::new("file_count", kept.len() as f64),
                    ChannelValue::new("size_bytes", size as f64),
                    age.map_or_else(
                        || ChannelValue::unknown("age_s"),
                        |a| ChannelValue::new("age_s", a),
                    ),
                ],
                message,
            })
        }
        _ => Err(WrongKind(
            "the server answered about something other than what was asked".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, size: u64, modified: i64) -> RemoteFile {
        RemoteFile {
            name: name.into(),
            size: Some(size),
            modified: Some(modified),
            is_dir: false,
        }
    }

    fn value(r: &Reading, key: &str) -> Option<f64> {
        r.channels
            .iter()
            .find(|c| c.key.as_str() == key)
            .and_then(|c| c.value)
    }

    #[test]
    fn a_folder_counts_its_files_and_dates_the_newest() {
        let now = 1_000_000;
        let entries = vec![
            file("a.bak", 10, now - 86_400),
            file("b.bak", 20, now - 3_600),
            file("c.txt", 5, now - 10),
            RemoteFile {
                name: "sub".into(),
                size: None,
                modified: Some(now),
                is_dir: true,
            },
        ];
        let r = read(
            &RemoteTarget::Folder("backups".into()),
            &RemoteItem::Folder(Some(entries.clone())),
            Some("*.bak"),
            now,
        )
        .ok()
        .expect("reading");
        assert_eq!(value(&r, "file_count"), Some(2.0));
        assert_eq!(value(&r, "size_bytes"), Some(30.0));
        assert_eq!(value(&r, "age_s"), Some(3_600.0));
        let all = read(
            &RemoteTarget::Folder("backups".into()),
            &RemoteItem::Folder(Some(entries)),
            None,
            now,
        )
        .ok()
        .expect("reading");
        assert_eq!(value(&all, "file_count"), Some(3.0));
        assert_eq!(value(&all, "age_s"), Some(10.0));
    }

    #[test]
    fn a_missing_file_is_a_reading_and_a_future_file_is_new() {
        let missing = read(
            &RemoteTarget::File("x".into()),
            &RemoteItem::File(None),
            None,
            0,
        )
        .ok()
        .expect("reading");
        assert_eq!(value(&missing, "exists"), Some(0.0));
        assert_eq!(value(&missing, "age_s"), None);
        let future = read(
            &RemoteTarget::File("x".into()),
            &RemoteItem::File(Some(file("x", 1, 500))),
            None,
            100,
        )
        .ok()
        .expect("reading");
        assert_eq!(value(&future, "age_s"), Some(0.0));
    }

    #[test]
    fn a_folder_where_a_file_was_named_is_said_so() {
        let dir = RemoteFile {
            name: "d".into(),
            size: None,
            modified: None,
            is_dir: true,
        };
        let r = read(
            &RemoteTarget::File("d".into()),
            &RemoteItem::File(Some(dir)),
            None,
            0,
        );
        assert!(matches!(r, Err(WrongKind(m)) if m.contains("is a folder")));
    }

    #[test]
    fn item_and_path_go_together() {
        let p = Some("files".to_owned());
        assert!(validate_item(None, &None, &None).is_ok());
        assert!(validate_item(Some(Item::File), &p, &None).is_ok());
        assert!(validate_item(Some(Item::File), &None, &None).is_err());
        assert!(validate_item(None, &p, &None).is_err());
        assert!(validate_item(Some(Item::File), &p, &Some("*.txt".into())).is_err());
        assert!(validate_item(Some(Item::Folder), &p, &Some("*.txt".into())).is_ok());
        assert!(validate_item(Some(Item::Folder), &Some("a\r\nb".into()), &None).is_err());
    }
}

//! What the FTP and SFTP clients report about the file or folder they were asked to look at.
//! Both protocols answer in these terms, so the sensors judge them the same way.

/// What to look at once logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteTarget {
    /// Nothing: logging in is the whole check.
    Nothing,
    /// One file, by path.
    File(String),
    /// The entries of one folder, by path.
    Folder(String),
}

/// One file or folder as the server describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteFile {
    /// The name without its folder.
    pub name: String,
    /// `None` when the server did not say.
    pub size: Option<u64>,
    /// The time of the last change in seconds since the Unix epoch, UTC; `None` when the server
    /// did not say.
    pub modified: Option<i64>,
    pub is_dir: bool,
}

/// What was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteItem {
    /// Nothing was asked for.
    Nothing,
    /// The file, or `None` when the server says there is none.
    File(Option<RemoteFile>),
    /// The entries of the folder, or `None` when the server says there is no such folder.
    Folder(Option<Vec<RemoteFile>>),
}

/// The most entries of a folder a client reads. More than this fails the check rather than
/// counting a part, which would report a wrong number.
pub const MAX_ENTRIES: usize = 20_000;

//! The FTP client against a small FTP server on the loopback interface: passive data
//! connections, the machine-readable listing and the plain one, and what a missing file or folder
//! looks like. The same client against a real FTPS server is in `mail_ftp_live.rs`.

use probeward_model::FailureKind;
use probeward_sensors::proto::ftp::{FtpClient, FtpRequest, FtpSecurity, SystemFtp};
use probeward_sensors::proto::login::Login;
use probeward_sensors::proto::remote::{RemoteItem, RemoteTarget};
use probeward_sensors::proto::tls::TlsPolicy;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

struct Ftpd {
    /// The server answers MLSD; otherwise it does not know the command.
    mlsd: bool,
    /// What a folder holds, as `(name, size, UTC time as YYYYMMDDHHMMSS, is a folder)`.
    entries: Vec<(&'static str, u64, &'static str, bool)>,
    /// The commands the client sent, in order.
    seen: Arc<Mutex<Vec<String>>>,
}

fn mlsd_line(e: &(&str, u64, &str, bool)) -> String {
    let kind = if e.3 { "dir" } else { "file" };
    format!("type={kind};size={};modify={}; {}\r\n", e.1, e.2, e.0)
}

/// `-rw-r--r-- 1 ftp ftp 11 Nov 30 10:15 name`, with the minute the listing can show.
fn list_line(e: &(&str, u64, &str, bool)) -> String {
    let (m, d, hm) = (
        &e.2[4..6],
        &e.2[6..8],
        format!("{}:{}", &e.2[8..10], &e.2[10..12]),
    );
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][m.parse::<usize>().unwrap_or(1) - 1];
    let kind = if e.3 { 'd' } else { '-' };
    format!(
        "{kind}rw-r--r-- 1 ftp ftp {} {month} {d} {hm} {}\r\n",
        e.1, e.0
    )
}

async fn start(d: Ftpd) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = d.seen.clone();
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let mut io = BufReader::new(tcp);
        let _ = io
            .get_mut()
            .write_all(b"220 test FTP server ready\r\n")
            .await;
        let mut data: Option<TcpListener> = None;
        loop {
            let mut line = String::new();
            if io.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let line = line.trim_end().to_owned();
            d.seen.lock().expect("lock").push(line.clone());
            let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
            let reply: String = match cmd.to_ascii_uppercase().as_str() {
                "USER" if arg == "anonymous" || arg == "login" => "331 Password please\r\n".into(),
                "USER" => "530 Not allowed\r\n".into(),
                "PASS" if arg == "secret" => "230 Logged in\r\n".into(),
                "PASS" => "530 Login incorrect\r\n".into(),
                "TYPE" => "200 Type set\r\n".into(),
                "CWD" if arg == "files" => "250 Directory changed\r\n".into(),
                "CWD" => "550 Failed to change directory\r\n".into(),
                "SIZE" if arg == "files/file-1d.txt" => "213 11\r\n".into(),
                "MDTM" if arg == "files/file-1d.txt" => "213 20261129100000\r\n".into(),
                "SIZE" | "MDTM" => "550 Could not get file information\r\n".into(),
                "PASV" | "EPSV" => {
                    let l = TcpListener::bind("127.0.0.1:0").await.expect("data");
                    let port = l.local_addr().expect("addr").port();
                    data = Some(l);
                    if cmd.eq_ignore_ascii_case("EPSV") {
                        format!("229 Entering Extended Passive Mode (|||{port}|)\r\n")
                    } else {
                        format!(
                            "227 Entering Passive Mode (127,0,0,1,{},{})\r\n",
                            port / 256,
                            port % 256
                        )
                    }
                }
                "MLSD" | "LIST" | "NLST" => {
                    if cmd == "MLSD" && !d.mlsd {
                        "500 Unknown command\r\n".into()
                    } else if let Some(l) = data.take() {
                        let _ = io
                            .get_mut()
                            .write_all(b"150 Here comes the listing\r\n")
                            .await;
                        let (mut conn, _) = l.accept().await.expect("data connection");
                        let body: String = d
                            .entries
                            .iter()
                            .map(|e| {
                                if cmd == "MLSD" {
                                    mlsd_line(e)
                                } else {
                                    list_line(e)
                                }
                            })
                            .collect();
                        let _ = conn.write_all(body.as_bytes()).await;
                        let _ = conn.shutdown().await;
                        "226 Directory send OK\r\n".into()
                    } else {
                        "425 Use PASV first\r\n".into()
                    }
                }
                "QUIT" => {
                    let _ = io.get_mut().write_all(b"221 Goodbye\r\n").await;
                    return;
                }
                _ => "502 Not implemented\r\n".into(),
            };
            let _ = io.get_mut().write_all(reply.as_bytes()).await;
        }
    });
    (addr, seen)
}

fn request(addr: SocketAddr, target: RemoteTarget, password: &str) -> FtpRequest {
    FtpRequest {
        addr,
        security: FtpSecurity::Plain,
        tls: TlsPolicy::default(),
        login: Some(Login {
            username: "login".into(),
            password: password.into(),
        }),
        passive: true,
        target,
        timeout: Duration::from_secs(5),
    }
}

fn entries() -> Vec<(&'static str, u64, &'static str, bool)> {
    vec![
        ("file-0d.txt", 11, "20261130090000", false),
        ("file-1d.txt", 11, "20261129090000", false),
        ("old", 0, "20261001090000", true),
    ]
}

#[tokio::test]
async fn a_folder_is_read_by_mlsd_when_the_server_has_it() {
    let (addr, seen) = start(Ftpd {
        mlsd: true,
        entries: entries(),
        seen: Arc::default(),
    })
    .await;
    let out = SystemFtp::default()
        .run(&request(
            addr,
            RemoteTarget::Folder("files".into()),
            "secret",
        ))
        .await
        .expect("run");
    assert_eq!(out.greeting, "test FTP server ready");
    assert!(out.login >= out.connect && out.total >= out.login);
    let RemoteItem::Folder(Some(list)) = out.item else {
        panic!("{:?}", out.item);
    };
    assert_eq!(list.len(), 3);
    let first = &list[0];
    assert_eq!(
        (first.name.as_str(), first.size, first.is_dir),
        ("file-0d.txt", Some(11), false)
    );
    // 2026-11-30 09:00:00 UTC.
    assert_eq!(first.modified, Some(1_796_029_200));
    assert!(list[2].is_dir);
    let sent = seen.lock().expect("lock").clone();
    assert!(sent.iter().any(|c| c == "CWD files"), "{sent:?}");
    assert!(sent.iter().any(|c| c == "MLSD"), "{sent:?}");
    // The password went in USER/PASS only and nowhere else.
    assert_eq!(sent.iter().filter(|c| c.contains("secret")).count(), 1);
}

#[tokio::test]
async fn a_server_without_mlsd_is_read_by_list_and_the_newest_files_are_dated_exactly() {
    let (addr, seen) = start(Ftpd {
        mlsd: false,
        entries: vec![
            ("file-1d.txt", 11, "20261129100000", false),
            ("other.txt", 3, "20261101000000", false),
        ],
        seen: Arc::default(),
    })
    .await;
    let out = SystemFtp::default()
        .run(&request(
            addr,
            RemoteTarget::Folder("files".into()),
            "secret",
        ))
        .await
        .expect("run");
    let RemoteItem::Folder(Some(list)) = out.item else {
        panic!("{:?}", out.item);
    };
    assert_eq!(list.len(), 2);
    let one = list
        .iter()
        .find(|f| f.name == "file-1d.txt")
        .expect("entry");
    // MDTM answered for this one: 2026-11-29 10:00:00 UTC.
    assert_eq!(one.modified, Some(1_795_946_400));
    let sent = seen.lock().expect("lock").clone();
    assert!(sent.iter().any(|c| c == "LIST"), "{sent:?}");
    assert!(sent.iter().any(|c| c == "MDTM file-1d.txt"), "{sent:?}");
}

#[tokio::test]
async fn files_and_folders_that_are_not_there_are_findings_not_failures() {
    let (addr, _) = start(Ftpd {
        mlsd: true,
        entries: vec![],
        seen: Arc::default(),
    })
    .await;
    let c = SystemFtp::default();
    let gone = c
        .run(&request(
            addr,
            RemoteTarget::Folder("nope".into()),
            "secret",
        ))
        .await
        .expect("run");
    assert_eq!(gone.item, RemoteItem::Folder(None));
    let (addr, _) = start(Ftpd {
        mlsd: true,
        entries: vec![],
        seen: Arc::default(),
    })
    .await;
    let missing = c
        .run(&request(
            addr,
            RemoteTarget::File("files/nightly.bak".into()),
            "secret",
        ))
        .await
        .expect("run");
    assert_eq!(missing.item, RemoteItem::File(None));
    let (addr, _) = start(Ftpd {
        mlsd: true,
        entries: vec![],
        seen: Arc::default(),
    })
    .await;
    let there = c
        .run(&request(
            addr,
            RemoteTarget::File("files/file-1d.txt".into()),
            "secret",
        ))
        .await
        .expect("run");
    let RemoteItem::File(Some(f)) = there.item else {
        panic!("{:?}", there.item);
    };
    assert_eq!((f.size, f.modified), (Some(11), Some(1_795_946_400)));
}

#[tokio::test]
async fn a_wrong_password_and_anonymous_access_that_is_not_allowed_are_auth_failures() {
    let (addr, _) = start(Ftpd {
        mlsd: true,
        entries: vec![],
        seen: Arc::default(),
    })
    .await;
    let err = SystemFtp::default()
        .run(&request(addr, RemoteTarget::Nothing, "wrong"))
        .await
        .expect_err("rejected");
    assert_eq!(err.kind, FailureKind::AuthFailed);
    assert!(!err.message.contains("wrong"), "{err}");
    let (addr, _) = start(Ftpd {
        mlsd: true,
        entries: vec![],
        seen: Arc::default(),
    })
    .await;
    let mut anon = request(addr, RemoteTarget::Nothing, "secret");
    anon.login = None;
    // The test server takes `anonymous` as a user and asks for a password it will not accept.
    let err = SystemFtp::default()
        .run(&anon)
        .await
        .expect_err("anonymous");
    assert_eq!(err.kind, FailureKind::AuthFailed);
}

#[tokio::test]
async fn a_server_that_never_answers_times_out() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        let _held = l.accept().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut req = request(addr, RemoteTarget::Nothing, "secret");
    req.timeout = Duration::from_millis(300);
    let err = SystemFtp::default().run(&req).await.expect_err("silent");
    assert_eq!(err.kind, FailureKind::Timeout);
}

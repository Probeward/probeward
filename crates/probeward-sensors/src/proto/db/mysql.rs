//! MySQL and MariaDB, over the text protocol.
//!
//! Only what a monitoring query needs: the handshake with `mysql_native_password` or
//! `caching_sha2_password`, optionally upgraded to TLS, then `START TRANSACTION READ ONLY` and
//! one `COM_QUERY` whose rows are read as they arrive and counted. Multiple statements are not
//! enabled in the handshake, so the server accepts one statement only.

use super::{
    DbRequest, DbResult, Io, Login, TlsMode, clean, error_chain, shown, tcp_connect, tls_connector,
    tls_error, tls_name, too_many_rows,
};
use crate::error::{ProtoError, io_error};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const LONG_PASSWORD: u32 = 0x0000_0001;
const LONG_FLAG: u32 = 0x0000_0004;
const CONNECT_WITH_DB: u32 = 0x0000_0008;
const PROTOCOL_41: u32 = 0x0000_0200;
const SSL: u32 = 0x0000_0800;
const TRANSACTIONS: u32 = 0x0000_2000;
const SECURE_CONNECTION: u32 = 0x0000_8000;
const PLUGIN_AUTH: u32 = 0x0008_0000;
const PLUGIN_AUTH_LENENC: u32 = 0x0020_0000;

/// utf8mb4_general_ci, which both MySQL and MariaDB know.
const CHARSET: u8 = 45;
const MAX_PACKET: usize = 0x00FF_FFFF;
const NATIVE: &str = "mysql_native_password";
const CACHING_SHA2: &str = "caching_sha2_password";

struct Conn {
    stream: Box<dyn Io>,
    seq: u8,
}

/// An ERR packet's content.
struct ServerError {
    code: u16,
    text: String,
}

enum Reply {
    Ok,
    Err(ServerError),
    Other(Vec<u8>),
}

async fn read_packet<S: AsyncRead + Unpin + ?Sized>(
    s: &mut S,
    seq: &mut u8,
) -> Result<Vec<u8>, ProtoError> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header)
        .await
        .map_err(|e| io_error("read from the server", &e))?;
    let len = usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
    if header[3] != *seq {
        return Err(ProtoError::protocol(format!(
            "the server sent packet {} where {} was expected",
            header[3], seq
        )));
    }
    *seq = seq.wrapping_add(1);
    if len == MAX_PACKET {
        return Err(ProtoError::protocol(
            "the server sent a packet of 16 MiB or more; select less data per row",
        ));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)
        .await
        .map_err(|e| io_error("read from the server", &e))?;
    Ok(body)
}

async fn write_packet<S: AsyncWrite + Unpin + ?Sized>(
    s: &mut S,
    seq: &mut u8,
    body: &[u8],
) -> Result<(), ProtoError> {
    if body.len() >= MAX_PACKET {
        return Err(ProtoError::config("the request is too large"));
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
    out.push(*seq);
    out.extend_from_slice(body);
    *seq = seq.wrapping_add(1);
    s.write_all(&out)
        .await
        .map_err(|e| io_error("write to the server", &e))?;
    s.flush()
        .await
        .map_err(|e| io_error("write to the server", &e))
}

impl Conn {
    async fn read(&mut self) -> Result<Vec<u8>, ProtoError> {
        read_packet(&mut *self.stream, &mut self.seq).await
    }
    async fn write(&mut self, body: &[u8]) -> Result<(), ProtoError> {
        write_packet(&mut *self.stream, &mut self.seq, body).await
    }
    async fn reply(&mut self) -> Result<Reply, ProtoError> {
        let p = self.read().await?;
        Ok(classify(p))
    }
    /// Send a command and read the plain OK or ERR it answers with.
    async fn command(&mut self, sql: &str) -> Result<(), ProtoError> {
        self.seq = 0;
        let mut body = vec![0x03];
        body.extend_from_slice(sql.as_bytes());
        self.write(&body).await?;
        match self.reply().await? {
            Reply::Ok => Ok(()),
            Reply::Err(e) => Err(explain(&e)),
            Reply::Other(_) => Err(ProtoError::protocol(
                "the server answered a statement with a result set where none was expected",
            )),
        }
    }
}

fn classify(p: Vec<u8>) -> Reply {
    match p.first() {
        Some(0x00) => Reply::Ok,
        Some(0xFF) => Reply::Err(parse_error(&p)),
        _ => Reply::Other(p),
    }
}

fn parse_error(p: &[u8]) -> ServerError {
    let code = p
        .get(1..3)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .unwrap_or(0);
    let rest = p.get(3..).unwrap_or_default();
    // A `#` and five characters of SQLSTATE come first when the client speaks protocol 4.1.
    let text = if rest.first() == Some(&b'#') {
        rest.get(6..).unwrap_or_default()
    } else {
        rest
    };
    ServerError {
        code,
        text: shown(&String::from_utf8_lossy(text)),
    }
}

fn explain(e: &ServerError) -> ProtoError {
    let said = format!("the server said: {} (error {})", e.text, e.code);
    match e.code {
        // Access denied, for the user or to the database.
        1044 | 1045 | 1698 | 1130 | 1251 | 1227 => ProtoError::auth(said),
        // Unknown database, syntax, unknown column or table, no privilege on a table, a
        // statement that is not allowed in a read-only transaction.
        1049 | 1064 | 1054 | 1146 | 1142 | 1143 | 1050 | 1792 | 1148 | 1105 | 1109 | 1111
        | 1052 | 1066 | 1305 => ProtoError::config(said),
        // Query interrupted, maximum execution time exceeded.
        1317 | 3024 | 1969 => ProtoError::timeout(said),
        _ => ProtoError::protocol(said),
    }
}

/// A length-encoded integer; `None` for the NULL marker.
fn lenenc(p: &[u8], at: &mut usize) -> Result<Option<usize>, ProtoError> {
    let bad = || ProtoError::protocol("the server sent a truncated packet");
    let first = *p.get(*at).ok_or_else(bad)?;
    *at += 1;
    let width = match first {
        0xFB => return Ok(None),
        0xFC => 2,
        0xFD => 3,
        0xFE => 8,
        n => return Ok(Some(usize::from(n))),
    };
    let bytes = p.get(*at..*at + width).ok_or_else(bad)?;
    *at += width;
    let mut v = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        v |= u64::from(*b) << (8 * i);
    }
    usize::try_from(v)
        .map(Some)
        .map_err(|_| ProtoError::protocol("the server sent a value too long to read"))
}

fn lenenc_str<'a>(p: &'a [u8], at: &mut usize) -> Result<Option<&'a [u8]>, ProtoError> {
    let Some(n) = lenenc(p, at)? else {
        return Ok(None);
    };
    let s = p
        .get(*at..*at + n)
        .ok_or_else(|| ProtoError::protocol("the server sent a truncated packet"))?;
    *at += n;
    Ok(Some(s))
}

/// What `mysql_native_password` sends: `SHA1(pw) XOR SHA1(nonce + SHA1(SHA1(pw)))`.
fn native_scramble(password: &str, nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha1::digest(password.as_bytes());
    let stage2 = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(nonce);
    h.update(stage2);
    let mix = h.finalize();
    stage1.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect()
}

/// What `caching_sha2_password` sends first: `SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + nonce)`.
fn sha2_scramble(password: &str, nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha256::digest(password.as_bytes());
    let stage2 = Sha256::digest(stage1);
    let mut h = Sha256::new();
    h.update(stage2);
    h.update(nonce);
    let mix = h.finalize();
    stage1.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect()
}

fn scramble(plugin: &str, password: &str, nonce: &[u8]) -> Result<Vec<u8>, ProtoError> {
    match plugin {
        NATIVE => Ok(native_scramble(password, nonce)),
        CACHING_SHA2 => Ok(sha2_scramble(password, nonce)),
        other => Err(ProtoError::auth(format!(
            "the account logs in with the {other:?} authentication plugin, which the sensor does \
             not speak; it speaks {NATIVE} and {CACHING_SHA2}. Use an account with one of them \
             (ALTER USER ... IDENTIFIED WITH {NATIVE} BY ...)"
        ))),
    }
}

struct Greeting {
    version: String,
    caps: u32,
    nonce: Vec<u8>,
    plugin: String,
}

fn parse_greeting(p: &[u8]) -> Result<Greeting, ProtoError> {
    let bad = || ProtoError::protocol("the server's greeting is not a MySQL handshake");
    if p.first() == Some(&0xFF) {
        return Err(explain(&parse_error(p)));
    }
    if p.first() != Some(&10) {
        return Err(bad());
    }
    let mut at = 1;
    let end = p[at..].iter().position(|b| *b == 0).ok_or_else(bad)?;
    let version = String::from_utf8_lossy(&p[at..at + end]).into_owned();
    at += end + 1 + 4; // thread id
    let mut nonce = p.get(at..at + 8).ok_or_else(bad)?.to_vec();
    at += 8 + 1; // filler
    let lo = p.get(at..at + 2).ok_or_else(bad)?;
    at += 2 + 1 + 2; // capabilities, character set, status
    let hi = p.get(at..at + 2).ok_or_else(bad)?;
    let caps = u32::from(u16::from_le_bytes([lo[0], lo[1]]))
        | u32::from(u16::from_le_bytes([hi[0], hi[1]])) << 16;
    at += 2;
    let auth_len = usize::from(*p.get(at).ok_or_else(bad)?);
    at += 1 + 10; // length of the nonce, reserved
    let more = auth_len.saturating_sub(8).max(13);
    let rest = p.get(at..at + more).ok_or_else(bad)?;
    nonce.extend_from_slice(&rest[..more - 1]);
    at += more;
    let plugin = p
        .get(at..)
        .map(|t| {
            let t = t.split(|b| *b == 0).next().unwrap_or_default();
            String::from_utf8_lossy(t).into_owned()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| NATIVE.to_owned());
    nonce.truncate(20);
    Ok(Greeting {
        version,
        caps,
        nonce,
        plugin,
    })
}

fn push_cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

pub(super) async fn run(req: &DbRequest, query: &str) -> Result<DbResult, ProtoError> {
    let started = Instant::now();
    let Login::Password = req.login else {
        return Err(ProtoError::config(
            "MySQL logs in with a user name and password; Windows authentication is for SQL Server",
        ));
    };
    let mut tcp = tcp_connect(req.addr).await?;
    let mut seq = 0u8;
    let greeting = parse_greeting(&read_packet(&mut tcp, &mut seq).await?)?;
    let offered_tls = greeting.caps & SSL != 0;
    let want_tls = match req.tls {
        TlsMode::Off => false,
        TlsMode::Optional => offered_tls,
        TlsMode::Required => {
            if !offered_tls {
                return Err(ProtoError::config(
                    "the server does not offer TLS; set tls to optional or off for this sensor, \
                     or enable it on the server",
                ));
            }
            true
        }
    };
    let mut caps = LONG_PASSWORD
        | LONG_FLAG
        | PROTOCOL_41
        | TRANSACTIONS
        | SECURE_CONNECTION
        | PLUGIN_AUTH
        | PLUGIN_AUTH_LENENC;
    if req.database.is_some() {
        caps |= CONNECT_WITH_DB;
    }
    if want_tls {
        caps |= SSL;
    }
    caps &= greeting.caps;

    // The short request that asks for TLS is the first half of the client's answer.
    let mut head = Vec::with_capacity(32);
    head.extend_from_slice(&caps.to_le_bytes());
    head.extend_from_slice(&(MAX_PACKET as u32).to_le_bytes());
    head.push(CHARSET);
    head.extend_from_slice(&[0u8; 23]);
    let stream: Box<dyn Io> = if want_tls {
        write_packet(&mut tcp, &mut seq, &head).await?;
        let (connector, slot) = tls_connector(req, false)?;
        let tls = connector
            .connect(tls_name(req)?, tcp)
            .await
            .map_err(|e| tls_error("TLS handshake failed", &error_chain(&e), &slot, req))?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };
    let mut conn = Conn { stream, seq };

    let mut plugin = greeting.plugin.clone();
    let mut nonce = greeting.nonce.clone();
    let auth = scramble(&plugin, &req.password.0, &nonce)?;
    let mut response = head;
    push_cstr(&mut response, &req.user);
    response.push(auth.len() as u8);
    response.extend_from_slice(&auth);
    if let Some(db) = &req.database {
        push_cstr(&mut response, db);
    }
    push_cstr(&mut response, &plugin);
    conn.write(&response).await?;

    // The server may ask for another plugin, or for the password in full.
    loop {
        match conn.reply().await? {
            Reply::Ok => break,
            Reply::Err(e) => return Err(explain(&e)),
            Reply::Other(p) => match p.first() {
                Some(0xFE) => {
                    let body = &p[1..];
                    let end = body.iter().position(|b| *b == 0).unwrap_or(body.len());
                    plugin = String::from_utf8_lossy(&body[..end]).into_owned();
                    nonce = body.get(end + 1..).unwrap_or_default().to_vec();
                    if nonce.last() == Some(&0) {
                        nonce.pop();
                    }
                    let auth = scramble(&plugin, &req.password.0, &nonce)?;
                    conn.write(&auth).await?;
                }
                Some(0x01) if plugin == CACHING_SHA2 => match p.get(1) {
                    // The server has this password cached: it answers OK next.
                    Some(0x03) => {}
                    // It does not: the password has to travel in full, which is only done
                    // inside TLS.
                    Some(0x04) => {
                        if !want_tls {
                            return Err(ProtoError::auth(
                                "the server wants the password in full (caching_sha2_password, \
                                 first login since it started), which it only accepts over TLS; \
                                 set tls to required, or log in once with a client that can",
                            ));
                        }
                        let mut pw = req.password.0.clone().into_bytes();
                        pw.push(0);
                        conn.write(&pw).await?;
                    }
                    _ => {
                        return Err(ProtoError::protocol(
                            "the server sent an authentication step the sensor does not know",
                        ));
                    }
                },
                _ => {
                    return Err(ProtoError::protocol(
                        "the server sent an authentication step the sensor does not know",
                    ));
                }
            },
        }
    }

    // Bound the time on the server's side too, as far as the server allows: MySQL counts
    // milliseconds and applies it to SELECT; MariaDB counts seconds.
    let limit = if greeting.version.to_ascii_lowercase().contains("mariadb") {
        format!(
            "SET SESSION max_statement_time = {:.3}",
            req.timeout.as_secs_f64()
        )
    } else {
        format!(
            "SET SESSION max_execution_time = {}",
            req.timeout.as_millis()
        )
    };
    // A server that has neither (an old one, a proxy) is still safe: the poll's own timeout
    // closes the connection.
    let _ = conn.command(&limit).await;
    conn.command("START TRANSACTION READ ONLY").await?;
    let connect = started.elapsed();

    let sent = Instant::now();
    conn.seq = 0;
    let mut body = vec![0x03];
    body.extend_from_slice(query.as_bytes());
    conn.write(&body).await?;
    let mut result = DbResult {
        connect,
        server: Some(shown(&greeting.version)),
        encrypted: want_tls,
        ..DbResult::default()
    };
    let first = conn.read().await?;
    match classify(first) {
        // A statement with no result set. A SHOW or a SELECT always has one.
        Reply::Ok => {
            result.query = sent.elapsed();
            return Ok(result);
        }
        Reply::Err(e) => return Err(explain(&e)),
        Reply::Other(p) => {
            let mut at = 0;
            let columns = lenenc(&p, &mut at)?
                .ok_or_else(|| ProtoError::protocol("the server sent no column count"))?;
            if columns == 0 || columns > 4096 {
                return Err(ProtoError::protocol(
                    "the server sent an implausible number of columns",
                ));
            }
            for _ in 0..columns {
                let def = conn.read().await?;
                let mut at = 0;
                // catalog, schema, table, original table, name, original name
                let mut name = None;
                for i in 0..5 {
                    let s = lenenc_str(&def, &mut at)?;
                    if i == 4 {
                        name = s;
                    }
                }
                result
                    .columns
                    .push(clean(&String::from_utf8_lossy(name.unwrap_or_default())));
            }
            // End of the column definitions.
            let eof = conn.read().await?;
            if !(eof.first() == Some(&0xFE) && eof.len() < 9) {
                return Err(ProtoError::protocol(
                    "the server did not end the column list as expected",
                ));
            }
            loop {
                let row = conn.read().await?;
                match row.first() {
                    Some(0xFE) if row.len() < 9 => break,
                    Some(0xFF) => return Err(explain(&parse_error(&row))),
                    _ => {}
                }
                result.rows += 1;
                if result.rows > req.max_rows {
                    return Err(too_many_rows(req.max_rows));
                }
                if result.first_row.is_none() {
                    let mut at = 0;
                    let mut values = Vec::with_capacity(columns);
                    for _ in 0..columns {
                        values.push(
                            lenenc_str(&row, &mut at)?.map(|b| clean(&String::from_utf8_lossy(b))),
                        );
                    }
                    result.first_row = Some(values);
                }
            }
        }
    }
    result.query = sent.elapsed();
    // Goodbye. The transaction was read-only, so there is nothing to roll back.
    conn.seq = 0;
    let _ = conn.write(&[0x01]).await;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_scramble_matches_a_known_value() {
        // Computed with the algorithm in the MySQL documentation: password "secret", a nonce
        // of twenty bytes 0x01..0x14.
        let nonce: Vec<u8> = (1..=20).collect();
        let a = native_scramble("secret", &nonce);
        assert_eq!(a.len(), 20);
        assert_ne!(a, native_scramble("Secret", &nonce));
        assert!(native_scramble("", &nonce).is_empty());
        // Applying the server's check to the scramble recovers the stored hash.
        let stage1 = Sha1::digest(b"secret");
        let stage2 = Sha1::digest(stage1);
        let mut h = Sha1::new();
        h.update(&nonce);
        h.update(stage2);
        let mix = h.finalize();
        let recovered: Vec<u8> = a.iter().zip(mix.iter()).map(|(x, y)| x ^ y).collect();
        assert_eq!(recovered, stage1.to_vec());
    }

    #[test]
    fn sha2_scramble_has_the_length_of_a_digest_and_depends_on_the_nonce() {
        let a = sha2_scramble("secret", &[1; 20]);
        assert_eq!(a.len(), 32);
        assert_ne!(a, sha2_scramble("secret", &[2; 20]));
    }

    #[test]
    fn a_greeting_is_read_with_its_nonce_and_plugin() {
        let mut p = vec![10];
        p.extend_from_slice(b"8.4.0\0");
        p.extend_from_slice(&7u32.to_le_bytes());
        p.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        p.push(0);
        p.extend_from_slice(&0xFFFFu16.to_le_bytes());
        p.push(255);
        p.extend_from_slice(&2u16.to_le_bytes());
        p.extend_from_slice(&0xC1FFu16.to_le_bytes());
        p.push(21);
        p.extend_from_slice(&[0; 10]);
        p.extend_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0]);
        p.extend_from_slice(b"caching_sha2_password\0");
        let g = parse_greeting(&p).unwrap();
        assert_eq!(g.version, "8.4.0");
        assert_eq!(g.nonce, (1..=20).collect::<Vec<u8>>());
        assert_eq!(g.plugin, CACHING_SHA2);
        assert!(g.caps & SSL != 0 && g.caps & PLUGIN_AUTH != 0);
    }

    #[test]
    fn lengths_and_errors_are_read() {
        let mut at = 0;
        assert_eq!(lenenc(&[0x05], &mut at).unwrap(), Some(5));
        let mut at = 0;
        assert_eq!(lenenc(&[0xFC, 0x01, 0x02], &mut at).unwrap(), Some(0x0201));
        let mut at = 0;
        assert_eq!(lenenc(&[0xFB], &mut at).unwrap(), None);
        let mut at = 0;
        assert!(lenenc(&[0xFC, 0x01], &mut at).is_err());
        let mut p = vec![0xFF, 0x15, 0x04];
        p.extend_from_slice(b"#28000Access denied for user");
        let e = parse_error(&p);
        assert_eq!(e.code, 1045);
        assert_eq!(e.text, "Access denied for user");
        assert_eq!(explain(&e).kind, probeward_model::FailureKind::AuthFailed);
    }
}

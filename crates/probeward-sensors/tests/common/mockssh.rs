//! A small in-process SSH server that accepts one password, so the password path of the
//! SSH client can be exercised: a real `sshd` started by an ordinary user cannot check
//! passwords.

use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct MockSsh {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for MockSsh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct Mock {
    user: String,
    password: String,
    /// (substring of the command, what to print)
    outputs: Arc<Vec<(String, String)>>,
}

impl russh::server::Server for Mock {
    type Handler = Mock;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Mock {
        self.clone()
    }
}

impl russh::server::Handler for Mock {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.user && password == self.password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;
        let out = self
            .outputs
            .iter()
            .find(|(needle, _)| command.contains(needle.as_str()))
            .map(|(_, o)| o.clone())
            .unwrap_or_default();
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

/// Serve on a random port. `host_key_pem` is an OpenSSH private key (generate one with
/// `ssh-keygen`).
pub async fn start(
    host_key_pem: &str,
    user: &str,
    password: &str,
    outputs: Vec<(&str, &str)>,
) -> MockSsh {
    let key = russh::keys::decode_secret_key(host_key_pem, None).expect("host key");
    let config = russh::server::Config {
        keys: vec![key],
        auth_rejection_time: std::time::Duration::from_millis(10),
        auth_rejection_time_initial: Some(std::time::Duration::ZERO),
        ..Default::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let mut server = Mock {
        user: user.to_owned(),
        password: password.to_owned(),
        outputs: Arc::new(
            outputs
                .into_iter()
                .map(|(a, b)| (a.to_owned(), b.to_owned()))
                .collect(),
        ),
    };
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(Arc::new(config), &listener).await;
    });
    MockSsh { port, task }
}

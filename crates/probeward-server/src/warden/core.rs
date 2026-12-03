//! The core's Warden API as the Warden sees it: a trait, so tests can script the core, and the
//! HTTPS client that implements it.

use async_trait::async_trait;
use probeward_model::{
    CredentialRequest, RecoveryCheck, SealedBundle, SessionBrief, SessionEventsIn, SessionFinish,
    SessionId, SessionPulse, WardenHello, WardenWelcome,
};
use reqwest::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

/// The path under the core's URL.
pub const API_PATH: &str = "api/v1/warden/";

/// What can go wrong talking to the core. No variant carries a response body: what the core
/// says in an error is not shown, so nothing it echoes can reach a log.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    /// 409 or 410 on a session call: the session is over for this Warden. Stop, drop the
    /// credentials, send nothing more.
    #[error("the core ended the session")]
    Gone,
    #[error("the core refused the Warden's token")]
    Unauthorized,
    #[error("the core answered with status {0}")]
    Status(u16),
    #[error("cannot reach the core: {0}")]
    Transport(String),
    #[error("the core's answer could not be read")]
    Body,
}

#[async_trait]
pub trait CoreApi: Send + Sync {
    async fn hello(&self, hello: &WardenHello) -> Result<WardenWelcome, CoreError>;
    /// `None` when nothing waits.
    async fn claim(&self) -> Result<Option<SessionBrief>, CoreError>;
    async fn credentials(
        &self,
        session: SessionId,
        request: &CredentialRequest,
    ) -> Result<SealedBundle, CoreError>;
    async fn events(
        &self,
        session: SessionId,
        events: &SessionEventsIn,
    ) -> Result<SessionPulse, CoreError>;
    async fn recovery(&self, session: SessionId) -> Result<RecoveryCheck, CoreError>;
    async fn finish(
        &self,
        session: SessionId,
        finish: &SessionFinish,
    ) -> Result<SessionPulse, CoreError>;
}

/// `https://core/api/v1/warden/...` with the Warden's bearer token.
pub struct HttpCore {
    client: reqwest::Client,
    base: Url,
    token: Zeroizing<String>,
}

/// Most calls are quick; the recovery check rescans a sensor and may take up to 30 s.
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(60);

impl HttpCore {
    /// `core` is the core's base URL; `ca_pem`, when given, is the only authority trusted for
    /// its certificate.
    pub fn new(
        core: &Url,
        token: Zeroizing<String>,
        ca_pem: Option<&[u8]>,
    ) -> Result<HttpCore, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(1)
            .user_agent(concat!("Probeward-Warden/", env!("CARGO_PKG_VERSION")));
        if let Some(pem) = ca_pem {
            let cert = reqwest::Certificate::from_pem(pem)
                .map_err(|_| "the CA file is not a PEM certificate".to_owned())?;
            b = b.tls_certs_only([cert]);
        }
        let client = b
            .build()
            .map_err(|e| format!("cannot build the HTTP client: {e}"))?;
        let mut base = core.clone();
        if !base.path().ends_with('/') {
            let p = format!("{}/", base.path());
            base.set_path(&p);
        }
        let base = base
            .join(API_PATH)
            .map_err(|e| format!("the core URL cannot hold the API path: {e}"))?;
        Ok(HttpCore {
            client,
            base,
            token,
        })
    }

    fn url(&self, path: &str) -> Result<Url, CoreError> {
        self.base
            .join(path)
            .map_err(|_| CoreError::Transport("bad path".into()))
    }

    async fn post<B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
        session_call: bool,
    ) -> Result<Option<bytes_body::Body>, CoreError> {
        let mut req = self
            .client
            .post(self.url(path)?)
            .timeout(timeout)
            .bearer_auth(self.token.as_str());
        req = match body {
            Some(b) => {
                let json = serde_json::to_vec(b).map_err(|_| CoreError::Body)?;
                req.header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(json)
            }
            None => req,
        };
        // The error's text names the URL and the cause, never the header.
        let resp = req
            .send()
            .await
            .map_err(|e| CoreError::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        if session_call && (status == StatusCode::CONFLICT || status == StatusCode::GONE) {
            return Err(CoreError::Gone);
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(CoreError::Unauthorized);
        }
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(CoreError::Status(status.as_u16()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| CoreError::Transport(e.without_url().to_string()))?;
        Ok(Some(bytes_body::Body(bytes.to_vec())))
    }

    async fn call<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<T, CoreError> {
        match self.post(path, body, timeout, true).await? {
            Some(b) => b.json(),
            None => Err(CoreError::Body),
        }
    }
}

mod bytes_body {
    use super::CoreError;
    use serde::de::DeserializeOwned;

    /// An answer's body. Credentials arrive sealed, so this never holds one in the clear.
    pub struct Body(pub Vec<u8>);

    impl Body {
        pub fn json<T: DeserializeOwned>(&self) -> Result<T, CoreError> {
            serde_json::from_slice(&self.0).map_err(|_| CoreError::Body)
        }
    }
}

#[async_trait]
impl CoreApi for HttpCore {
    async fn hello(&self, hello: &WardenHello) -> Result<WardenWelcome, CoreError> {
        match self.post("hello", Some(hello), CALL_TIMEOUT, false).await? {
            Some(b) => b.json(),
            None => Err(CoreError::Body),
        }
    }

    async fn claim(&self) -> Result<Option<SessionBrief>, CoreError> {
        match self
            .post::<()>("sessions/claim", None, CALL_TIMEOUT, false)
            .await?
        {
            Some(b) => b.json().map(Some),
            None => Ok(None),
        }
    }

    async fn credentials(
        &self,
        session: SessionId,
        request: &CredentialRequest,
    ) -> Result<SealedBundle, CoreError> {
        self.call(
            &format!("sessions/{session}/credentials"),
            Some(request),
            CALL_TIMEOUT,
        )
        .await
    }

    async fn events(
        &self,
        session: SessionId,
        events: &SessionEventsIn,
    ) -> Result<SessionPulse, CoreError> {
        self.call(
            &format!("sessions/{session}/events"),
            Some(events),
            CALL_TIMEOUT,
        )
        .await
    }

    async fn recovery(&self, session: SessionId) -> Result<RecoveryCheck, CoreError> {
        self.call::<(), _>(
            &format!("sessions/{session}/recovery"),
            None,
            RECOVERY_TIMEOUT,
        )
        .await
    }

    async fn finish(
        &self,
        session: SessionId,
        finish: &SessionFinish,
    ) -> Result<SessionPulse, CoreError> {
        self.call(
            &format!("sessions/{session}/finish"),
            Some(finish),
            CALL_TIMEOUT,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_api_path_is_kept_under_a_base_path() {
        let token = Zeroizing::new("pww_x".to_owned());
        let c = HttpCore::new(
            &Url::parse("https://core.example.org/probeward").expect("url"),
            token,
            None,
        )
        .expect("client");
        assert_eq!(
            c.url("sessions/claim").expect("url").as_str(),
            "https://core.example.org/probeward/api/v1/warden/sessions/claim"
        );
    }
}

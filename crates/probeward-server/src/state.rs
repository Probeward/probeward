//! Shared state handed to every handler.

use crate::auth::password::PasswordHashing;
use crate::auth::totp::ReplayGuard;
use crate::catalog::{SensorCatalog, SensorsCatalog};
use crate::clock::{Clock, SystemClock};
use crate::config::ServerConfig;
use crate::control::{ControlPlane, NoRuntime};
use crate::discovery::{DiscoveryRunner, NoDiscoveryRunner};
use crate::events::EventBus;
use crate::push::PushLimiter;
use crate::spa::{AssetSource, EmbeddedAssets};
use crate::topology::{NoTopologyRunner, TopologyRunner};
use probeward_model::Timestamp;
use probeward_store::Store;
use probeward_store::metrics::PgMetricsStore;
use probeward_store::vault::Vault;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

/// Everything a request handler can reach. Cloning is cheap.
///
/// The runtime ([`crate::runtime`]) plugs in its own [`ControlPlane`] and [`DiscoveryRunner`]
/// and publishes live events on [`AppState::events`].
#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub vault: Arc<Vault>,
    /// Reads credentials kept in an external store. Without `PROBEWARD_OPENBAO_ADDR` it has no
    /// store and refuses every reference.
    pub secrets: Arc<crate::extstore::Resolver>,
    /// One per process: it caches partitions and channel sets.
    pub metrics: PgMetricsStore,
    pub config: Arc<ServerConfig>,
    pub clock: Arc<dyn Clock>,
    pub catalog: Arc<dyn SensorCatalog>,
    pub control: Arc<dyn ControlPlane>,
    pub discovery: Arc<dyn DiscoveryRunner>,
    pub topology_scans: Arc<dyn TopologyRunner>,
    pub events: EventBus,
    pub passwords: PasswordHashing,
    pub totp_replay: Arc<ReplayGuard>,
    pub assets: Arc<dyn AssetSource>,
    pub started_at: Timestamp,
    /// Reports per push token.
    pub push_limiter: Arc<PushLimiter>,
    /// Successful mutating requests that wrote no audit entry. Always zero unless a handler
    /// forgot to audit; the audit coverage test checks it.
    pub audit_misses: Arc<AtomicU64>,
    /// Successful requests to routes that check access in their handler where the handler
    /// made no access decision. Tests assert it stays zero.
    pub authz_misses: Arc<AtomicU64>,
    /// Who hangs where, for access checks.
    pub topology: Arc<crate::authz::TopologyCache>,
    /// Moves whenever any grant or global role changes, so live streams re-read their grants.
    pub access_generation: Arc<AtomicU64>,
    /// Write-held across a change that can narrow what someone may see, from before its commit
    /// until its announcement; every live stream judges each event under the read side. See
    /// [`crate::api::access_change`].
    pub access_gate: Arc<tokio::sync::RwLock<()>>,
    /// The single sign-on client: discovery and keys of the configured provider.
    pub oidc: Arc<crate::auth::oidc::OidcClient>,
}

impl AppState {
    /// State with the default seams: the [`SensorsCatalog`], [`NoRuntime`],
    /// [`NoDiscoveryRunner`], the embedded UI and the system clock. Replace fields to plug in
    /// others.
    pub fn new(store: Store, vault: Vault, config: ServerConfig) -> Result<Self, String> {
        let passwords = PasswordHashing::new(config.password_cost)?;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let oidc_loopback = config.oidc_allow_http_loopback;
        Ok(AppState {
            metrics: store.metrics(),
            store,
            vault: Arc::new(vault),
            secrets: Arc::new(crate::extstore::Resolver::none()),
            config: Arc::new(config),
            started_at: clock.now(),
            clock,
            catalog: Arc::new(SensorsCatalog::new()?),
            control: Arc::new(NoRuntime),
            discovery: Arc::new(NoDiscoveryRunner),
            topology_scans: Arc::new(NoTopologyRunner),
            events: EventBus::new(),
            passwords,
            totp_replay: Arc::new(ReplayGuard::default()),
            assets: Arc::new(EmbeddedAssets),
            audit_misses: Arc::new(AtomicU64::new(0)),
            authz_misses: Arc::new(AtomicU64::new(0)),
            topology: Arc::new(crate::authz::TopologyCache::default()),
            access_generation: Arc::new(AtomicU64::new(0)),
            access_gate: Arc::new(tokio::sync::RwLock::new(())),
            oidc: Arc::new(crate::auth::oidc::OidcClient::new(
                Arc::new(crate::auth::oidc::ReqwestOidcHttp::new()?),
                oidc_loopback,
            )),
            push_limiter: Arc::new(PushLimiter::new()),
        })
    }

    /// Read credential references through this resolver.
    pub fn with_secrets(mut self, secrets: crate::extstore::Resolver) -> Self {
        self.secrets = Arc::new(secrets);
        self
    }

    /// Use another single sign-on client: tests script the provider's answers through it.
    pub fn with_oidc(mut self, oidc: crate::auth::oidc::OidcClient) -> Self {
        self.oidc = Arc::new(oidc);
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.started_at = clock.now();
        self.clock = clock;
        self
    }

    pub fn with_control(mut self, control: Arc<dyn ControlPlane>) -> Self {
        self.control = control;
        self
    }

    pub fn with_discovery(mut self, discovery: Arc<dyn DiscoveryRunner>) -> Self {
        self.discovery = discovery;
        self
    }

    pub fn with_topology_scans(mut self, runner: Arc<dyn TopologyRunner>) -> Self {
        self.topology_scans = runner;
        self
    }

    pub fn with_catalog(mut self, catalog: Arc<dyn SensorCatalog>) -> Self {
        self.catalog = catalog;
        self
    }

    pub fn with_assets(mut self, assets: Arc<dyn AssetSource>) -> Self {
        self.assets = assets;
        self
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }
}

//! Sensors, templates and discovery fingerprinting.
//!
//! Every protocol exchange goes through a trait in [`proto`], so sensor logic is tested with
//! scripted responses and no network. Nothing here touches the database.

pub mod discovery;
pub mod error;
pub mod mib;
pub mod proto;
pub mod rate;
pub mod registry;
pub mod sensor;
pub mod sensors;
pub mod templates;
pub mod testing;
pub mod topology;

pub use error::ProtoError;
pub use proto::Clients;
pub use registry::{CredentialRequirement, ParamError, Registry};
pub use sensor::{PollContext, PollOutput, Sensor};

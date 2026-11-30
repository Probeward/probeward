//! The `netflow` sensor: the traffic a device reports as NetFlow v5, NetFlow v9 or IPFIX, by
//! host, conversation and service, for the whole device or one interface.
//!
//! It listens through the process's collector (see [`crate::proto::flow`]); the poll only sums
//! what the collector aggregated for the device in the sensor's window. See
//! `docs/sensors/netflow.md`.

use super::flow_common::{self as common, FlowParams, Spec};
use crate::proto::flow::FlowKind;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use serde_json::Value;

pub struct Netflow;

impl KindSpec for Netflow {
    const KIND: &'static str = "netflow";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = FlowParams;

    fn validate(p: &FlowParams) -> Result<(), ParamError> {
        common::validate(p)
    }

    fn identity(p: &FlowParams) -> String {
        match p.interface {
            Some(i) => format!("netflow:{i}"),
            None => "netflow".to_owned(),
        }
    }

    fn build(p: FlowParams) -> Box<dyn Sensor> {
        Box::new(NetflowSensor { params: p })
    }
}

struct NetflowSensor {
    params: FlowParams,
}

#[async_trait]
impl Sensor for NetflowSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let spec = Spec {
            kind: FlowKind::Netflow,
            params: &self.params,
        };
        common::poll(&spec, ctx, previous).await
    }
}

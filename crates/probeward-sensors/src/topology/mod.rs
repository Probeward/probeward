//! Layer-2 topology: read the neighbour and forwarding tables of the devices that answer SNMP,
//! then work out which device each one sits behind.
//!
//! [`collect`] is the only part that talks to a device, and only through [`SnmpSession`]. [`infer`]
//! is a pure function of what was collected, so the rules are tested with hand-made tables.
//! Nothing here changes a configuration: the server turns the result into proposals that an
//! operator accepts or ignores.
//!
//! [`SnmpSession`]: crate::proto::snmp::SnmpSession

mod collect;
mod infer;

pub use collect::{
    ArpEntry, CdpNeighbour, Collected, FdbEntry, FdbSource, Interface, LldpNeighbour, MAX_ROWS,
    Mac, NeighbourId, TableReport, TableState, collect, collect_with_cap, is_logical_port,
};
pub use infer::{
    Confidence, Evidence, Inference, Proposal, Protocol, RootBasis, ScopeDevice, infer,
};

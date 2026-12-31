//! mDNS-based LAN peer discovery for the `mesh.local` transport.
//!
//! Phase 1 scope: register the daemon as a mDNS service, browse for other
//! Entanglement daemons on the same link-local network, report peer announce
//! and bye-bye events on a tokio broadcast channel. Pairing, auth, and stream
//! transport are out of scope for this crate.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod announce;
mod cgroup;
pub mod discovery;
pub mod errors;
pub mod hardware;
mod nets;
pub mod peer;

pub use discovery::{
    Discovery, DiscoveryConfig, DiscoveryEvent, PAIRING_SERVICE_TYPE, SERVICE_TYPE,
};
pub use errors::DiscoveryError;
pub use hardware::{detect as detect_hardware, Probe};
pub use peer::{HardwareAdvert, LocalPeer, PeerSeen, TransportAdvert};

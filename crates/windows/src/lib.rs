//! Read-only Windows adapters. The platform layer does not own UI or launch operations.

#![deny(unsafe_op_in_unsafe_fn)]

mod host;

pub use host::{Architecture, HostError, HostStatus, probe_host};

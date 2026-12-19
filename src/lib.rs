//! WARDEN scope gate, reference model (MVP-1).
//!
//! This crate is the executable specification of the gate that will be
//! ported to Rattle and proven. It is deliberately small, has no
//! dependencies, no `unsafe`, and no panicking code paths, so that the port
//! is mostly mechanical. The theorems it must satisfy (see docs/DESIGN.md
//! section 4) are checked here by property tests in `tests/`.

#![forbid(unsafe_code)]

pub mod contract;
pub mod diff;
pub mod gate;
pub mod net;
pub mod text;

pub use contract::{valid_host, Contract, ContractError, PortRange, Technique, Window};
pub use diff::widenings;
pub use gate::{
    decide, decide_named, shadow, shadow_named, Decision, DenyReason, Gate, Request, ShadowReport,
};
pub use net::Cidr;
pub use text::{parse, render, ParseError};

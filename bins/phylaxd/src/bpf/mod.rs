//! Loading the kernel-side BPF programs (ADR 0003, ADR 0006, ADR 0007).
//!
//! [`btf`] and [`offsets`] resolve kernel struct offsets; [`hooks`] loads the object, attaches
//! the file-operation hooks and owns the maps (issue #66). [`start`] loads them at daemon
//! start-up, in audit mode (issue #68).

#![allow(
    dead_code,
    reason = "events, allow rules and enforcing arrive with the rest of #68 and #69"
)]

pub mod args;
pub mod btf;
pub mod devs;
pub mod hooks;
pub mod installed;
pub mod offsets;
pub mod refresh;
pub mod rules;
pub mod seed;
pub mod start;
pub mod watchmap;

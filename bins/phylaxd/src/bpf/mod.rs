//! Loading the kernel-side BPF programs (ADR 0003, ADR 0006).
//!
//! This is the skeleton from issue #65. [`btf`] and [`offsets`] resolve kernel struct offsets,
//! [`loader`] loads and attaches the object. The loader is not wired into the daemon's
//! start-up yet: that is issue #68.

#![allow(dead_code, reason = "wired into the daemon by the loader issue (#68)")]

pub mod btf;
pub mod loader;
pub mod offsets;

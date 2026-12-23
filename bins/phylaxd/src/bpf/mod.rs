//! Loading the kernel-side BPF programs (ADR 0003, ADR 0006, ADR 0007).
//!
//! [`btf`] and [`offsets`] resolve kernel struct offsets; [`hooks`] loads the object, attaches
//! the file-operation hooks and owns the maps (issue #66). The loader is not wired into the
//! daemon's start-up yet: that is issue #68.

#![allow(dead_code, reason = "wired into the daemon by the loader issue (#68)")]

pub mod btf;
pub mod devs;
pub mod hooks;
pub mod offsets;
pub mod seed;
pub mod watchmap;

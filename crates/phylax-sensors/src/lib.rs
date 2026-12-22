//! Event sources for Phylax: the inotify watcher ([`watch`]),
//! safe reading of the files they point at ([`content`]), the pacman transaction window
//! and the SUID/SGID sweep.
//!
//! Milestone: M1.

pub mod content;
pub mod watch;

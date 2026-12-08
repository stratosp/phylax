//! Targeted scans: ClamAV and YARA-X on the files Phylax's own events point at (the program
//! a new persistence entry would run, files installed by a blocklisted package), plus
//! quarantine.
//!
//! Uses `clamd` over its socket when it is already running, otherwise a one-off
//! `clamscan`; never keeps ClamAV resident. Interactive, scheduled and on-access scanning
//! are left to ClamUI.
//!
//! Milestone: M3.

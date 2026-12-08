//! Scan broker: decides when `ClamAV` is loaded (off, on-demand, burst, resident), talks
//! to `clamd` over its Unix socket or spawns `clamscan`, runs YARA-X rules in-process and
//! manages quarantine.
//!
//! Milestone: M3.

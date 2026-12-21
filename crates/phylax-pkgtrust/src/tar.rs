//! Just enough of the tar format to list the entry names of a sync database (T22).
//!
//! Entry data is skipped, never held in memory, except for the small pax and GNU records
//! that carry long names. Anything unexpected is an error; nothing panics.

use std::io::{self, Read};

const BLOCK: usize = 512;
/// Largest pax or GNU long-name record read into memory.
const MAX_RECORD: u64 = 64 << 10;

/// Why an archive could not be read to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TarError {
    /// It ends before the end-of-archive marker, or the decompressor failed.
    Truncated,
    /// A header, size or record is not valid.
    Malformed,
    /// More data than the limit.
    TooLarge,
}

struct Limited<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Limited<R> {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), TarError> {
        self.take_budget(buf.len() as u64)?;
        self.inner.read_exact(buf).map_err(|_| TarError::Truncated)
    }

    fn skip(&mut self, n: u64) -> Result<(), TarError> {
        self.take_budget(n)?;
        let copied = io::copy(&mut (&mut self.inner).take(n), &mut io::sink())
            .map_err(|_| TarError::Truncated)?;
        if copied == n {
            Ok(())
        } else {
            Err(TarError::Truncated)
        }
    }

    /// Reads the padding after the end marker, so the decompressor checks its trailer.
    fn drain(&mut self) -> Result<(), TarError> {
        let mut rest = (&mut self.inner).take(self.left.saturating_add(1));
        let n = io::copy(&mut rest, &mut io::sink()).map_err(|_| TarError::Truncated)?;
        self.take_budget(n)
    }

    fn take_budget(&mut self, n: u64) -> Result<(), TarError> {
        self.left = self.left.checked_sub(n).ok_or(TarError::TooLarge)?;
        Ok(())
    }
}

/// Calls `emit` with the path of every file and directory entry, reading at most
/// `max_bytes` of archive.
pub(crate) fn for_each_name(
    reader: impl Read,
    max_bytes: u64,
    mut emit: impl FnMut(&[u8]) -> Result<(), TarError>,
) -> Result<(), TarError> {
    let mut input = Limited {
        inner: reader,
        left: max_bytes,
    };
    let mut header = [0_u8; BLOCK];
    let mut long_name: Option<Vec<u8>> = None;
    loop {
        input.fill(&mut header)?;
        if header.iter().all(|&b| b == 0) {
            return input.drain();
        }
        verify_checksum(&header)?;
        let size = octal(&header[124..136]).ok_or(TarError::Malformed)?;
        let padded = size
            .checked_next_multiple_of(BLOCK as u64)
            .ok_or(TarError::Malformed)?;
        match header[156] {
            kind @ (b'x' | b'L') => {
                if size > MAX_RECORD {
                    return Err(TarError::TooLarge);
                }
                let len = usize::try_from(size).map_err(|_| TarError::TooLarge)?;
                let mut record = vec![0; len];
                input.fill(&mut record)?;
                input.skip(padded - size)?;
                if kind == b'L' {
                    long_name = Some(until_nul(&record).to_vec());
                } else if let Some(path) = pax_path(&record)? {
                    long_name = Some(path);
                }
            }
            b'0' | 0 | b'5' => {
                if let Some(name) = long_name.take() {
                    emit(&name)?;
                } else {
                    emit(&header_name(&header))?;
                }
                input.skip(padded)?;
            }
            _ => {
                long_name = None;
                input.skip(padded)?;
            }
        }
    }
}

fn until_nul(field: &[u8]) -> &[u8] {
    field.split(|&b| b == 0).next().unwrap_or_default()
}

fn header_name(header: &[u8; BLOCK]) -> Vec<u8> {
    let name = until_nul(&header[..100]);
    let prefix = if &header[257..262] == b"ustar" {
        until_nul(&header[345..500])
    } else {
        &[]
    };
    if prefix.is_empty() {
        name.to_vec()
    } else {
        [prefix, b"/", name].concat()
    }
}

/// An octal header field, ending in NUL or space.
fn octal(field: &[u8]) -> Option<u64> {
    let digits = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ')
        .take_while(|&b| b != 0 && b != b' ');
    let mut value = 0_u64;
    for b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(value)
}

fn verify_checksum(header: &[u8; BLOCK]) -> Result<(), TarError> {
    let stored = octal(&header[148..156]).ok_or(TarError::Malformed)?;
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    if stored == sum {
        Ok(())
    } else {
        Err(TarError::Malformed)
    }
}

/// The `path` value of a pax record list: `<len> <key>=<value>\n`, repeated.
fn pax_path(mut records: &[u8]) -> Result<Option<Vec<u8>>, TarError> {
    let mut path = None;
    while !records.is_empty() {
        let space = records
            .iter()
            .position(|&b| b == b' ')
            .ok_or(TarError::Malformed)?;
        let len: usize = std::str::from_utf8(&records[..space])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(TarError::Malformed)?;
        if len <= space + 1 || len > records.len() || records[len - 1] != b'\n' {
            return Err(TarError::Malformed);
        }
        if let Some(value) = records[space + 1..len - 1].strip_prefix(b"path=") {
            path = Some(value.to_vec());
        }
        records = &records[len..];
    }
    Ok(path)
}

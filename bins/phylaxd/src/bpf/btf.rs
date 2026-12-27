//! A small reader for the kernel's BTF type information.
//!
//! `rustc` cannot emit BTF field relocations (ADR 0006, addendum), so the daemon looks up
//! the byte offset of each kernel struct field the BPF programs read, in the running kernel's
//! own BTF, and hands the numbers to the programs as read-only globals. This module does
//! that lookup and nothing else: it finds a named struct and returns the byte offset of a
//! named member, including members inside anonymous structs and unions.
//!
//! The input is a file from `/sys/kernel/btf/vmlinux`, written by the kernel and readable
//! only through root-owned sysfs, but it is still parsed as untrusted bytes (threat T22): every
//! read is bounds-checked, nothing panics on malformed input, sizes are capped, and errors
//! name only what the caller asked for, never file contents.
//!
//! Format: <https://docs.kernel.org/bpf/btf.html>.

use std::fmt;

/// `BTF_MAGIC`, read little-endian. A big-endian file would show the bytes swapped.
const MAGIC: u16 = 0xeb9f;
/// Refuse files whose type section is larger than this; real kernels are under 10 MiB.
const MAX_TYPE_BYTES: usize = 64 << 20;
/// How deep anonymous structs may nest inside the struct being searched.
const MAX_NESTING: u32 = 8;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

/// Size of the fixed part of every type record: name, info, size-or-type.
const TYPE_HEADER: usize = 12;
/// Size of a struct or union member record: name, type, offset.
const MEMBER: usize = 12;
/// Size of a function parameter record: name, type.
const PARAM: usize = 8;

/// Why a field offset could not be found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtfError {
    /// The data is not BTF this reader understands (bad magic, truncated, unknown kind,
    /// or an offset that points outside the file).
    Malformed(&'static str),
    /// No struct with this name exists in the BTF.
    NoStruct(String),
    /// More than one struct has this name, so the offset would be a guess.
    AmbiguousStruct(String),
    /// No function with this name exists in the BTF.
    NoFunction(String),
    /// The struct has no member with this name.
    NoMember {
        /// The struct that was searched.
        strukt: String,
        /// The member that was not found.
        member: String,
    },
    /// The member is a bit-field or does not start on a byte boundary.
    NotByteAligned {
        /// The struct that was searched.
        strukt: String,
        /// The member that is not byte aligned.
        member: String,
    },
}

impl fmt::Display for BtfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "kernel BTF is not usable: {why}"),
            Self::NoStruct(s) => write!(f, "kernel BTF has no struct {s}"),
            Self::NoFunction(s) => write!(f, "kernel BTF has no function {s}"),
            Self::AmbiguousStruct(s) => write!(f, "kernel BTF has more than one struct {s}"),
            Self::NoMember { strukt, member } => {
                write!(f, "kernel struct {strukt} has no member {member}")
            }
            Self::NotByteAligned { strukt, member } => {
                write!(f, "kernel struct {strukt} member {member} is a bit-field")
            }
        }
    }
}

impl std::error::Error for BtfError {}

/// Parsed BTF: the raw bytes plus an index of where each type record starts.
#[derive(Debug)]
pub struct Btf {
    data: Vec<u8>,
    type_start: usize,
    str_start: usize,
    str_len: usize,
    /// Start of each type record, relative to `type_start`. Type id `n` is `index[n - 1]`.
    index: Vec<u32>,
}

/// Where a member sits, in bits from the start of the outer struct.
#[derive(Clone, Copy)]
enum Placement {
    Bits(u32),
    Bitfield,
}

/// One decoded type record header.
#[derive(Clone, Copy)]
struct Record {
    name_off: u32,
    kind: u32,
    kind_flag: bool,
    vlen: usize,
    size_or_type: u32,
    /// Where the record's extra data (members, parameters, ...) starts in `Btf::data`.
    extra: usize,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

impl Btf {
    /// Parses BTF bytes (as in `/sys/kernel/btf/vmlinux`).
    ///
    /// # Errors
    /// [`BtfError::Malformed`] if the header, sections or any type record is invalid.
    pub fn parse(data: Vec<u8>) -> Result<Self, BtfError> {
        let bad = BtfError::Malformed;
        let magic = data
            .get(0..2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or(bad("shorter than the header"))?;
        if magic != MAGIC {
            return Err(bad("wrong magic (not little-endian BTF)"));
        }
        let field = |at| {
            u32_at(&data, at)
                .map(|v| v as usize)
                .ok_or(bad("shorter than the header"))
        };
        let hdr_len = field(4)?;
        let type_off = field(8)?;
        let type_len = field(12)?;
        let str_off = field(16)?;
        let str_len = field(20)?;
        if type_len > MAX_TYPE_BYTES {
            return Err(bad("type section is implausibly large"));
        }
        let type_start = hdr_len
            .checked_add(type_off)
            .ok_or(bad("type offset overflows"))?;
        let str_start = hdr_len
            .checked_add(str_off)
            .ok_or(bad("string offset overflows"))?;
        let type_end = type_start
            .checked_add(type_len)
            .ok_or(bad("type section overflows"))?;
        let str_end = str_start
            .checked_add(str_len)
            .ok_or(bad("string section overflows"))?;
        if type_end > data.len() || str_end > data.len() {
            return Err(bad("a section reaches past the end of the file"));
        }

        let mut btf = Self {
            data,
            type_start,
            str_start,
            str_len,
            index: Vec::new(),
        };
        let mut at = 0usize;
        let mut index = Vec::new();
        while at < type_len {
            index.push(u32::try_from(at).map_err(|_| bad("type section is too large"))?);
            let rec = btf.record_at(at)?;
            at = rec
                .extra
                .checked_sub(type_start)
                .and_then(|n| n.checked_add(extra_len(&rec)?))
                .ok_or(bad("unknown type kind"))?;
        }
        if at != type_len {
            return Err(bad("the last type record is cut short"));
        }
        btf.index = index;
        Ok(btf)
    }

    /// This BTF followed by a module's (`/sys/kernel/btf/<module>`). A module's BTF holds only
    /// its own types; its type ids and string offsets carry on from the kernel's, so putting
    /// the two sections end to end gives one ordinary BTF.
    ///
    /// # Errors
    /// [`BtfError::Malformed`] if the module's BTF is invalid.
    pub fn with_module(&self, module: Vec<u8>) -> Result<Self, BtfError> {
        let module = Self::parse(module)?;
        let types = [self.types()?, module.types()?].concat();
        let strings = [self.strings(), module.strings()].concat();
        let len = |bytes: &[u8]| {
            u32::try_from(bytes.len()).map_err(|_| BtfError::Malformed("sections are too large"))
        };
        // magic, version and flags, then: header length, types at 0, strings after them.
        let mut data = MAGIC.to_le_bytes().to_vec();
        data.extend([1, 0]);
        for field in [24, 0, len(&types)?, len(&types)?, len(&strings)?] {
            data.extend(u32::to_le_bytes(field));
        }
        data.extend(types);
        data.extend(strings);
        Self::parse(data)
    }

    /// The type section.
    fn types(&self) -> Result<&[u8], BtfError> {
        // The header said where it is; `parse` checked that the records fill it exactly.
        let len = match self.index.last() {
            None => 0,
            Some(&last) => {
                let rec = self.record_at(last as usize)?;
                rec.extra - self.type_start
                    + extra_len(&rec).ok_or(BtfError::Malformed("unknown type kind"))?
            }
        };
        self.data
            .get(self.type_start..self.type_start + len)
            .ok_or(BtfError::Malformed("type section is cut short"))
    }

    /// The string section.
    fn strings(&self) -> &[u8] {
        &self.data[self.str_start..self.str_start + self.str_len]
    }

    /// Decodes the record at `rel` bytes into the type section.
    fn record_at(&self, rel: usize) -> Result<Record, BtfError> {
        let bad = BtfError::Malformed;
        let at = self
            .type_start
            .checked_add(rel)
            .ok_or(bad("type offset overflows"))?;
        let name_off = u32_at(&self.data, at).ok_or(bad("type record is cut short"))?;
        let info = u32_at(&self.data, at + 4).ok_or(bad("type record is cut short"))?;
        let size_or_type = u32_at(&self.data, at + 8).ok_or(bad("type record is cut short"))?;
        Ok(Record {
            name_off,
            kind: (info >> 24) & 0x1f,
            kind_flag: info >> 31 == 1,
            vlen: (info & 0xffff) as usize,
            size_or_type,
            extra: at + TYPE_HEADER,
        })
    }

    /// The record for type id `id` (ids start at 1; 0 is `void`).
    fn record(&self, id: u32) -> Result<Record, BtfError> {
        let slot = (id as usize)
            .checked_sub(1)
            .ok_or(BtfError::Malformed("reference to void"))?;
        let rel = *self
            .index
            .get(slot)
            .ok_or(BtfError::Malformed("type id out of range"))?;
        self.record_at(rel as usize)
    }

    /// The NUL-terminated string at `off` in the string section; invalid UTF-8 reads as "".
    fn name(&self, off: u32) -> &str {
        let off = off as usize;
        if off >= self.str_len {
            return "";
        }
        let bytes = &self.data[self.str_start + off..self.str_start + self.str_len];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..end]).unwrap_or("")
    }

    /// Follows typedefs and qualifiers until a real type, so `const struct foo` finds `foo`.
    fn strip(&self, mut id: u32) -> Result<(u32, Record), BtfError> {
        for _ in 0..MAX_NESTING {
            let rec = self.record(id)?;
            match rec.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    id = rec.size_or_type;
                }
                _ => return Ok((id, rec)),
            }
        }
        Err(BtfError::Malformed("typedef chain is too deep"))
    }

    /// Returns the byte offset of `member` in `struct strukt`.
    ///
    /// Members of anonymous structs and unions are found as if they were direct members, as C
    /// does, with their enclosing offsets added.
    ///
    /// # Errors
    /// [`BtfError::NoStruct`], [`BtfError::AmbiguousStruct`], [`BtfError::NoMember`],
    /// [`BtfError::NotByteAligned`] or [`BtfError::Malformed`].
    pub fn member_offset(&self, strukt: &str, member: &str) -> Result<u32, BtfError> {
        let mut found = None;
        for (slot, &rel) in self.index.iter().enumerate() {
            let rec = self.record_at(rel as usize)?;
            // A struct with no members is a forward declaration's stand-in; skip it.
            if rec.kind == KIND_STRUCT && rec.vlen > 0 && self.name(rec.name_off) == strukt {
                if found.is_some() {
                    return Err(BtfError::AmbiguousStruct(strukt.to_owned()));
                }
                found = Some(
                    u32::try_from(slot + 1).map_err(|_| BtfError::Malformed("too many types"))?,
                );
            }
        }
        let id = found.ok_or_else(|| BtfError::NoStruct(strukt.to_owned()))?;
        let bits = self
            .find_member(id, member, 0)?
            .ok_or_else(|| BtfError::NoMember {
                strukt: strukt.to_owned(),
                member: member.to_owned(),
            })?;
        match bits {
            Placement::Bits(bits) if bits % 8 == 0 => Ok(bits / 8),
            _ => Err(BtfError::NotByteAligned {
                strukt: strukt.to_owned(),
                member: member.to_owned(),
            }),
        }
    }

    /// The parameter names of the kernel function `name`.
    ///
    /// # Errors
    /// [`BtfError::NoFunction`] or [`BtfError::Malformed`].
    pub fn func_params(&self, name: &str) -> Result<Vec<String>, BtfError> {
        for &rel in &self.index {
            let rec = self.record_at(rel as usize)?;
            if rec.kind != KIND_FUNC || self.name(rec.name_off) != name {
                continue;
            }
            let proto = self.record(rec.size_or_type)?;
            if proto.kind != KIND_FUNC_PROTO {
                return Err(BtfError::Malformed("a function without a prototype"));
            }
            return (0..proto.vlen)
                .map(|n| {
                    u32_at(&self.data, proto.extra + n * PARAM)
                        .map(|off| self.name(off).to_owned())
                        .ok_or(BtfError::Malformed("parameter is cut short"))
                })
                .collect();
        }
        Err(BtfError::NoFunction(name.to_owned()))
    }

    /// Searches struct or union `id` for `member`. The outer `Option` is "was it found"; the
    /// placement says whether it is a bit-field. Offsets are in bits.
    fn find_member(
        &self,
        id: u32,
        member: &str,
        depth: u32,
    ) -> Result<Option<Placement>, BtfError> {
        if depth > MAX_NESTING {
            return Err(BtfError::Malformed("anonymous structs nest too deeply"));
        }
        let rec = self.record(id)?;
        if rec.kind != KIND_STRUCT && rec.kind != KIND_UNION {
            return Err(BtfError::Malformed("expected a struct or union"));
        }
        for n in 0..rec.vlen {
            let at = rec.extra + n * MEMBER;
            let name_off =
                u32_at(&self.data, at).ok_or(BtfError::Malformed("member is cut short"))?;
            let ty =
                u32_at(&self.data, at + 4).ok_or(BtfError::Malformed("member is cut short"))?;
            let raw =
                u32_at(&self.data, at + 8).ok_or(BtfError::Malformed("member is cut short"))?;
            // With kind_flag the top 8 bits are a bit-field size and the rest the bit offset.
            let (bit_offset, bitfield) = if rec.kind_flag {
                (raw & 0x00ff_ffff, raw >> 24 != 0)
            } else {
                (raw, false)
            };
            if name_off != 0 {
                if self.name(name_off) == member {
                    return Ok(Some(if bitfield {
                        Placement::Bitfield
                    } else {
                        Placement::Bits(bit_offset)
                    }));
                }
                continue;
            }
            // Anonymous member: its own members count as ours.
            let (inner, inner_rec) = self.strip(ty)?;
            if (inner_rec.kind == KIND_STRUCT || inner_rec.kind == KIND_UNION)
                && let Some(found) = self.find_member(inner, member, depth + 1)?
            {
                return Ok(Some(match found {
                    Placement::Bits(bits) => bits
                        .checked_add(bit_offset)
                        .map_or(Placement::Bitfield, Placement::Bits),
                    Placement::Bitfield => Placement::Bitfield,
                }));
            }
        }
        Ok(None)
    }
}

/// Bytes of extra data after the 12-byte header, or `None` for a kind this reader does not know.
fn extra_len(rec: &Record) -> Option<usize> {
    Some(match rec.kind {
        KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT
        | KIND_FUNC | KIND_FLOAT | KIND_TYPE_TAG => 0,
        KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
        KIND_ARRAY => 12,
        KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => rec.vlen.checked_mul(12)?,
        KIND_ENUM | KIND_FUNC_PROTO => rec.vlen.checked_mul(8)?,
        _ => return None,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A BTF with one function, taking parameters with these names.
    pub(crate) fn function(name: &str, params: &[&str]) -> Btf {
        let mut b = Builder::new();
        b.int("int");
        let vlen = u32::try_from(params.len()).unwrap();
        b.rec("", KIND_FUNC_PROTO, false, vlen, 1);
        for param in params {
            let n = b.string(param);
            for w in [n, 1] {
                b.types.extend_from_slice(&w.to_le_bytes());
            }
        }
        b.rec(name, KIND_FUNC, false, 0, 2);
        Btf::parse(b.finish()).unwrap()
    }

    /// Builds a small BTF blob: strings first, then type records.
    #[derive(Default)]
    struct Builder {
        strings: Vec<u8>,
        types: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Self {
                strings: vec![0],
                types: Vec::new(),
            }
        }

        fn string(&mut self, s: &str) -> u32 {
            if s.is_empty() {
                return 0;
            }
            let at = u32::try_from(self.strings.len()).unwrap();
            self.strings.extend_from_slice(s.as_bytes());
            self.strings.push(0);
            at
        }

        fn rec(&mut self, name: &str, kind: u32, kind_flag: bool, vlen: u32, size_or_type: u32) {
            let n = self.string(name);
            let info = (u32::from(kind_flag) << 31) | (kind << 24) | vlen;
            for w in [n, info, size_or_type] {
                self.types.extend_from_slice(&w.to_le_bytes());
            }
        }

        fn member(&mut self, name: &str, ty: u32, offset: u32) {
            let n = self.string(name);
            for w in [n, ty, offset] {
                self.types.extend_from_slice(&w.to_le_bytes());
            }
        }

        fn int(&mut self, name: &str) {
            self.rec(name, KIND_INT, false, 0, 8);
            self.types.extend_from_slice(&0x0000_0040u32.to_le_bytes());
        }

        fn finish(&self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&MAGIC.to_le_bytes());
            out.extend_from_slice(&[1, 0]);
            let words = [
                24,
                0,
                u32::try_from(self.types.len()).unwrap(),
                u32::try_from(self.types.len()).unwrap(),
                u32::try_from(self.strings.len()).unwrap(),
            ];
            for w in words {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strings);
            out
        }
    }

    /// Type ids in the fixture: 1 `long`, 2 `struct inode`, 3 ptr to inode, 4 `struct file`,
    /// 5 typedef `ino_t` of long, 6 anonymous union, 7 `struct nested`, 8 const of nested.
    fn fixture() -> Btf {
        let mut b = Builder::new();
        b.int("long"); // 1
        b.rec("inode", KIND_STRUCT, false, 2, 24); // 2
        b.member("i_mode", 1, 0);
        b.member("i_ino", 1, 64 * 8);
        b.rec("", KIND_PTR, false, 0, 2); // 3
        b.rec("file", KIND_STRUCT, false, 3, 48); // 4
        b.member("f_mode", 1, 0);
        b.member("f_inode", 3, 32 * 8);
        b.member("f_flags", 1, 40 * 8);
        b.rec("ino_t", KIND_TYPEDEF, false, 0, 1); // 5
        b.rec("", KIND_UNION, false, 2, 16); // 6
        b.member("a", 5, 0);
        b.member("b", 1, 0);
        b.rec("nested", KIND_STRUCT, false, 2, 40); // 7
        b.member("first", 1, 0);
        b.member("", 6, 8 * 8);
        b.rec("", KIND_CONST, false, 0, 7); // 8
        b.rec("holder", KIND_STRUCT, false, 2, 80); // 9
        b.member("pad", 1, 0);
        b.member("", 8, 8 * 8);
        Btf::parse(b.finish()).unwrap()
    }

    #[test]
    fn finds_direct_members() {
        let btf = fixture();
        assert_eq!(btf.member_offset("file", "f_inode"), Ok(32));
        assert_eq!(btf.member_offset("inode", "i_ino"), Ok(64));
        assert_eq!(btf.member_offset("inode", "i_mode"), Ok(0));
    }

    #[test]
    fn finds_members_in_anonymous_unions_with_the_outer_offset_added() {
        let btf = fixture();
        assert_eq!(btf.member_offset("nested", "a"), Ok(8));
        // `holder` reaches `nested`'s members through a const-qualified anonymous member.
        assert_eq!(btf.member_offset("holder", "first"), Ok(8));
        assert_eq!(btf.member_offset("holder", "b"), Ok(16));
    }

    #[test]
    fn names_what_is_missing() {
        let btf = fixture();
        assert_eq!(
            btf.member_offset("socket", "x"),
            Err(BtfError::NoStruct("socket".into()))
        );
        assert_eq!(
            btf.member_offset("file", "f_nothing"),
            Err(BtfError::NoMember {
                strukt: "file".into(),
                member: "f_nothing".into()
            })
        );
    }

    #[test]
    fn refuses_a_struct_defined_twice() {
        let mut b = Builder::new();
        b.int("long");
        for _ in 0..2 {
            b.rec("dup", KIND_STRUCT, false, 1, 8);
            b.member("x", 1, 0);
        }
        let btf = Btf::parse(b.finish()).unwrap();
        assert_eq!(
            btf.member_offset("dup", "x"),
            Err(BtfError::AmbiguousStruct("dup".into()))
        );
    }

    #[test]
    fn refuses_bit_fields() {
        let mut b = Builder::new();
        b.int("long");
        b.rec("bits", KIND_STRUCT, true, 2, 8);
        b.member("flag", 1, (3 << 24) | 5); // 3 bits wide at bit 5
        b.member("whole", 1, 8); // kind_flag set but size 0: a plain member at bit 8
        let btf = Btf::parse(b.finish()).unwrap();
        assert!(matches!(
            btf.member_offset("bits", "flag"),
            Err(BtfError::NotByteAligned { .. })
        ));
        assert_eq!(btf.member_offset("bits", "whole"), Ok(1));
    }

    #[test]
    fn rejects_malformed_input_without_panicking() {
        let good = {
            let mut b = Builder::new();
            b.int("long");
            b.finish()
        };
        assert!(Btf::parse(Vec::new()).is_err());
        assert!(Btf::parse(vec![0x9f, 0xeb]).is_err());
        let mut wrong_magic = good.clone();
        wrong_magic[0] = 0;
        assert!(Btf::parse(wrong_magic).is_err());
        // Every truncation of a valid file must be an error or a valid parse, never a panic.
        for cut in 0..good.len() {
            let _ = Btf::parse(good[..cut].to_vec());
        }
        // A section that claims to reach past the end.
        let mut long = good.clone();
        long[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Btf::parse(long).is_err());
        // An unknown type kind.
        let mut unknown = good;
        unknown[24 + 7] = 0x1e; // kind 30 in the top byte of `info`
        assert!(Btf::parse(unknown).is_err());
    }

    #[test]
    fn a_type_that_refers_to_itself_does_not_loop() {
        let mut b = Builder::new();
        b.rec("loop", KIND_TYPEDEF, false, 0, 1); // typedef of itself
        b.rec("s", KIND_STRUCT, false, 1, 8);
        b.member("", 1, 0); // anonymous member whose type is the typedef loop
        let btf = Btf::parse(b.finish()).unwrap();
        assert!(matches!(
            btf.member_offset("s", "x"),
            Err(BtfError::Malformed(_))
        ));
    }
}

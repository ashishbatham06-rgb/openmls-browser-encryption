//! State snapshot codec.
//!
//! Layout of every exported blob:
//!
//! ```text
//! magic (8 bytes) | version (u32 BE) | payload | SHA-256(magic|version|payload) (32 bytes)
//! ```
//!
//! The SHA-256 trailer detects truncation and accidental corruption only. It
//! is NOT authentication: the caller must encrypt the blob at rest with
//! AES-256-GCM (or another AEAD) before writing it to IndexedDB.
//!
//! The payload is a simple length-prefixed binary encoding. Every read is
//! bounds-checked and returns an error instead of panicking.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::error::{err, ErrorCode, Result};

/// Length of the magic header.
pub const MAGIC_LEN: usize = 8;
/// Length of the SHA-256 trailer.
pub const TRAILER_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC_LEN + 4;

/// Wrap `payload` with the magic header, version tag and SHA-256 trailer.
pub fn seal(magic: &[u8; MAGIC_LEN], version: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + TRAILER_LEN);
    out.extend_from_slice(magic);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(payload);
    let digest = Sha256::digest(&out);
    out.extend_from_slice(digest.as_slice());
    out
}

/// Verify header, version and trailer, returning the payload slice.
///
/// Fails closed: wrong magic, wrong version, bad checksum or truncation are
/// all errors and nothing is returned.
pub fn open<'a>(
    magic: &[u8; MAGIC_LEN],
    version: u32,
    bytes: &'a [u8],
    max_len: usize,
) -> Result<&'a [u8]> {
    if bytes.len() > max_len {
        return err(ErrorCode::InputTooLarge, "state blob exceeds size limit");
    }
    if bytes.len() < HEADER_LEN + TRAILER_LEN {
        return err(ErrorCode::StateCorrupt, "state blob is truncated");
    }
    let (body, trailer) = bytes.split_at(bytes.len() - TRAILER_LEN);
    let (found_magic, rest) = body.split_at(MAGIC_LEN);
    if found_magic != magic {
        return err(
            ErrorCode::StateBadMagic,
            "state blob has a wrong magic header",
        );
    }
    let (version_bytes, payload) = rest.split_at(4);
    let mut v = [0u8; 4];
    v.copy_from_slice(version_bytes);
    if u32::from_be_bytes(v) != version {
        return err(
            ErrorCode::StateBadVersion,
            "state blob has an unsupported version",
        );
    }
    let digest = Sha256::digest(body);
    if digest.as_slice() != trailer {
        return err(
            ErrorCode::StateBadChecksum,
            "state blob checksum does not match",
        );
    }
    Ok(payload)
}

/// Append-only payload writer.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// New empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Write one byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Write a big-endian u64.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Write a u32-length-prefixed byte string.
    pub fn bytes(&mut self, v: &[u8]) -> Result<()> {
        let len = u32::try_from(v.len())
            .or_else(|_| err(ErrorCode::Internal, "field too large to encode"))?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(v);
        Ok(())
    }

    /// Write a key/value map in sorted key order (deterministic output).
    pub fn map(&mut self, map: &HashMap<Vec<u8>, Vec<u8>>) -> Result<()> {
        let mut entries: Vec<(&Vec<u8>, &Vec<u8>)> = map.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let count = u32::try_from(entries.len())
            .or_else(|_| err(ErrorCode::Internal, "too many entries to encode"))?;
        self.buf.extend_from_slice(&count.to_be_bytes());
        for (k, v) in entries {
            self.bytes(k)?;
            self.bytes(v)?;
        }
        Ok(())
    }

    /// Consume the writer and return the payload.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounds-checked payload reader.
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Read from `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return err(ErrorCode::StateCorrupt, "state payload is truncated");
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    /// Read one byte.
    pub fn u8(&mut self) -> Result<u8> {
        let b = self.take(1)?;
        b.first()
            .copied()
            .ok_or(())
            .or_else(|_| err(ErrorCode::StateCorrupt, "state payload is truncated"))
    }

    /// Read a 0/1 flag.
    pub fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => err(ErrorCode::StateCorrupt, "state payload has an invalid flag"),
        }
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(u32::from_be_bytes(a))
    }

    /// Read a big-endian u64.
    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    /// Read a u32-length-prefixed byte string.
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    /// Read a length-prefixed UTF-8 string.
    pub fn string(&mut self) -> Result<String> {
        let b = self.bytes()?;
        match core::str::from_utf8(b) {
            Ok(s) => Ok(s.to_owned()),
            Err(_) => err(ErrorCode::StateCorrupt, "state payload has invalid UTF-8"),
        }
    }

    /// Read a fixed-size byte array stored as a length-prefixed byte string.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.bytes()?;
        if b.len() != N {
            return err(
                ErrorCode::StateCorrupt,
                "state payload field has a wrong length",
            );
        }
        let mut a = [0u8; N];
        a.copy_from_slice(b);
        Ok(a)
    }

    /// Read a key/value map.
    pub fn map(&mut self) -> Result<HashMap<Vec<u8>, Vec<u8>>> {
        let count = self.u32()? as usize;
        // Each entry needs at least 8 bytes of length prefixes, so a hostile
        // count cannot trigger a huge allocation.
        if count > self.buf.len() / 8 {
            return err(ErrorCode::StateCorrupt, "state payload map is truncated");
        }
        let mut map = HashMap::with_capacity(count);
        for _ in 0..count {
            let k = self.bytes()?.to_vec();
            let v = self.bytes()?.to_vec();
            if map.insert(k, v).is_some() {
                return err(
                    ErrorCode::StateCorrupt,
                    "state payload map has a duplicate key",
                );
            }
        }
        Ok(map)
    }

    /// Require that the whole payload was consumed.
    pub fn finish(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            err(ErrorCode::StateCorrupt, "state payload has trailing bytes")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: &[u8; 8] = b"TESTMAGC";

    #[test]
    fn seal_open_round_trip() {
        let sealed = seal(MAGIC, 7, b"hello");
        assert_eq!(
            open(MAGIC, 7, &sealed, 1024).map(<[u8]>::to_vec),
            Ok(b"hello".to_vec())
        );
    }

    #[test]
    fn open_fails_closed() {
        let sealed = seal(MAGIC, 7, b"hello");
        let code = |r: Result<&[u8]>| r.map(|_| ()).map_err(|e| e.code);

        assert_eq!(
            code(open(b"OTHERMAG", 7, &sealed, 1024)),
            Err(ErrorCode::StateBadMagic)
        );
        assert_eq!(
            code(open(MAGIC, 8, &sealed, 1024)),
            Err(ErrorCode::StateBadVersion)
        );
        assert_eq!(
            code(open(MAGIC, 7, &sealed, 10)),
            Err(ErrorCode::InputTooLarge)
        );
        assert_eq!(
            code(open(MAGIC, 7, &sealed[..20], 1024)),
            Err(ErrorCode::StateCorrupt)
        );
        assert_eq!(
            code(open(MAGIC, 7, &sealed[..sealed.len() - 1], 1024)),
            Err(ErrorCode::StateBadChecksum)
        );
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            assert!(
                open(MAGIC, 7, &bad, 1024).is_err(),
                "flip at byte {i} accepted"
            );
        }
    }

    #[test]
    fn reader_never_panics_on_garbage() {
        for len in 0..64usize {
            let garbage = vec![0xFFu8; len];
            let mut r = Reader::new(&garbage);
            let _ = r.flag();
            let _ = r.bytes();
            let _ = r.map();
            let _ = r.u64();
            let _ = r.string();
            let _ = r.array::<32>();
        }
    }

    #[test]
    fn map_round_trip_is_deterministic() {
        let mut m = HashMap::new();
        for i in 0..50u8 {
            m.insert(vec![i, 1, 2], vec![i; 3]);
        }
        let encode = |m: &HashMap<Vec<u8>, Vec<u8>>| {
            let mut w = Writer::new();
            w.map(m).map(|_| w.finish())
        };
        let a = encode(&m);
        let b = encode(&m.clone());
        assert_eq!(a, b);
        let a = a.unwrap_or_default();
        let mut r = Reader::new(&a);
        assert_eq!(r.map(), Ok(m));
        assert_eq!(r.finish(), Ok(()));
    }
}

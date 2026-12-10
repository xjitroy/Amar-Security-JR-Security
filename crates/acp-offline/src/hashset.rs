//! Binary known-malware hash set (`hashes.bin`).
//!
//! Layout (all integers little-endian, entries sorted ascending):
//!   magic "ACPH" (4 B)
//!   u32 sha256_count, then count * 32 B SHA-256 digests
//!   u32 sha1_count,   then count * 20 B SHA-1 digests   (optional section)
//!   u32 md5_count,    then count * 16 B MD5 digests     (optional section)
//!
//! Trailing sections may be omitted entirely (EOF right after the SHA-256
//! section means zero SHA-1/MD5 entries). Lookups are binary searches over
//! the sorted in-memory vectors; parsing validates magic, section lengths
//! and ascending order so a corrupt pack fails loudly at load time instead
//! of silently missing matches.

use thiserror::Error;

pub const MAGIC: &[u8; 4] = b"ACPH";

#[derive(Debug, Error)]
pub enum HashSetError {
    #[error("hashes.bin too short: {0} bytes")]
    TooShort(usize),
    #[error("hashes.bin bad magic")]
    BadMagic,
    #[error("hashes.bin truncated {section} section: need {need} bytes, have {have}")]
    Truncated {
        section: &'static str,
        need: usize,
        have: usize,
    },
    #[error("hashes.bin {section} entries not sorted ascending")]
    Unsorted { section: &'static str },
    #[error("hashes.bin has {0} trailing bytes")]
    Trailing(usize),
}

/// Sorted SHA-256/SHA-1/MD5 digest sets. Immutable after construction.
#[derive(Debug, Clone, Default)]
pub struct HashSet {
    sha256: Vec<[u8; 32]>,
    sha1: Vec<[u8; 20]>,
    md5: Vec<[u8; 16]>,
}

fn read_count(bytes: &[u8], off: usize, section: &'static str) -> Result<(usize, usize), HashSetError> {
    if bytes.len() < off + 4 {
        return Err(HashSetError::Truncated {
            section,
            need: off + 4,
            have: bytes.len(),
        });
    }
    let n = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
    Ok((n, off + 4))
}

fn read_section<const N: usize>(
    bytes: &[u8],
    off: usize,
    section: &'static str,
) -> Result<(Vec<[u8; N]>, usize), HashSetError> {
    let (count, mut off) = read_count(bytes, off, section)?;
    let need = off + count * N;
    if bytes.len() < need {
        return Err(HashSetError::Truncated {
            section,
            need,
            have: bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut entry = [0u8; N];
        entry.copy_from_slice(&bytes[off..off + N]);
        out.push(entry);
        off += N;
    }
    if out.windows(2).any(|w| w[0] >= w[1]) {
        return Err(HashSetError::Unsorted { section });
    }
    Ok((out, off))
}

impl HashSet {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parse a `hashes.bin` payload.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HashSetError> {
        if bytes.len() < 8 {
            return Err(HashSetError::TooShort(bytes.len()));
        }
        if &bytes[0..4] != MAGIC {
            return Err(HashSetError::BadMagic);
        }
        let (sha256, mut off) = read_section::<32>(bytes, 4, "sha256")?;
        let mut sha1 = Vec::new();
        let mut md5 = Vec::new();
        if off < bytes.len() {
            let (v, next) = read_section::<20>(bytes, off, "sha1")?;
            sha1 = v;
            off = next;
        }
        if off < bytes.len() {
            let (v, next) = read_section::<16>(bytes, off, "md5")?;
            md5 = v;
            off = next;
        }
        if off != bytes.len() {
            return Err(HashSetError::Trailing(bytes.len() - off));
        }
        Ok(Self { sha256, sha1, md5 })
    }

    /// Build from unsorted digest lists (pack tooling / tests). Inputs are
    /// sorted and deduplicated.
    pub fn from_digests(
        mut sha256: Vec<[u8; 32]>,
        mut sha1: Vec<[u8; 20]>,
        mut md5: Vec<[u8; 16]>,
    ) -> Self {
        sha256.sort_unstable();
        sha256.dedup();
        sha1.sort_unstable();
        sha1.dedup();
        md5.sort_unstable();
        md5.dedup();
        Self { sha256, sha1, md5 }
    }

    /// Serialize to the `hashes.bin` layout. SHA-1/MD5 sections are always
    /// written (possibly with count 0) so writers and readers agree.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 4 + self.sha256.len() * 32 + 4 + self.sha1.len() * 20 + 4 + self.md5.len() * 16,
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.sha256.len() as u32).to_le_bytes());
        for d in &self.sha256 {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&(self.sha1.len() as u32).to_le_bytes());
        for d in &self.sha1 {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&(self.md5.len() as u32).to_le_bytes());
        for d in &self.md5 {
            out.extend_from_slice(d);
        }
        out
    }

    pub fn contains_sha256(&self, digest: &[u8; 32]) -> bool {
        self.sha256.binary_search(digest).is_ok()
    }

    pub fn contains_sha1(&self, digest: &[u8; 20]) -> bool {
        self.sha1.binary_search(digest).is_ok()
    }

    pub fn contains_md5(&self, digest: &[u8; 16]) -> bool {
        self.md5.binary_search(digest).is_ok()
    }

    pub fn sha256_count(&self) -> usize {
        self.sha256.len()
    }

    pub fn sha1_count(&self) -> usize {
        self.sha1.len()
    }

    pub fn md5_count(&self) -> usize {
        self.md5.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sha256.is_empty() && self.sha1.is_empty() && self.md5.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn d256(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[test]
    fn roundtrip_and_lookup() {
        let known = d256(b"known-malware-fixture");
        let other = d256(b"other");
        let set = HashSet::from_digests(vec![other, known], vec![[7u8; 20]], vec![[9u8; 16]]);
        let bytes = set.to_bytes();
        let parsed = HashSet::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.sha256_count(), 2);
        assert_eq!(parsed.sha1_count(), 1);
        assert_eq!(parsed.md5_count(), 1);
        assert!(parsed.contains_sha256(&known));
        assert!(parsed.contains_sha256(&other));
        assert!(!parsed.contains_sha256(&d256(b"unknown")));
        assert!(parsed.contains_sha1(&[7u8; 20]));
        assert!(!parsed.contains_sha1(&[8u8; 20]));
        assert!(parsed.contains_md5(&[9u8; 16]));
        assert!(!parsed.contains_md5(&[1u8; 16]));
    }

    #[test]
    fn sha256_only_file_without_trailing_sections_parses() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&d256(b"x"));
        let parsed = HashSet::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.sha256_count(), 1);
        assert_eq!(parsed.sha1_count(), 0);
        assert_eq!(parsed.md5_count(), 0);
    }

    #[test]
    fn corrupt_inputs_are_rejected() {
        assert!(HashSet::from_bytes(&[]).is_err());
        assert!(HashSet::from_bytes(b"XXXX....").is_err());
        // Truncated entries.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&d256(b"x"));
        assert!(HashSet::from_bytes(&bytes).is_err());
        // Unsorted entries.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&[0xFFu8; 32]);
        bytes.extend_from_slice(&[0x00u8; 32]);
        assert!(HashSet::from_bytes(&bytes).is_err());
        // Trailing garbage.
        let mut bytes = HashSet::from_digests(vec![d256(b"x")], vec![], vec![]).to_bytes();
        bytes.push(0xAB);
        assert!(HashSet::from_bytes(&bytes).is_err());
    }
}

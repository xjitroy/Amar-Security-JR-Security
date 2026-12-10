//! Offline IP→country lookup from a compact binary range table.
//!
//! Data: DB-IP IP to Country Lite (CC BY 4.0; the app credits
//! "IP Geolocation by DB-IP"). The table is built by
//! `scripts/build-geoip-asset.py` into `geoip_country.bin.deflate` and
//! inflated once at init. Lookups are binary searches over sorted,
//! non-overlapping ranges; gaps (unallocated/reserved space, private
//! addresses) return `None` — never a guessed country.
//!
//! Binary layout (little-endian):
//!   header (20 B): magic "ACPG" | version u16 | reserved u16 |
//!                  release u32 (YYYYMM) | v4_count u32 | v6_count u32
//!   v4 record (10 B): start u32 | end u32 | country [u8;2]
//!   v6 record (34 B): start u128 | end u128 | country [u8;2]

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAGIC: &[u8; 4] = b"ACPG";
const FORMAT_VERSION: u16 = 1;
const HEADER_LEN: usize = 20;
const V4_REC_LEN: usize = 10;
const V6_REC_LEN: usize = 34;
/// Sanity cap on inflated size (real table is ~15.4 MB).
const MAX_INFLATED: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum GeoIpError {
    #[error("geoip data too short: {0} bytes")]
    TooShort(usize),
    #[error("geoip bad magic")]
    BadMagic,
    #[error("geoip unsupported format version {0}")]
    BadVersion(u16),
    #[error("geoip truncated table: need {need} bytes, have {have}")]
    Truncated { need: usize, have: usize },
    #[error("geoip inflate failed: {0}")]
    Inflate(String),
    #[error("geoip ranges not sorted/non-overlapping")]
    Unsorted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V4Range {
    start: u32,
    end: u32,
    cc: [u8; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V6Range {
    start: u128,
    end: u128,
    cc: [u8; 2],
}

/// Loaded country table. Immutable after construction; safe to share.
#[derive(Debug, Clone)]
pub struct GeoIpDb {
    release_yyyymm: u32,
    v4: Vec<V4Range>,
    v6: Vec<V6Range>,
}

impl GeoIpDb {
    /// Parse a raw (inflated) table.
    pub fn from_raw(bytes: &[u8]) -> Result<Self, GeoIpError> {
        if bytes.len() < HEADER_LEN {
            return Err(GeoIpError::TooShort(bytes.len()));
        }
        if &bytes[0..4] != MAGIC {
            return Err(GeoIpError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION {
            return Err(GeoIpError::BadVersion(version));
        }
        let release_yyyymm = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let v4_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let v6_count = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
        let need = HEADER_LEN + v4_count * V4_REC_LEN + v6_count * V6_REC_LEN;
        if bytes.len() < need {
            return Err(GeoIpError::Truncated {
                need,
                have: bytes.len(),
            });
        }

        let mut v4 = Vec::with_capacity(v4_count);
        let mut off = HEADER_LEN;
        for _ in 0..v4_count {
            let start = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            let end = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
            let cc = [bytes[off + 8], bytes[off + 9]];
            v4.push(V4Range { start, end, cc });
            off += V4_REC_LEN;
        }
        let mut v6 = Vec::with_capacity(v6_count);
        for _ in 0..v6_count {
            let start = u128::from_le_bytes(bytes[off..off + 16].try_into().unwrap());
            let end = u128::from_le_bytes(bytes[off + 16..off + 32].try_into().unwrap());
            let cc = [bytes[off + 32], bytes[off + 33]];
            v6.push(V6Range { start, end, cc });
            off += V6_REC_LEN;
        }

        let db = GeoIpDb {
            release_yyyymm,
            v4,
            v6,
        };
        db.validate()?;
        Ok(db)
    }

    /// Inflate a raw-deflate asset (as produced by build-geoip-asset.py) and parse it.
    pub fn from_deflate(bytes: &[u8]) -> Result<Self, GeoIpError> {
        let mut decoder = flate2::read::DeflateDecoder::new(bytes);
        let mut raw = Vec::new();
        decoder
            .by_ref()
            .take(MAX_INFLATED)
            .read_to_end(&mut raw)
            .map_err(|e| GeoIpError::Inflate(e.to_string()))?;
        Self::from_raw(&raw)
    }

    /// Accept either the deflated asset or a raw table (detected by magic).
    pub fn load_auto(bytes: &[u8]) -> Result<Self, GeoIpError> {
        if bytes.len() >= 4 && &bytes[0..4] == MAGIC {
            Self::from_raw(bytes)
        } else {
            Self::from_deflate(bytes)
        }
    }

    /// Build a table from in-memory ranges (tests / tooling). Ranges are
    /// sorted and validated; overlapping input is rejected.
    pub fn from_ranges(
        release_yyyymm: u32,
        mut v4: Vec<(u32, u32, [u8; 2])>,
        mut v6: Vec<(u128, u128, [u8; 2])>,
    ) -> Result<Self, GeoIpError> {
        v4.sort_by_key(|r| (r.0, r.1));
        v6.sort_by_key(|r| (r.0, r.1));
        let db = GeoIpDb {
            release_yyyymm,
            v4: v4
                .into_iter()
                .map(|(start, end, cc)| V4Range { start, end, cc })
                .collect(),
            v6: v6
                .into_iter()
                .map(|(start, end, cc)| V6Range { start, end, cc })
                .collect(),
        };
        db.validate()?;
        Ok(db)
    }

    /// Serialize back to the raw binary layout (round-trip / tooling).
    pub fn to_raw_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER_LEN + self.v4.len() * V4_REC_LEN + self.v6.len() * V6_REC_LEN,
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.release_yyyymm.to_le_bytes());
        out.extend_from_slice(&(self.v4.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.v6.len() as u32).to_le_bytes());
        for r in &self.v4 {
            out.extend_from_slice(&r.start.to_le_bytes());
            out.extend_from_slice(&r.end.to_le_bytes());
            out.extend_from_slice(&r.cc);
        }
        for r in &self.v6 {
            out.extend_from_slice(&r.start.to_le_bytes());
            out.extend_from_slice(&r.end.to_le_bytes());
            out.extend_from_slice(&r.cc);
        }
        out
    }

    fn validate(&self) -> Result<(), GeoIpError> {
        for w in self.v4.windows(2) {
            if w[0].end < w[0].start || w[1].start <= w[0].end {
                return Err(GeoIpError::Unsorted);
            }
        }
        for w in self.v6.windows(2) {
            if w[0].end < w[0].start || w[1].start <= w[0].end {
                return Err(GeoIpError::Unsorted);
            }
        }
        if let Some(r) = self.v4.last() {
            if r.end < r.start {
                return Err(GeoIpError::Unsorted);
            }
        }
        if let Some(r) = self.v6.last() {
            if r.end < r.start {
                return Err(GeoIpError::Unsorted);
            }
        }
        Ok(())
    }

    pub fn release_yyyymm(&self) -> u32 {
        self.release_yyyymm
    }

    pub fn v4_count(&self) -> usize {
        self.v4.len()
    }

    pub fn v6_count(&self) -> usize {
        self.v6.len()
    }

    /// ISO 3166-1 alpha-2 country for `ip`, or `None` for gaps/private space.
    /// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is looked up as IPv4.
    pub fn country_of(&self, ip: IpAddr) -> Option<[u8; 2]> {
        match ip {
            IpAddr::V4(v4) => self.country_of_v4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => self.country_of_v4(v4),
                None => self.country_of_v6(v6),
            },
        }
    }

    pub fn country_of_v4(&self, ip: Ipv4Addr) -> Option<[u8; 2]> {
        let key = u32::from(ip);
        let idx = self.v4.partition_point(|r| r.start <= key);
        if idx == 0 {
            return None;
        }
        let r = &self.v4[idx - 1];
        if key <= r.end {
            Some(r.cc)
        } else {
            None
        }
    }

    pub fn country_of_v6(&self, ip: Ipv6Addr) -> Option<[u8; 2]> {
        let key = u128::from(ip);
        let idx = self.v6.partition_point(|r| r.start <= key);
        if idx == 0 {
            return None;
        }
        let r = &self.v6[idx - 1];
        if key <= r.end {
            Some(r.cc)
        } else {
            None
        }
    }

    /// Country as a 2-letter string slice-friendly value (e.g. "CN").
    pub fn country_str(&self, ip: IpAddr) -> Option<String> {
        self.country_of(ip)
            .map(|cc| String::from_utf8_lossy(&cc).into_owned())
    }
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from(Ipv4Addr::new(a, b, c, d))
    }

    fn synthetic() -> GeoIpDb {
        GeoIpDb::from_ranges(
            202612,
            vec![
                (v4(1, 1, 1, 0), v4(1, 1, 1, 255), *b"AU"),
                (v4(8, 8, 8, 0), v4(8, 8, 8, 255), *b"US"),
                (v4(49, 32, 0, 0), v4(49, 47, 255, 255), *b"IN"),
                (v4(223, 0, 0, 0), v4(223, 15, 255, 255), *b"CN"),
            ],
            vec![
                (
                    u128::from(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 0)),
                    u128::from(Ipv6Addr::new(0x2400, 0x3200, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff)),
                    *b"CN",
                ),
                (
                    u128::from(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0)),
                    u128::from(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff)),
                    *b"CA",
                ),
            ],
        )
        .unwrap()
    }

    fn cc(db: &GeoIpDb, ip: &str) -> Option<String> {
        db.country_str(ip.parse().unwrap())
    }

    #[test]
    fn known_ips_resolve() {
        let db = synthetic();
        assert_eq!(cc(&db, "8.8.8.8").as_deref(), Some("US"));
        assert_eq!(cc(&db, "1.1.1.1").as_deref(), Some("AU"));
        assert_eq!(cc(&db, "49.37.1.1").as_deref(), Some("IN"));
        assert_eq!(cc(&db, "223.5.5.5").as_deref(), Some("CN"));
        assert_eq!(cc(&db, "2400:3200::1").as_deref(), Some("CN"));
        assert_eq!(cc(&db, "2606:4700:4700::1111").as_deref(), Some("CA"));
    }

    #[test]
    fn boundaries_and_gaps() {
        let db = synthetic();
        // Range edges inclusive.
        assert_eq!(cc(&db, "8.8.8.0").as_deref(), Some("US"));
        assert_eq!(cc(&db, "8.8.8.255").as_deref(), Some("US"));
        assert_eq!(cc(&db, "49.32.0.0").as_deref(), Some("IN"));
        assert_eq!(cc(&db, "49.47.255.255").as_deref(), Some("IN"));
        // Just outside → gap → None.
        assert_eq!(cc(&db, "8.8.7.255"), None);
        assert_eq!(cc(&db, "8.8.9.0"), None);
        assert_eq!(cc(&db, "49.31.255.255"), None);
        assert_eq!(cc(&db, "49.48.0.0"), None);
        // Before first range / private / loopback → None.
        assert_eq!(cc(&db, "0.0.0.0"), None);
        assert_eq!(cc(&db, "10.0.0.1"), None);
        assert_eq!(cc(&db, "127.0.0.1"), None);
        assert_eq!(cc(&db, "192.168.1.1"), None);
        assert_eq!(cc(&db, "::1"), None);
        assert_eq!(cc(&db, "fe80::1"), None);
        assert_eq!(cc(&db, "2001:db8::1"), None);
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_v4_table() {
        let db = synthetic();
        assert_eq!(cc(&db, "::ffff:8.8.8.8").as_deref(), Some("US"));
        assert_eq!(cc(&db, "::ffff:223.5.5.5").as_deref(), Some("CN"));
    }

    #[test]
    fn raw_roundtrip_and_deflate_roundtrip() {
        let db = synthetic();
        let raw = db.to_raw_bytes();
        let parsed = GeoIpDb::from_raw(&raw).unwrap();
        assert_eq!(parsed.release_yyyymm(), 202612);
        assert_eq!(parsed.v4_count(), 4);
        assert_eq!(parsed.v6_count(), 2);
        assert_eq!(cc(&parsed, "8.8.8.8").as_deref(), Some("US"));

        // Deflate the raw table the same way the asset script does.
        use flate2::write::DeflateEncoder;
        use std::io::Write;
        let mut enc = DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&raw).unwrap();
        let deflated = enc.finish().unwrap();
        let inflated = GeoIpDb::from_deflate(&deflated).unwrap();
        assert_eq!(cc(&inflated, "2400:3200::1").as_deref(), Some("CN"));
        // load_auto accepts both forms.
        assert!(GeoIpDb::load_auto(&raw).is_ok());
        assert!(GeoIpDb::load_auto(&deflated).is_ok());
    }

    #[test]
    fn corrupt_inputs_are_rejected() {
        assert!(GeoIpDb::from_raw(&[]).is_err());
        assert!(GeoIpDb::from_raw(b"XXXX................").is_err());
        let mut raw = synthetic().to_raw_bytes();
        raw.truncate(raw.len() - 5);
        assert!(GeoIpDb::from_raw(&raw).is_err());
        assert!(GeoIpDb::from_deflate(b"not deflate data").is_err());
        // Overlapping ranges rejected at build time.
        assert!(GeoIpDb::from_ranges(
            202612,
            vec![(0, 100, *b"US"), (50, 200, *b"CN")],
            vec![],
        )
        .is_err());
    }

    /// Real bundled asset (built by scripts/build-geoip-asset.py).
    /// Skips silently when the asset has not been generated yet.
    #[test]
    fn real_asset_known_ips() {
        let asset = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src/main/assets/geoip_country.bin.deflate");
        let Ok(bytes) = std::fs::read(&asset) else {
            eprintln!("geoip asset missing at {asset:?}; skipping real-asset test");
            return;
        };
        let db = GeoIpDb::load_auto(&bytes).expect("bundled geoip asset must parse");
        assert_eq!(db.release_yyyymm(), 202612);
        assert!(db.v4_count() > 300_000, "v4_count={}", db.v4_count());
        assert!(db.v6_count() > 300_000, "v6_count={}", db.v6_count());
        // Values verified against DB-IP Lite Dec 2026 by the build script.
        assert_eq!(cc(&db, "8.8.8.8").as_deref(), Some("US"));
        assert_eq!(cc(&db, "1.1.1.1").as_deref(), Some("AU"));
        assert_eq!(cc(&db, "49.37.1.1").as_deref(), Some("IN"));
        assert_eq!(cc(&db, "223.5.5.5").as_deref(), Some("CN"));
        assert_eq!(cc(&db, "1.0.32.1").as_deref(), Some("CN"));
        assert_eq!(cc(&db, "2400:3200::1").as_deref(), Some("CN"));
        // DB-IP attributes Cloudflare/Google anycast v6 to CA (anycast caveat).
        assert_eq!(cc(&db, "2606:4700:4700::1111").as_deref(), Some("CA"));
        assert_eq!(cc(&db, "2001:4860:4860::8888").as_deref(), Some("CA"));
        // Gaps: reserved/private/loopback space has no country.
        assert_eq!(cc(&db, "240.0.0.1"), None);
        assert_eq!(cc(&db, "127.0.0.1"), None);
        assert_eq!(cc(&db, "::1"), None);
    }
}

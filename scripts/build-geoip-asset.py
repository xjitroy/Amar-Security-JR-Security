#!/usr/bin/env python3
"""Build the bundled GeoIP country asset for Amar Security v2.

Reads DB-IP IP to Country Lite CSV.gz (CC BY 4.0; attribution "IP Geolocation
by DB-IP" ships in the app About screen), drops ZZ filler rows, sorts and
merges ranges, packs a compact binary range table, deflate-compresses it to
app/src/main/assets/geoip_country.bin.deflate.

Binary layout (little-endian), mirrored by crates/acp-geoip:
  header (20 B): magic "ACPG" | version u16=1 | reserved u16=0 |
                 release u32 (YYYYMM) | v4_count u32 | v6_count u32
  v4 record (10 B): start u32 | end u32 | country [u8;2]
  v6 record (34 B): start u128 | end u128 | country [u8;2]
Records are sorted by start, non-overlapping; gaps mean "unknown".

Usage:
  python3 scripts/build-geoip-asset.py [--csv PATH] [--out PATH] [--release YYYYMM]
Defaults resolve relative to the project root (this script's parent dir).
"""

import argparse
import bisect
import gzip
import ipaddress
import re
import struct
import sys
import zlib
from pathlib import Path

MAGIC = b"ACPG"
VERSION = 1
HEADER = struct.Struct("<4sHHIII")  # magic, version, reserved, release, v4_count, v6_count
V4_REC = struct.Struct("<II2s")
V6_REC = struct.Struct("<QQQQ2s")  # u128 as two u64 LE words (low, high) x2


def pack_u128(v: int) -> bytes:
    return struct.pack("<QQ", v & 0xFFFFFFFFFFFFFFFF, (v >> 64) & 0xFFFFFFFFFFFFFFFF)


def load_rows(csv_path: Path):
    v4, v6 = [], []
    dropped_zz = 0
    total = 0
    with gzip.open(csv_path, "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            total += 1
            parts = line.split(",")
            if len(parts) != 3:
                raise ValueError(f"bad row: {line!r}")
            start_s, end_s, cc = parts
            cc = cc.strip().upper()
            if cc == "ZZ":
                dropped_zz += 1
                continue
            if len(cc) != 2 or not cc.isalpha():
                raise ValueError(f"bad country code: {cc!r}")
            start = ipaddress.ip_address(start_s.strip())
            end = ipaddress.ip_address(end_s.strip())
            if start.version != end.version:
                raise ValueError(f"mixed-version row: {line!r}")
            if int(end) < int(start):
                raise ValueError(f"end < start: {line!r}")
            rec = (int(start), int(end), cc.encode("ascii"))
            (v4 if start.version == 4 else v6).append(rec)
    return v4, v6, total, dropped_zz


def sort_and_merge(records, label):
    records.sort(key=lambda r: (r[0], r[1]))
    merged = []
    for start, end, cc in records:
        if merged:
            p_start, p_end, p_cc = merged[-1]
            if start <= p_end:
                raise ValueError(f"{label}: overlapping ranges at {start:#x}")
            if p_cc == cc and start == p_end + 1:
                merged[-1] = (p_start, end, cc)
                continue
        merged.append((start, end, cc))
    return merged


def pack_table(v4, v6, release: int) -> bytes:
    out = bytearray()
    out += HEADER.pack(MAGIC, VERSION, 0, release, len(v4), len(v6))
    for start, end, cc in v4:
        out += V4_REC.pack(start, end, cc)
    for start, end, cc in v6:
        out += pack_u128(start)
        out += pack_u128(end)
        out += cc
    return bytes(out)


def lookup(records, starts, ip_int):
    i = bisect.bisect_right(starts, ip_int) - 1
    if i < 0:
        return None
    start, end, cc = records[i]
    return cc.decode("ascii") if start <= ip_int <= end else None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--csv",
        default=str(root / ".." / "hidden_files" / "v2" / "geoip" / "dbip-country-lite-2026-12.csv.gz"),
    )
    ap.add_argument(
        "--out",
        default=str(root / "app" / "src" / "main" / "assets" / "geoip_country.bin.deflate"),
    )
    ap.add_argument("--release", type=int, default=None, help="YYYYMM; default parsed from filename")
    args = ap.parse_args()

    csv_path = Path(args.csv).resolve()
    out_path = Path(args.out).resolve()
    release = args.release
    if release is None:
        m = re.search(r"(\d{4})-(\d{2})", csv_path.name)
        if not m:
            print("ERROR: cannot parse release month from filename; pass --release", file=sys.stderr)
            return 1
        release = int(m.group(1)) * 100 + int(m.group(2))

    v4, v6, total, dropped_zz = load_rows(csv_path)
    v4 = sort_and_merge(v4, "v4")
    v6 = sort_and_merge(v6, "v6")

    raw = pack_table(v4, v6, release)
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = comp.compress(raw) + comp.flush()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(deflated)

    print(f"source rows: {total} (dropped ZZ: {dropped_zz})")
    print(f"v4 ranges: {len(v4)}  v6 ranges: {len(v6)}  release: {release}")
    print(f"raw table: {len(raw)} bytes  deflated asset: {len(deflated)} bytes -> {out_path}")

    v4_starts = [r[0] for r in v4]
    v6_starts = [r[0] for r in v6]
    probes = [
        "8.8.8.8", "1.1.1.1", "9.9.9.9", "49.37.1.1", "103.25.1.1",
        "223.5.5.5", "1.0.32.1", "240.0.0.1", "0.0.0.0", "127.0.0.1",
        "10.0.0.1", "192.168.1.1", "185.60.216.35",
        "2606:4700:4700::1111", "2001:4860:4860::8888", "2400:3200::1",
        "::1", "fe80::1", "2001:db8::1",
    ]
    for p in probes:
        ip = ipaddress.ip_address(p)
        if ip.version == 4:
            cc = lookup(v4, v4_starts, int(ip))
        else:
            cc = lookup(v6, v6_starts, int(ip))
        print(f"probe {p} -> {cc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

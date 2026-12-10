#!/usr/bin/env python3
"""Build the Amar Security offline malware-detection DB pack (v2.1).

Converts three upstream indicator sources into the on-device pack format
defined in hidden_files/v2/v21-offline-spec.md:

  manifest.json   pack version, per-source provenance + counts, file SHA-256s
  rules.yar       merged YARA rules: Amar heuristics (13, dex module) +
                  Échap stalkerware rules (12). ESET contributes NO rules
                  (Android curation: all 23 upstream .yar files target
                  Windows/Linux; see eset-curation.md). Every rule carries
                  meta: source, severity, description.
  amar-rules.yar  verbatim Amar rule file (the in-app updater re-merges
                  it with fresh Échap rules; the Rust loader reads only
                  rules.yar).
  hashes.bin      Rust parser layout (crates/acp-offline/src/hashset.rs):
                    magic "ACPH" (4 B)
                    u32 LE sha256_count, then count * 32 B digests
                    u32 LE sha1_count,   then count * 20 B digests
                    u32 LE md5_count,    then count * 16 B digests
                  No algo byte. Entries sorted strictly ascending and
                  deduplicated (parser rejects non-ascending). All three
                  sections always written (count may be 0).
  indicators.json {"packages": {pkg: {source,label,severity}},
                   "certs":    {lowercase-hex: {source,label,severity,algo}},
                   "domains":  [{domain,source,label}],
                   "ips":      [{ip,source,label}]}
  NOTICES.txt     full license texts / attributions for every source.

Sources (fetched separately; see offline-db-handoff.md for URLs):
  eset-repo/     ESET Research malware-ioc        (BSD-2-Clause)
  amnesty-repo/  AmnestyTech investigations       (CC BY 2.0)
  echap-repo/    AssoEchap stalkerware-indicators (CC BY 4.0)
Fetch provenance (commit SHAs) is read from <src>/fetch-meta.json.

The conversion logic is deliberately simple and file->field explicit so the
Kotlin in-app updater can re-implement it on-device. The exact per-source
file->field mapping is documented in offline-db-handoff.md and mirrored in
the section comments below.

Stdlib only. No network access. Deterministic output (all sets sorted).

Usage:
  python3 build-offline-pack.py \
      --src  .../hidden_files/v2/offline-db-src \
      --out  .../app/src/main/assets/offline-db \
      --extras .../hidden_files/v2/offline-db-src/built-extras
  Optional: --pack-version 2026.12.07-1 --built-ms <epoch-ms>
            --include-spyware-rules   (fold Amnesty/Échap YARA into rules.yar;
                                       default OFF per v2.1 spec contract)
"""

import argparse
import csv
import hashlib
import json
import os
import re
import struct
import sys
import time
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Shared helpers: validation / normalisation
# --------------------------------------------------------------------------

HEX_RE = {64: re.compile(r"\b[0-9a-fA-F]{64}\b"),
          40: re.compile(r"\b[0-9a-fA-F]{40}\b"),
          32: re.compile(r"\b[0-9a-fA-F]{32}\b")}
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
IPV4_RE = re.compile(r"(?<![A-Za-z0-9._])(?:\d{1,3}\.){3}\d{1,3}"
                     r"(?![A-Za-z0-9._])")

# File-extension "TLDs" that are never real domains in these sources.
EXT_DENY = {"exe", "dll", "sys", "apk", "dex", "jar", "zip", "rar", "pdf",
            "doc", "docx", "xls", "xlsx", "ppt", "pptx", "bat", "ps1",
            "vbs", "scr", "msi", "cab", "iso", "img", "bin", "dat", "tmp",
            "log", "txt", "png", "jpg", "jpeg", "gif", "bmp", "ico", "mp3",
            "mp4", "avi", "mov", "wav", "ogg", "7z", "gz", "tar", "xz",
            "php", "asp", "aspx", "jsp", "html", "htm", "xml", "json",
            "ini", "cfg", "reg", "lnk", "com_", "py", "js", "ocx", "src",
            "pl", "rb", "sh", "c", "cpp", "cs", "java", "class", "so",
            "o", "a", "lib", "vxd", "drv", "cmd", "war", "ear", "dmg",
            "pkg", "deb", "rpm", "ipa", "xpi", "crx", "vsix", "nupkg",
            "gem", "whl", "egg", "pyc", "pyd", "wasm"}

# Benign infrastructure that appears in source prose/references and must
# never become a network indicator. Exact host or parent-suffix match.
BENIGN_SUFFIXES = ("welivesecurity.com", "eset.com", "eset.sk", "eset.eu",
                   "github.com", "githubusercontent.com", "virustotal.com",
                   "mitre.org", "snort.org", "example.com", "example.org",
                   "example.net", "w3.org", "schema.org", "google.com",
                   "gstatic.com", "googleapis.com", "microsoft.com",
                   "windows.com", "apple.com", "mozilla.org",
                   "creativecommons.org", "amnesty.org", "echap.eu.org",
                   "stopstalkerware.org", "mvt.re", "occrp.org",
                   "pypi.org", "pythonhosted.org")

# Free-text TLD plausibility: a free-text domain token is accepted only
# if its TLD is a real IANA TLD (list loaded from <src>/iana-tlds.txt,
# IANA tlds-alpha-by-domain) or "onion" (special-use, used by real C2).
# This kills filenames, code fragments and detection-name suffixes
# (.pdb, .ocx, .length, .gen, ...) that mimic domains in source text.
# Structured (curated) domain fields bypass this check.
FALLBACK_TLDS = frozenset(
    "com org net info biz name pro aero asia cat coop edu gov int jobs "
    "mil mobi museum travel tel xxx post geo onion xyz top shop world "
    "website online site store tech app dev cloud digital network "
    "systems solutions services company agency center group global "
    "today life live news media press blog wiki fun club vip finance "
    "money market trade games play video photo design studio zone "
    "space city land green eco energy health care clinic dental "
    "fitness beauty fashion style gifts toys kids family social chat "
    "forum community email mail host hosting server data software "
    "technology web sale deals free best international".split())
FREE_TLDS = FALLBACK_TLDS
SPECIAL_USE_TLDS = {"test", "example", "invalid", "localhost",
                    "internal", "local", "home", "corp", "lan"}

# Free-text tokens whose first label is one of these are AV detection
# names (e.g. "Agent.ABNX", "TrojanDownloader.Agent.QD"), not domains.
# Free-text mode only; structured fields bypass this filter.
DETECTION_PREFIXES = {"agent", "trojan", "backdoor", "win32", "win64",
                      "osx", "linux", "android", "hacktool", "riskware",
                      "adware", "spyware", "worm", "virus",
                      "trojandownloader", "trojandropper", "psw", "nve",
                      "downloader", "dropper", "injector", "keylogger",
                      "rootkit", "bootkit", "exploit", "generic",
                      "heuristic", "variant", "malware", "win", "macos",
                      "unix", "elf", "pe", "dll", "exe", "spy", "kryptik",
                      "generik", "genkryptik", "marvel", "killdisk",
                      "killfiles", "pterodo", "banload", "wauchos",
                      "delf", "banker", "coinminer", "phishing",
                      "shellcoderunner", "ransomware", "stealer", "rat",
                      "bot"}


def defang(s):
    s = s.replace("++[++.++]++", ".")  # AsciiDoc passthrough defang
    s = re.sub(r"\s*\[\.\]\s*", ".", s)
    s = re.sub(r"\s*\(\.\)\s*", ".", s)
    s = s.replace("[dot]", ".").replace("{.}", ".")
    s = re.sub(r"(?i)\bhxxps?://", "http://", s)
    s = re.sub(r"(?i)\bhxxp://", "http://", s)
    return s


def norm_domain(raw, structured=False):
    """Return normalised domain or None.

    structured=True for curated domain fields (Échap YAML domains,
    Amnesty domain lists, MISP typed domain attributes, STIX
    domain-name patterns): upstream curation wins, so the file-extension
    and benign-infrastructure denylists (which guard free-text
    extraction) do not apply. Shape validation always applies.
    """
    if not raw:
        return None
    d = defang(str(raw).strip().strip("`'\"<>()[]{},;")).lower()
    if "://" in d:
        host = urlparse(d).hostname or ""
        d = host
    d = d.split("/")[0].split(":")[0].split("?")[0].split("#")[0]
    d = d.strip(".")
    if d.startswith("*."):
        d = d[2:]
    if d.startswith("www.") and len(d) > 4:
        pass  # keep www. variants: upstream lists them deliberately
    if not d or "." not in d:
        return None
    if IPV4_RE.fullmatch(d):
        return None
    if not structured:
        tld = d.rsplit(".", 1)[-1]
        if tld in EXT_DENY or tld in SPECIAL_USE_TLDS:
            return None
        if len(tld) != 2 and tld not in FREE_TLDS:
            return None
        labels = d.split(".")
        if labels[0] in DETECTION_PREFIXES:
            return None
    if not DOMAIN_RE.match(d):
        return None
    if structured:
        # Bare mega-platform roots (github.com, google.com, ...) prove
        # nothing as network indicators even when upstream lists them as
        # distribution hosts; deeper subdomains stay allowed.
        for suf in BENIGN_SUFFIXES:
            if d == suf or d == "www." + suf:
                return None
    else:
        for suf in BENIGN_SUFFIXES:
            if d == suf or d.endswith("." + suf):
                return None
    return d


def norm_ip(raw):
    """Return normalised public IPv4 string or None (IPv6 passed through)."""
    if not raw:
        return None
    s = defang(str(raw).strip().strip("`'\"<>()[]{},;"))
    if "://" in s:
        s = urlparse(s).hostname or ""
    s = s.split("/")[0].split(":")[0] if s.count(":") < 2 else s.split("/")[0]
    if ":" in s:  # IPv6 literal: accept if hex/colons only
        if re.fullmatch(r"[0-9a-fA-F:]+", s) and "::" in s or s.count(":") >= 2:
            return s.lower()
        return None
    m = IPV4_RE.fullmatch(s)
    if not m:
        return None
    parts = [int(x) for x in s.split(".")]
    if any(p > 255 for p in parts):
        return None
    a, b = parts[0], parts[1]
    if a == 0 or a == 127 or a >= 224:          # this-host/loopback/mcast+
        return None
    if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
        return None                              # RFC1918
    if a == 169 and b == 254:                    # link-local
        return None
    if s in ("255.255.255.255",):
        return None
    return s


def host_of_url(url, structured=False):
    """(domain, ip) extracted from a URL-ish string; either may be None."""
    if not url:
        return None, None
    u = defang(str(url).strip())
    if "://" not in u:
        u = "http://" + u
    try:
        host = urlparse(u).hostname
    except Exception:
        return None, None
    if not host:
        return None, None
    ip = norm_ip(host)
    if ip:
        return None, ip
    return norm_domain(host, structured=structured), None


def extract_hashes_from_text(text, into):
    """into: dict {64:set, 40:set, 32:set}. Word-boundary hex extraction."""
    for ln in (64, 40, 32):
        for m in HEX_RE[ln].finditer(text):
            into[ln].add(m.group(0).lower())


def extract_network_from_text(text, domains, ips):
    """Extract domains/IPs from free text (defanged forms handled)."""
    t = defang(text)
    for m in IPV4_RE.finditer(t):
        ip = norm_ip(m.group(0))
        if ip:
            ips.add(ip)
    # candidate domain tokens: word chars, dots, hyphens; also URLs
    for m in re.finditer(r"(?i)\bhttps?://[^\s<>()\[\]{}'\"`]+", t):
        d, ip = host_of_url(m.group(0))
        if d:
            domains.add(d)
        if ip:
            ips.add(ip)
    for m in re.finditer(r"\b[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+\b", t):
        d = norm_domain(m.group(0))
        if d:
            domains.add(d)


def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def walk_files(root, suffixes):
    out = []
    for dp, _dn, fn in os.walk(root):
        if ".git" in dp.split(os.sep):
            continue
        for f in fn:
            if f.lower().endswith(suffixes):
                out.append(os.path.join(dp, f))
    return sorted(out)


# --------------------------------------------------------------------------
# ESET malware-ioc
#   samples.sha256/.sha1/.md5  -> hash sets (one hex digest per line)
#   *.adoc                     -> hashes (code blocks + backticked hex);
#                                 domains/IPs from code blocks + bullets/
#                                 tables under network-ish headings
#   *.json (MISP events)       -> Attribute type switch (see below);
#                                 non-MISP JSON -> generic string classify
#   *.ioc (OpenIOC XML)        -> generic hash/domain/IP extraction
#   *.yar / *.yara             -> YARA rule set (separate section below)
#   *.rules (Snort), *.yml (Sigma): NOT extracted (see handoff rationale)
# --------------------------------------------------------------------------

NET_HEADING = re.compile(
    r"(?i)network|c&c|c2|domain|ip address|server|url|indicator|ioc|"
    r"download|exfiltration|host based|dns")
HASH_HEADING = re.compile(r"(?i)file|sample|hash|sha|md5|ioc|indicator")


def eset_family_label(family):
    return "ESET %s" % family


def parse_adoc(text):
    """Return (hashes{64,40,32}, domains, ips) from one .adoc file."""
    hashes = {64: set(), 40: set(), 32: set()}
    domains, ips = set(), set()
    in_code = False
    net_ctx = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "----":
            in_code = not in_code
            continue
        if line.startswith("=") and stripped.strip("="):
            heading = stripped.lstrip("=").strip()
            if NET_HEADING.search(heading):
                net_ctx = True
            elif HASH_HEADING.search(heading):
                net_ctx = False
            # other headings keep previous context (sub-sections inherit)
            continue
        if in_code:
            extract_hashes_from_text(line, hashes)
            # Network tokens from every code block (C2 IPs/domains also
            # appear in malware-strings dumps); free-text token filters
            # (TLD plausibility, detection-name and IP-boundary rules)
            # reject the filenames/code fragments that mimic indicators.
            extract_network_from_text(line, domains, ips)
            continue
        # backticked hashes anywhere (older adoc style: - `ea728a...`)
        for m in re.finditer(r"`([0-9a-fA-F]{32,64})`", line):
            tok = m.group(1).lower()
            if len(tok) in hashes:
                hashes[len(tok)].add(tok)
        if net_ctx and (stripped.startswith(("-", "*", "|")) or "`" in line):
            extract_network_from_text(line, domains, ips)
            extract_hashes_from_text(line, hashes)
    return hashes, domains, ips


MISP_HASH_TYPES = {"md5": 32, "sha1": 40, "sha256": 64}
MISP_DOMAIN_TYPES = {"domain", "hostname"}
MISP_IP_TYPES = {"ip-dst", "ip-src", "ip"}
MISP_URL_TYPES = {"url", "uri", "link"}


JSON_PARSE_FAILURES = []


def eset_parse_json(path, hashes, domains, ips):
    """MISP-aware JSON extraction with generic fallback."""
    if os.path.basename(path) == "rqz-dnsduvel_blocklist.json":
        # DNS-hijack detection blocklist of legitimate ad/tracking
        # domains (gemius, mixpanel, ...), not malware C2 indicators.
        # Including it would flag ordinary ad traffic. Skipped.
        return
    try:
        data = json.load(open(path, encoding="utf-8", errors="replace"))
    except Exception as e:
        # Upstream file is not valid JSON (truncated MISP export).
        # Recover indicators from MISP "value" fields only, classified
        # standalone, so report/description prose (blog URLs etc.) in
        # other fields cannot pollute the indicator sets.
        JSON_PARSE_FAILURES.append(
            {"file": os.path.basename(path), "error": str(e)[:120]})
        txt = read_text(path)
        extract_hashes_from_text(txt, hashes)
        for m in re.finditer(r'"value"\s*:\s*"((?:[^"\\]|\\.)*)"', txt):
            try:
                v = json.loads('"' + m.group(1) + '"')
            except Exception:
                continue
            v = v.strip()
            ip = norm_ip(v)
            if ip:
                ips.add(ip)
                continue
            d = norm_domain(v)
            if d:
                domains.add(d)
                continue
            if "://" in v:
                d, ip = host_of_url(v)
                if d:
                    domains.add(d)
                if ip:
                    ips.add(ip)
        return
    attrs = []

    def collect(node):
        if isinstance(node, dict):
            if "type" in node and "value" in node and \
                    isinstance(node.get("type"), str):
                attrs.append(node)
            for v in node.values():
                collect(v)
        elif isinstance(node, list):
            for v in node:
                collect(v)

    collect(data)
    misp_attrs = [a for a in attrs
                  if a.get("type") in MISP_HASH_TYPES or
                  a.get("type") in MISP_DOMAIN_TYPES or
                  a.get("type") in MISP_IP_TYPES or
                  a.get("type") in MISP_URL_TYPES or
                  "|" in str(a.get("type"))]
    if misp_attrs:
        for a in misp_attrs:
            t = str(a.get("type")).lower()
            v = str(a.get("value", "")).strip()
            if t in MISP_HASH_TYPES:
                ln = MISP_HASH_TYPES[t]
                if re.fullmatch(r"[0-9a-fA-F]{%d}" % ln, v):
                    hashes[ln].add(v.lower())
            elif t in MISP_DOMAIN_TYPES:
                d = norm_domain(v, structured=True)
                if d:
                    domains.add(d)
            elif t in MISP_IP_TYPES:
                ip = norm_ip(v)
                if ip:
                    ips.add(ip)
            elif t in MISP_URL_TYPES:
                # URL-derived hosts use free-mode filtering: MISP url
                # attributes include report/reference URLs and
                # legit-service abuse channels whose bare host (e.g.
                # docs.google.com) is not itself malicious.
                d, ip = host_of_url(v, structured=False)
                if d:
                    domains.add(d)
                if ip:
                    ips.add(ip)
            elif "|" in t:  # composite e.g. domain|ip, filename|sha256
                parts = t.split("|")
                vals = v.split("|")
                for pt, pv in zip(parts, vals):
                    pt = pt.strip()
                    if pt in MISP_HASH_TYPES:
                        ln = MISP_HASH_TYPES[pt]
                        if re.fullmatch(r"[0-9a-fA-F]{%d}" % ln, pv.strip()):
                            hashes[ln].add(pv.strip().lower())
                    elif pt in MISP_DOMAIN_TYPES:
                        d = norm_domain(pv, structured=True)
                        if d:
                            domains.add(d)
                    elif pt in MISP_IP_TYPES:
                        ip = norm_ip(pv)
                        if ip:
                            ips.add(ip)
    else:
        # Generic fallback: classify every string value.
        def strings(node):
            if isinstance(node, str):
                yield node
            elif isinstance(node, dict):
                for v in node.values():
                    yield from strings(v)
            elif isinstance(node, list):
                for v in node:
                    yield from strings(v)
        for s in strings(data):
            extract_hashes_from_text(s, hashes)
            extract_network_from_text(s, domains, ips)


# Android curation (binding; see hidden_files/v2/offline-rules/
# eset-curation.md): only Android-family hashes/IOCs enter the pack;
# no ESET YARA rules at all. Verified Android set at commit 1889c1d:
ESET_ANDROID_VERIFIED = {
    "aridspy", "callphantom", "evilvideo", "ghostchat", "gravityrat",
    "gref", "kamran", "kryptocibule", "ngate", "promptspy",
    "prospytospy", "pwa_phishing", "scarcruft", "spyloan", "thewizards",
    "tzrat", "vajraspy", "virtual_invaders",
}
# Name traps: spyware-sounding but desktop (xdspy = Win32/Win64,
# dazzlespy = macOS). Excluded even if a future README mentions Android.
ESET_TRAPS = {"xdspy", "dazzlespy"}


def eset_android_families(root):
    """Included families: verified set + README-mentions-Android dirs,
    minus traps. (At commit 1889c1d the mention set equals the verified
    18 exactly; agrius mentions 'apk' only as a dictionary word in a
    wordlist and is a desktop/server APT, so it stays excluded.)"""
    included = set(ESET_ANDROID_VERIFIED)
    for entry in sorted(os.listdir(root)):
        readme = os.path.join(root, entry, "README.adoc")
        if os.path.isfile(readme) and \
                re.search(r"(?i)android", read_text(readme)):
            included.add(entry)
    included -= ESET_TRAPS
    assert ESET_ANDROID_VERIFIED <= included
    return included


def _in_families(path, root, families):
    rel = os.path.relpath(path, root)
    return rel.split(os.sep)[0] in families


def eset_extract(root, families):
    """Return dict with hash sets, domain->label, ip->label, stats.
    Only files under included Android family dirs are read."""
    hashes = {64: set(), 40: set(), 32: set()}
    dom_label, ip_label = {}, {}
    stats = {"samples_files": 0, "adoc_files": 0, "json_files": 0,
             "ioc_files": 0, "included_families": sorted(families)}

    def add_dom(d, fam):
        if d:
            lab = eset_family_label(fam) + " C2"
            dom_label[d] = lab if d not in dom_label else \
                dom_label[d] if lab in dom_label[d] else \
                (dom_label[d] + "; " + lab)[:160]

    def add_ip(ip, fam):
        if ip:
            lab = eset_family_label(fam) + " C2"
            ip_label[ip] = lab if ip not in ip_label else \
                ip_label[ip] if lab in ip_label[ip] else \
                (ip_label[ip] + "; " + lab)[:160]

    # samples.* hash lists
    for path in walk_files(root, (".sha256", ".sha1", ".md5")):
        if not _in_families(path, root, families):
            continue
        ln = 64 if path.endswith(".sha256") else 40 if path.endswith(".sha1") \
            else 32
        stats["samples_files"] += 1
        for line in read_text(path).splitlines():
            tok = line.strip().split()[0].lower() if line.strip() else ""
            if re.fullmatch(r"[0-9a-f]{%d}" % ln, tok):
                hashes[ln].add(tok)
    # .adoc IOC documents
    for path in walk_files(root, (".adoc",)):
        if not _in_families(path, root, families):
            continue
        stats["adoc_files"] += 1
        fam = os.path.relpath(path, root).split(os.sep)[0]
        h, d, i = parse_adoc(read_text(path))
        for ln in hashes:
            hashes[ln] |= h[ln]
        for x in d:
            add_dom(x, fam)
        for x in i:
            add_ip(x, fam)
    # JSON (MISP events etc.)
    for path in walk_files(root, (".json",)):
        if not _in_families(path, root, families):
            continue
        stats["json_files"] += 1
        fam = os.path.relpath(path, root).split(os.sep)[0]
        h = {64: set(), 40: set(), 32: set()}
        d, i = set(), set()
        eset_parse_json(path, h, d, i)
        for ln in hashes:
            hashes[ln] |= h[ln]
        for x in d:
            add_dom(x, fam)
        for x in i:
            add_ip(x, fam)
    # OpenIOC
    for path in walk_files(root, (".ioc",)):
        if not _in_families(path, root, families):
            continue
        stats["ioc_files"] += 1
        fam = os.path.relpath(path, root).split(os.sep)[0]
        txt = read_text(path)
        extract_hashes_from_text(txt, hashes)
        d, i = set(), set()
        extract_network_from_text(txt, d, i)
        for x in d:
            add_dom(x, fam)
        for x in i:
            add_ip(x, fam)
    return {"hashes": hashes, "domains": dom_label, "ips": ip_label,
            "stats": stats}


# --------------------------------------------------------------------------
# YARA rule handling
#   Split rule bodies with a small lexer (strings / regex / hex / comments
#   aware) so braces inside literals never break rule boundaries.
#   Classification (ESET, for the excluded-rules reference file only;
#   curation includes ZERO ESET rules in the pack):
#     pe-module      condition uses pe.*            -> excluded
#     elf-module     condition uses elf.*           -> excluded
#     mz-gated       condition strictly requires MZ header (uint16(0)==0x5a4d
#                    / int16 / $mz at 0 with no non-MZ alternative path)
#                    -> excluded (Windows PE target; cannot match APK/DEX)
#     depends        condition references an excluded rule -> excluded
#     desktop-string-rule  compiles without pe/elf modules but matches
#                    only desktop-family artifacts -> excluded (curation)
#   Meta injection: source / severity / description (+ family, file).
# --------------------------------------------------------------------------

RULE_START = re.compile(
    r"(?m)^[ \t]*(?:(private|global)[ \t]+)?(?:(private|global)[ \t]+)?"
    r"rule[ \t]+([A-Za-z0-9_]+)([ \t]*:[^\n{]*)?\s*\{")


def split_yara_rules(text):
    """Return [(name, modifiers, tags, body_text)] with lexer-safe spans."""
    rules = []
    for m in RULE_START.finditer(text):
        start = m.start()
        # scan from the opening brace with state tracking
        i = m.end() - 1  # at '{'
        depth = 0
        state = "normal"  # normal|string|regex|hex|line_comment|block_comment
        j = i
        n = len(text)
        last_sig = ""
        while j < n:
            c = text[j]
            nxt = text[j + 1] if j + 1 < n else ""
            if state == "normal":
                if c == "/" and nxt == "/":
                    state = "line_comment"; j += 2; continue
                if c == "/" and nxt == "*":
                    state = "block_comment"; j += 2; continue
                if c == '"':
                    state = "string"; j += 1; continue
                if c == "/" and last_sig == "=":
                    state = "regex"; j += 1; continue
                if c == "{":
                    if last_sig == "=":
                        state = "hex"; j += 1; continue
                    depth += 1; j += 1; last_sig = "{"; continue
                if c == "}":
                    depth -= 1; j += 1; last_sig = "}"
                    if depth == 0:
                        break
                    continue
                if not c.isspace():
                    last_sig = c
                j += 1; continue
            elif state == "string":
                if c == "\\":
                    j += 2; continue
                if c == '"':
                    state = "normal"; last_sig = '"'
                j += 1; continue
            elif state == "regex":
                if c == "\\":
                    j += 2; continue
                if c == "/":
                    state = "normal"; last_sig = "/"
                j += 1; continue
            elif state == "hex":
                if c == "}":
                    state = "normal"; last_sig = "}"
                j += 1; continue
            elif state == "line_comment":
                if c == "\n":
                    state = "normal"
                j += 1; continue
            elif state == "block_comment":
                if c == "*" and nxt == "/":
                    state = "normal"; j += 2; continue
                j += 1; continue
        body = text[start:j]
        mods = " ".join(x for x in (m.group(1), m.group(2)) if x)
        tags = (m.group(4) or "").strip()
        rules.append((m.group(3), mods, tags, body))
    return rules


def rule_condition(body):
    idx = body.rfind("condition:")
    return body[idx:] if idx >= 0 else ""


def rule_meta_entries(body):
    """Parse meta: key = value lines (string/int/bool values kept raw)."""
    entries = []
    m = re.search(r"(?ms)^[ \t]*meta:[ \t]*\n(.*?)^[ \t]*(?:strings|condition):",
                  body)
    if not m:
        return entries
    for line in m.group(1).splitlines():
        mm = re.match(r'^[ \t]*([A-Za-z0-9_]+)[ \t]*=[ \t]*(.+?)[ \t]*$', line)
        if mm:
            entries.append((mm.group(1), mm.group(2)))
    return entries


def meta_string(entries, *keys):
    low = {k.lower(): v for k, v in entries}
    for k in keys:
        if k.lower() in low:
            v = low[k.lower()].strip()
            if v.startswith('"') and v.endswith('"'):
                return v[1:-1]
            return v
    return None


MZ_GATE = re.compile(
    r"(?i)(?:u?int16\(0\)\s*==\s*0x5a4d|\$mz\s+at\s+0)")


def _paren_groups(c):
    """Yield (start, end) spans of parenthesised groups (string-aware)."""
    stack = []
    in_str = False
    i = 0
    while i < len(c):
        ch = c[i]
        if in_str:
            if ch == "\\":
                i += 2; continue
            if ch == '"':
                in_str = False
            i += 1; continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            yield (stack.pop(), i)
        i += 1


def _has_top_or(c):
    """True if ' or ' occurs at paren-depth 0 (string-aware)."""
    depth = 0
    in_str = False
    i = 0
    while i < len(c):
        ch = c[i]
        if in_str:
            if ch == "\\":
                i += 2; continue
            if ch == '"':
                in_str = False
            i += 1; continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and c[i:i + 4].lower() == " or ":
            return True
        i += 1
    return False


def is_strictly_mz_gated(cond):
    """True if every path through the condition requires the MZ gate.

    Bypass cases (not strictly gated): a top-level 'or' alternative, or
    the MZ test appearing as one alternative inside a parenthesised
    group, e.g. '((uint16(0) == 0x5A4D) or SomeBlobRule) and ...'.
    """
    if not MZ_GATE.search(cond):
        return False
    c = cond.split("condition:", 1)[-1]
    if _has_top_or(c):
        return False
    mz_spans = [(m.start(), m.end()) for m in MZ_GATE.finditer(c)]
    for (gs, ge) in _paren_groups(c):
        inner = c[gs + 1:ge]
        if any(gs < s and e < ge for (s, e) in mz_spans) and \
                _has_top_or(inner):
            return False
    return True


def classify_eset_rules(root):
    """Return (kept, excluded) lists of rule dicts."""
    all_rules = []
    copyrights = set()
    for path in walk_files(root, (".yar", ".yara")):
        text = read_text(path)
        rel = os.path.relpath(path, root)
        fam = rel.split(os.sep)[0]
        for cm in re.finditer(r"(?im)^[ \t]*//[ \t]*(Copyright[^\n]*)", text):
            copyrights.add(cm.group(1).strip())
        for name, mods, tags, body in split_yara_rules(text):
            cond = rule_condition(body)
            all_rules.append({
                "name": name, "mods": mods, "tags": tags, "body": body,
                "file": rel, "family": fam, "cond": cond,
                "private": "private" in mods,
            })
    names = {r["name"] for r in all_rules}
    reason = {}
    for r in all_rules:
        if re.search(r"\bpe\.", r["cond"]):
            reason[r["name"]] = "pe-module"
        elif re.search(r"\belf\.", r["cond"]):
            reason[r["name"]] = "elf-module"
        elif is_strictly_mz_gated(r["cond"]):
            reason[r["name"]] = "mz-gated"
    # dependency fixpoint: referencing an excluded rule excludes the referrer
    changed = True
    while changed:
        changed = False
        for r in all_rules:
            if r["name"] in reason:
                continue
            refs = {n for n in names
                    if n != r["name"] and
                    re.search(r"\b%s\b" % re.escape(n), r["cond"])}
            bad = refs & set(reason)
            if bad:
                reason[r["name"]] = "depends-on-excluded:%s" % \
                    ",".join(sorted(bad))
                changed = True
    kept, excluded = [], []
    for r in all_rules:
        if r["name"] in reason:
            r["reason"] = reason[r["name"]]
            excluded.append(r)
        else:
            kept.append(r)
    return kept, excluded, sorted(copyrights)


def yara_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def inject_meta(rule, source, severity, description, extra=()):
    """Return rule body with required meta keys guaranteed."""
    body = rule["body"]
    entries = rule_meta_entries(body)
    have = {k.lower() for k, _ in entries}
    add = []
    if "source" not in have:
        add.append(('source', '"%s"' % source))
    if "severity" not in have:
        add.append(('severity', '"%s"' % severity))
    if "description" not in have:
        add.append(('description', '"%s"' % yara_escape(description)))
    for k, v in extra:
        if k.lower() not in have:
            add.append((k, '"%s"' % yara_escape(v)))
    if not add:
        return body
    add_txt = "".join("        %s = %s\n" % (k, v) for k, v in add)
    m = re.search(r"(?m)^([ \t]*meta:[ \t]*\n)", body)
    if m:
        return body[:m.end()] + add_txt + body[m.end():]
    # no meta section: insert one right after the opening brace line
    m2 = re.search(r"\{[ \t]*\n", body)
    if m2:
        return body[:m2.end()] + "\n    meta:\n" + add_txt + body[m2.end():]
    return body


def eset_rule_severity(rule):
    return "LOW" if rule["private"] else "HIGH"


def eset_rule_description(rule):
    entries = rule_meta_entries(rule["body"])
    d = meta_string(entries, "description")
    if d:
        return d
    return "ESET %s detection rule %s" % (rule["family"], rule["name"])


# --------------------------------------------------------------------------
# Amar heuristic rules: canonical file hidden_files/v2/offline-rules/
# amar-rules.yar (13 rules, yara-x dex module). Merged verbatim into
# rules.yar and also shipped verbatim as amar-rules.yar in the pack
# (the in-app updater re-merges it with fresh Échap rules).
# Échap stalkerware rules (echap-repo/rules.yar, 12 rules) are merged
# into rules.yar with pack meta injected. Compile compatibility with
# yara-x 1.25 (dex-module feature set, no pe-module): Échap rules use
# no modules at all -- plain ascii/nocase strings, simple regexes
# (char classes/quantifiers only, no backrefs/lookaround), one hex
# string with nibble wildcards, uint16 DEX-magic gates and
# N-of-them / #count quantifiers, all supported by yara-x. The Rust
# engine additionally tolerates per-rule compile errors (skips and
# counts them), so a single bad upstream rule can never break the pack.
# --------------------------------------------------------------------------

def load_amar_rules(path):
    """Return (verbatim_text, [(name, mods, tags, body), ...])."""
    text = read_text(path)
    rules = split_yara_rules(text)
    assert rules, "no rules found in %s" % path
    for name, _mods, _tags, body in rules:
        entries = {k.lower() for k, _ in rule_meta_entries(body)}
        missing = {"source", "severity", "description"} - entries
        assert not missing, "Amar rule %s missing meta %s" % (name, missing)
    return text, rules


def load_echap_rules(echap_root):
    """Return meta-injected Échap rule bodies [(name, body), ...]."""
    path = os.path.join(echap_root, "rules.yar")
    text = read_text(path)
    out = []
    for name, mods, tags, body in split_yara_rules(text):
        rule = {"name": name, "mods": mods, "tags": tags, "body": body,
                "file": "rules.yar", "family": "echap", "private": False}
        out.append((name, inject_meta(
            rule, "echap", "CRITICAL",
            "Échap stalkerware YARA rule '%s' (DEX string signature)"
            % name,
            extra=(("source_file", "rules.yar"),))))
    return out


# --------------------------------------------------------------------------
# Amnesty International investigations (CC BY 2.0)
#   <investigation>/domains.txt, ips.txt, sha256.txt|csv, indicators.csv
#   <investigation>/*.stix2  -> STIX pattern switch:
#       domain-name:value            -> domains
#       ipv4-addr:value              -> ips
#       app:id                       -> packages
#       app:cert.sha256 / cert.sha1  -> certs
#       file:hashes.sha256/sha1/md5  -> hashes
#       process / file:path / email-addr / android-property /
#       configuration-profile        -> counted as excluded (no pack field;
#                                       device-level indicators, see handoff)
#   package_names.txt / package_cert_hashes.txt (NoviSpy) -> packages/certs
#   *.yar / *.yara -> extras file (not in rules.yar per spec contract)
# --------------------------------------------------------------------------

AMNESTY_LABELS = {
    "2018-08-01_nso": "Pegasus spyware (NSO Group)",
    "2018-12-19_best_practice": "Targeted-threat indicators (Amnesty 2018)",
    "2019-03-06_egypt_oauth": "OAuth phishing (Egypt, Amnesty 2019)",
    "2019-08-16_evolving_phishing": "Targeted phishing (Amnesty 2019)",
    "2019-10-10_nso_morocco": "Pegasus spyware (NSO Group)",
    "2020-03-12_uzbekistan": "Targeted threats (Uzbekistan, Amnesty 2020)",
    "2020-06-15_india": "Coordinated spyware operation (India, Amnesty 2020)",
    "2020-09-25_finfisher": "FinFisher / FinSpy spyware",
    "2021-02-24_vietnam": "OceanLotus targeted threats (Vietnam, Amnesty 2021)",
    "2021-05-28_qatar": "Targeted threats (Qatar, Amnesty 2021)",
    "2021-07-18_nso": "Pegasus spyware (NSO Group)",
    "2021-10-07_donot": "DONOT Team spyware (Amnesty 2021)",
    "2021-12-16_cytrox": "Predator spyware (Cytrox)",
    "2023-03-29_android_campaign": "Android mercenary spyware campaign (Amnesty 2023)",
    "2024-05-02_wintego_helios": "Helios spyware (Wintego)",
    "2024-12-16_serbia_novispy": "NoviSpy Android spyware (Serbia)",
}

STIX_PAT = re.compile(r"\[([a-z0-9\-]+):([a-z0-9\.\-_]+)\s*=\s*'([^']*)'\]")


def amnesty_extract(root):
    hashes = {64: set(), 40: set(), 32: set()}
    packages, certs = {}, {}
    dom_label, ip_label = {}, {}
    excluded = {"process": 0, "file_path": 0, "email": 0,
                "android_property": 0, "config_profile": 0, "other": 0}
    yara_files = []

    def label_for(path):
        rel = os.path.relpath(path, root)
        top = rel.split(os.sep)[0]
        return AMNESTY_LABELS.get(top, "Amnesty investigation %s" % top)

    def add_dom(d, lab):
        if d and d not in dom_label:
            dom_label[d] = lab

    def add_ip(ip, lab):
        if ip and ip not in ip_label:
            ip_label[ip] = lab

    for path in walk_files(root, (".txt", ".csv", ".stix2", ".yar", ".yara")):
        rel = os.path.relpath(path, root)
        name = os.path.basename(path)
        lab = label_for(path)
        if name.endswith((".yar", ".yara")):
            yara_files.append(path)
            continue
        if name.endswith(".stix2"):
            try:
                data = json.load(open(path, encoding="utf-8",
                                      errors="replace"))
            except Exception:
                continue
            for obj in data.get("objects", []):
                if obj.get("type") != "indicator":
                    continue
                pat = obj.get("pattern", "")
                m = STIX_PAT.search(pat)
                if not m:
                    excluded["other"] += 1
                    continue
                typ, field, val = m.group(1), m.group(2).lower(), m.group(3)
                if typ == "domain-name":
                    add_dom(norm_domain(val, structured=True), lab)
                elif typ in ("ipv4-addr", "ipv6-addr"):
                    add_ip(norm_ip(val), lab)
                elif typ == "app" and field == "id":
                    pkg = val.strip()
                    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+",
                                    pkg):
                        packages[pkg] = {"source": "amnesty", "label": lab,
                                         "severity": "CRITICAL"}
                elif typ == "app" and field.startswith("cert."):
                    hx = re.sub(r"[^0-9a-fA-F]", "", val).lower()
                    if len(hx) in (40, 64):
                        certs[hx] = {"source": "amnesty", "label": lab,
                                     "severity": "CRITICAL",
                                     "algo": "sha1" if len(hx) == 40
                                     else "sha256"}
                elif typ == "file" and field.startswith("hashes."):
                    hx = re.sub(r"[^0-9a-fA-F]", "", val).lower()
                    if len(hx) in hashes:
                        hashes[len(hx)].add(hx)
                elif typ == "process":
                    excluded["process"] += 1
                elif typ == "file":
                    excluded["file_path"] += 1
                elif typ == "email-addr":
                    excluded["email"] += 1
                elif typ == "android-property":
                    excluded["android_property"] += 1
                elif typ == "configuration-profile":
                    excluded["config_profile"] += 1
                elif typ == "url":
                    d, ip = host_of_url(val, structured=False)
                    add_dom(d, lab)
                    add_ip(ip, lab)
                else:
                    excluded["other"] += 1
            continue
        # plain-text / csv indicators
        text = read_text(path)
        lname = name.lower()
        if "package_names" in lname:
            for line in text.splitlines():
                pkg = line.strip()
                if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+",
                                pkg):
                    packages[pkg] = {"source": "amnesty", "label": lab,
                                     "severity": "CRITICAL"}
        elif "package_cert_hashes" in lname:
            for line in text.splitlines():
                hx = re.sub(r"[^0-9a-fA-F]", "", line.strip()).lower()
                if len(hx) in (40, 64):
                    certs[hx] = {"source": "amnesty", "label": lab,
                                 "severity": "CRITICAL",
                                 "algo": "sha1" if len(hx) == 40 else "sha256"}
        elif lname.startswith("domains") or "_domains" in lname:
            for line in text.splitlines():
                add_dom(norm_domain(line, structured=True), lab)
        elif lname.startswith("ips"):
            for line in text.splitlines():
                add_ip(norm_ip(line), lab)
        elif "sha256" in lname or "samples" in lname:
            extract_hashes_from_text(text, hashes)
        elif lname == "indicators.csv":
            for row in csv.DictReader(text.splitlines()):
                for v in row.values():
                    if not v:
                        continue
                    ip = norm_ip(v)
                    if ip:
                        add_ip(ip, lab)
                    else:
                        add_dom(norm_domain(v, structured=True), lab)
        elif lname.startswith("emails"):
            excluded["email"] += sum(1 for ln in text.splitlines()
                                      if ln.strip())
        elif lname.startswith("processes"):
            excluded["process"] += sum(1 for ln in text.splitlines()
                                        if ln.strip())
        elif lname.startswith("files") or "file_paths" in lname:
            excluded["file_path"] += sum(1 for ln in text.splitlines()
                                          if ln.strip())
        elif "android_properties" in lname:
            excluded["android_property"] += sum(
                1 for ln in text.splitlines() if ln.strip())
        elif "config_profiles" in lname:
            excluded["config_profile"] += sum(
                1 for ln in text.splitlines() if ln.strip())
        # android_tlv_list.csv and scripts/ data: not indicators, ignored
    return {"hashes": hashes, "packages": packages, "certs": certs,
            "domains": dom_label, "ips": ip_label, "excluded": excluded,
            "yara_files": sorted(yara_files)}


# --------------------------------------------------------------------------
# Échap stalkerware-indicators (CC BY 4.0)
#   ioc.yaml / watchware.yaml -> apps: name, type, packages, certificates
#       (SHA-1), websites, distribution, c2{domains, ips}
#   samples.csv               -> SHA256, Package Name, Certificate, App
#   rules.yar                 -> extras file (not in rules.yar per spec)
#   generated/*               -> cross-check only (derived from the above)
# Severity: stalkerware CRITICAL; watchware HIGH (overt monitoring tools:
# flag for consent check, not automatic stalkerware verdict).
# --------------------------------------------------------------------------

def parse_echap_yaml(text):
    """Minimal parser for the fixed ioc.yaml / watchware.yaml schema."""
    apps = []
    cur = None
    key = None
    subkey = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if re.match(r"^- name\s*:", line):
            cur = {"name": line.split(":", 1)[1].strip().strip("'\""),
                   "type": "stalkerware", "packages": [],
                   "certificates": [], "websites": [], "distribution": [],
                   "c2_domains": [], "c2_ips": []}
            apps.append(cur)
            key = subkey = None
            continue
        if cur is None:
            continue
        if line.startswith("- ") or line == "-":
            val = re.split(r"\s+#", line[1:].strip())[0].strip().strip("'\"")
            if key == "c2" and subkey in ("domains", "ips"):
                cur["c2_" + subkey].append(val)
            elif key in ("packages", "certificates", "websites",
                         "distribution"):
                cur[key].append(val)
            continue
        m = re.match(r"^([a-zA-Z0-9_]+):[ \t]*(.*)$", line)
        if m:
            k, v = m.group(1), m.group(2).strip().strip("'\"")
            if indent >= 4 and key == "c2" and k in ("domains", "ips",
                                                     "ip"):
                subkey = "ips" if k == "ip" else k
            elif k == "name":
                cur["name"] = v
                key = subkey = None
            elif k == "type":
                cur["type"] = v or cur["type"]
                key = subkey = None
            elif k in ("packages", "certificates", "websites",
                       "distribution", "names"):
                key = k
                subkey = None
            elif k == "c2":
                key = "c2"
                subkey = None
            else:
                key = k
                subkey = None
    return apps


def echap_extract(root):
    hashes = {64: set(), 40: set(), 32: set()}
    packages, certs = {}, {}
    dom_label, ip_label = {}, {}
    app_count = 0

    def add_dom(d, lab):
        if d and d not in dom_label:
            dom_label[d] = lab

    def add_ip(ip, lab):
        if ip and ip not in ip_label:
            ip_label[ip] = lab

    for fname, default_type in (("ioc.yaml", "stalkerware"),
                                ("watchware.yaml", "watchware")):
        path = os.path.join(root, fname)
        if not os.path.exists(path):
            continue
        for app in parse_echap_yaml(read_text(path)):
            app_count += 1
            typ = (app.get("type") or default_type).lower()
            is_watch = typ == "watchware"
            sev = "HIGH" if is_watch else "CRITICAL"
            kind = "watchware" if is_watch else "stalkerware"
            name = app["name"]
            base_lab = "%s %s (Échap)" % (name, kind)
            for pkg in app["packages"]:
                pkg = pkg.strip()
                if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+",
                                pkg):
                    packages[pkg] = {"source": "echap", "label": base_lab,
                                     "severity": sev}
            for cert in app["certificates"]:
                hx = re.sub(r"[^0-9a-fA-F]", "", cert).lower()
                if len(hx) in (40, 64):
                    certs[hx] = {"source": "echap", "label": base_lab,
                                 "severity": sev,
                                 "algo": "sha1" if len(hx) == 40 else "sha256"}
            def add_host(raw, lab):
                d = norm_domain(raw, structured=True)
                if d:
                    add_dom(d, lab)
                else:  # IP literal listed among hosts (e.g. distribution)
                    add_ip(norm_ip(raw), lab)

            for d in app["websites"]:
                add_host(d, "%s %s website (Échap)" % (name, kind))
            for d in app["distribution"]:
                add_host(d, "%s %s distribution (Échap)" % (name, kind))
            for d in app["c2_domains"]:
                add_host(d, "%s %s C2 (Échap)" % (name, kind))
            for ip in app["c2_ips"]:
                add_ip(norm_ip(ip), "%s %s C2 (Échap)" % (name, kind))
    # samples.csv: SHA256,Package Name,Certificate,Version,App
    samples = os.path.join(root, "samples.csv")
    sample_rows = 0
    if os.path.exists(samples):
        with open(samples, encoding="utf-8", errors="replace",
                  newline="") as f:
            for row in csv.DictReader(f):
                sample_rows += 1
                hx = (row.get("SHA256") or "").strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", hx):
                    hashes[64].add(hx)
                pkg = (row.get("Package Name") or "").strip()
                app_name = (row.get("App") or "stalkerware").strip()
                if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+",
                                pkg) and pkg not in packages:
                    packages[pkg] = {
                        "source": "echap",
                        "label": "%s stalkerware (Échap)" % app_name,
                        "severity": "CRITICAL"}
                cert = re.sub(r"[^0-9a-fA-F]", "",
                              row.get("Certificate") or "").lower()
                if len(cert) in (40, 64) and cert not in certs:
                    certs[cert] = {
                        "source": "echap",
                        "label": "%s stalkerware (Échap)" % app_name,
                        "severity": "CRITICAL",
                        "algo": "sha1" if len(cert) == 40 else "sha256"}
    return {"hashes": hashes, "packages": packages, "certs": certs,
            "domains": dom_label, "ips": ip_label, "apps": app_count,
            "sample_rows": sample_rows}


# --------------------------------------------------------------------------
# Pack writers
# --------------------------------------------------------------------------

def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def build_hashes_bin(hash_sets):
    """hash_sets: {64:set(hex), 40:set, 32:set} -> bytes.

    Layout mirrors the Rust parser exactly (hashset.rs): magic "ACPH",
    then SHA-256 / SHA-1 / MD5 sections, each a little-endian u32 count
    followed by count raw digests, strictly ascending. No algo byte.
    """
    out = bytearray(b"ACPH")
    for ln in (64, 40, 32):
        entries = sorted(bytes.fromhex(h) for h in hash_sets[ln])
        out += struct.pack("<I", len(entries))
        for e in entries:
            out += e
    return bytes(out)


def parse_hashes_bin(data):
    """Mirror of HashSet::from_bytes in hashset.rs (validation)."""
    assert len(data) >= 8, "hashes.bin too short"
    assert data[:4] == b"ACPH", "bad magic"
    pos = 4
    counts = {}
    for name, size in (("sha256", 32), ("sha1", 20), ("md5", 16)):
        if name != "sha256" and pos >= len(data):
            counts[name] = 0
            continue
        (count,) = struct.unpack_from("<I", data, pos)
        pos += 4
        need = pos + count * size
        assert need <= len(data), "truncated %s section" % name
        entries = [data[pos + i * size: pos + (i + 1) * size]
                   for i in range(count)]
        assert all(entries[i] < entries[i + 1]
                   for i in range(len(entries) - 1)), \
            "%s entries not strictly ascending" % name
        counts[name] = count
        pos = need
    assert pos == len(data), "trailing bytes"
    return counts


def build_rules_yar(amar_text, echap_rules, pack_version):
    parts = []
    parts.append(
        "// Amar Security offline malware-detection rules\n"
        "// Pack version: %s\n"
        "//\n"
        "// Composition: Amar heuristic rules (amar-rules.yar, dex module)\n"
        "// + Échap stalkerware rules (CC BY 4.0; see NOTICES.txt).\n"
        "// ESET Research malware-ioc contributes NO YARA rules: all 23\n"
        "// upstream .yar files target Windows/Linux and none is\n"
        "// Android/DEX-relevant (see eset-curation.md). ESET contributes\n"
        "// Android-family hashes and network IOCs instead.\n"
        "// Every rule carries meta: source, severity, description.\n"
        % pack_version)
    parts.append(amar_text.rstrip() + "\n")
    parts.append("\n// ---- Échap stalkerware rules "
                 "(AssoEchap/stalkerware-indicators, CC BY 4.0) ----\n")
    for _name, body in echap_rules:
        parts.append(body.rstrip() + "\n")
    return "\n".join(parts)


def build_excluded_yar(excluded, pack_version):
    parts = [
        "// ALL ESET YARA rules, EXCLUDED from the Amar Security pack\n"
        "// Pack version: %s\n"
        "//\n"
        "// Android curation (eset-curation.md): every upstream ESET .yar\n"
        "// file targets Windows/Linux/macOS; none is Android/DEX-\n"
        "// relevant, so the pack includes zero ESET rules. Reasons per\n"
        "// rule: pe-module / elf-module (module unavailable or useless\n"
        "// on Android targets), mz-gated (strict Windows MZ header\n"
        "// gate), depends-on-excluded, desktop-string-rule (compiles\n"
        "// but matches only desktop-family artifacts). Kept for\n"
        "// reference only. The on-device engine must NOT compile this\n"
        "// file. Redistributed under BSD 2-Clause (ESET); see\n"
        "// NOTICES.txt in the pack.\n\n"
        "import \"pe\"\n"
        "import \"elf\"\n" % pack_version]
    by_file = {}
    for r in excluded:
        by_file.setdefault(r["file"], []).append(r)
    for f in sorted(by_file):
        parts.append("\n// ---- ESET source file: %s ----\n" % f)
        for r in by_file[f]:
            body = inject_meta(
                r, "eset", eset_rule_severity(r), eset_rule_description(r),
                extra=(("family", r["family"]), ("source_file", r["file"]),
                       ("excluded_reason", r["reason"])))
            parts.append("// excluded: %s\n" % r["reason"])
            parts.append(body.rstrip() + "\n")
    return "\n".join(parts)


def build_amnesty_extra_yar(amnesty_yara_files, pack_version):
    """Amnesty YARA rules with pack meta (extras file, NOT in rules.yar).

    The v2.1 pack contract (coordinator correction 2026-12-07) sets
    rules.yar = Amar 13 + Échap 12 + ESET 0. Amnesty spyware rules
    (FinFisher, Vietnam/OceanLotus, NoviSpy) are merge-ready extras:
    plain DEX-magic-gated string rules that compile under the same
    yara-x feature set; fold them in only on a spec amendment.
    """
    parts = [
        "// Amnesty International spyware YARA rules (CC BY 2.0)\n"
        "// Pack version: %s\n"
        "//\n"
        "// NOT part of the starter pack rules.yar (pack contract:\n"
        "// Amar 13 + Échap 12 + ESET 0). Provided merge-ready for a\n"
        "// future spec amendment.\n" % pack_version]
    seen = {}
    total = 0
    for path in amnesty_yara_files:
        text = read_text(path)
        rel = os.path.basename(os.path.dirname(path)) + "/" + \
            os.path.basename(path)
        parts.append("\n// ---- Amnesty source file: %s (CC BY 2.0) "
                     "----\n" % rel)
        for name, mods, tags, body in split_yara_rules(text):
            rule = {"name": name, "mods": mods, "tags": tags,
                    "body": body, "file": rel, "family": "amnesty",
                    "private": False}
            entries = rule_meta_entries(body)
            desc = meta_string(entries, "description") or \
                "Amnesty spyware detection rule %s" % name
            new_name = name
            if name in seen:
                new_name = "amnesty_" + name
                body = re.sub(
                    r"(?m)^([ \t]*(?:private[ \t]+|global[ \t]+)*"
                    r"rule[ \t]+)%s\b" % re.escape(name),
                    r"\g<1>%s" % new_name, body, count=1)
                rule["body"] = body
            seen[new_name] = rel
            parts.append(inject_meta(
                rule, "amnesty", "CRITICAL", desc,
                extra=(("source_file", rel),)).rstrip() + "\n")
            total += 1
    return "\n".join(parts), total


def build_notices(src_dir, eset_copyrights, pack_version):
    lic_dir = os.path.join(src_dir, "licenses")

    def lic_text(fname, fallback):
        p = os.path.join(lic_dir, fname)
        return read_text(p).strip() if os.path.exists(p) else fallback

    eset_license = read_text(os.path.join(src_dir, "eset-repo", "LICENSE")
                             ).strip()
    cc4 = lic_text("CC-BY-4.0-legalcode.txt",
                   "Creative Commons Attribution 4.0 International. "
                   "Full text: https://creativecommons.org/licenses/by/4.0/"
                   "legalcode")
    cc2 = lic_text("CC-BY-2.0-legalcode.txt",
                   "Creative Commons Attribution 2.0. Full text: "
                   "https://creativecommons.org/licenses/by/2.0/legalcode")
    yarax = lic_text("yara-x-LICENSE.txt",
                     "YARA-X is licensed under the BSD 3-Clause license. "
                     "See https://github.com/VirusTotal/yara-x")
    per_file = "\n".join("  - " + c for c in eset_copyrights) or \
        "  - Copyright (c) ESET"
    return """Amar Security offline malware-detection database pack
Pack version: {pv}

This pack combines indicators from the sources below. Each source keeps
its own license. Conversion note: upstream files were converted into the
Amar Security pack format (rules merged with added source/severity meta,
hashes deduplicated into a binary set, indicators normalised to JSON).
No upstream indicator values were altered except normalisation
(lower-casing, defanging removal, deduplication).

========================================================================
1. ESET Research malware-ioc  (Android-family hashes, domains, IPs;
   no YARA rules redistributed -- see pack curation notes)
   Source: https://github.com/eset/malware-ioc
   License: BSD 2-Clause
========================================================================

{eset_license}

========================================================================
2. Amnesty International investigations  (packages, certs, hashes,
   domains, IPs)
   Source: https://github.com/AmnestyTech/investigations
   License: Creative Commons Attribution 2.0 (CC BY 2.0)
   Attribution: Indicators of compromise from Amnesty International
   technical investigations into targeted threats against human rights
   defenders, via the AmnestyTech investigations repository.
   Changes: converted to the Amar Security pack format as described above.
========================================================================

{cc2}

========================================================================
3. Échap stalkerware-indicators  (packages, certs, hashes, domains, IPs)
   Source: https://github.com/AssoEchap/stalkerware-indicators
   License: Creative Commons Attribution 4.0 International (CC BY 4.0)
   Attribution: Stalkerware Indicators of Compromise by Échap
   (AssoEchap), maintained by Julien Voisin and Tek for the Échap
   non-profit organisation.
   Changes: converted to the Amar Security pack format as described above.
========================================================================

{cc4}

========================================================================
4. YARA-X (rule engine used to compile and run rules.yar; not data)
   Source: https://github.com/VirusTotal/yara-x
   License: BSD 3-Clause
========================================================================

{yarax}

========================================================================
5. Amar Security heuristic rules (source = "amar" in rules.yar;
   shipped verbatim as amar-rules.yar)
   Original rules written for Amar Security (13 Android heuristic
   rules including the EICAR test rule). Part of Amar Security.
   Échap stalkerware YARA rules in rules.yar are covered by section 3
   (CC BY 4.0 attribution above).
========================================================================
""".format(pv=pack_version, eset_license=eset_license,
           cc2=cc2, cc4=cc4, yarax=yarax)


def merge_indicator_dicts(primary, secondary):
    """Merge {key: {source,label,severity,...}}; primary wins on conflict,
    the losing source is appended to the label for traceability."""
    out = dict(primary)
    for k, v in secondary.items():
        if k not in out:
            out[k] = v
        elif out[k]["source"] != v["source"]:
            out[k] = dict(out[k])
            out[k]["label"] = (out[k]["label"] + "; also " + v["label"])[:200]
            sev_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
            if sev_rank.get(v["severity"], 0) > \
                    sev_rank.get(out[k]["severity"], 0):
                out[k]["severity"] = v["severity"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--src", required=True,
                    help="offline-db-src dir (eset-repo/ amnesty-repo/ "
                         "echap-repo/ fetch-meta.json licenses/)")
    ap.add_argument("--out", required=True, help="pack output dir")
    ap.add_argument("--extras", required=True,
                    help="dir for rules-eset-excluded.yar, "
                         "rules-amnesty-extra.yar, build-report.json")
    ap.add_argument("--pack-version", default="2026.12.07-1")
    ap.add_argument("--built-ms", type=int,
                    default=int(time.time() * 1000))
    ap.add_argument("--amar-rules", default=None,
                    help="canonical Amar rules file (default "
                         "<src>/../offline-rules/amar-rules.yar)")
    ap.add_argument("--tlds", default=None,
                    help="IANA TLD list file (default <src>/iana-tlds.txt "
                         "if present)")
    args = ap.parse_args()

    global FREE_TLDS
    tlds_path = args.tlds or os.path.join(args.src, "iana-tlds.txt")
    if os.path.exists(tlds_path):
        tlds = set()
        for line in read_text(tlds_path).splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                tlds.add(line)
        FREE_TLDS = frozenset(tlds | {"onion"})
        print("loaded %d IANA TLDs from %s" % (len(tlds), tlds_path))

    src = args.src
    eset_root = os.path.join(src, "eset-repo")
    amnesty_root = os.path.join(src, "amnesty-repo")
    echap_root = os.path.join(src, "echap-repo")
    for p in (eset_root, amnesty_root, echap_root):
        if not os.path.isdir(p):
            sys.exit("missing source dir: %s" % p)
    fetch_meta = {}
    fm_path = os.path.join(src, "fetch-meta.json")
    if os.path.exists(fm_path):
        fetch_meta = json.load(open(fm_path))

    print("== ESET extraction (Android curation) ==")
    eset_families = eset_android_families(eset_root)
    eset = eset_extract(eset_root, eset_families)
    _kept, excluded, copyrights = classify_eset_rules(eset_root)
    # Curation: zero ESET rules enter the pack. Formerly-kept desktop
    # string rules join the excluded set with their own reason.
    for r in _kept:
        r["reason"] = "desktop-string-rule"
        excluded.append(r)
    print("  included families (%d): %s" %
          (len(eset_families), ", ".join(sorted(eset_families))))
    print("  hashes sha256=%d sha1=%d md5=%d domains=%d ips=%d" %
          (len(eset["hashes"][64]), len(eset["hashes"][40]),
           len(eset["hashes"][32]), len(eset["domains"]), len(eset["ips"])))
    print("  yara included=0 excluded=%d (curation)" % len(excluded))

    print("== Amnesty extraction ==")
    amn = amnesty_extract(amnesty_root)
    print("  hashes sha256=%d sha1=%d md5=%d packages=%d certs=%d "
          "domains=%d ips=%d" %
          (len(amn["hashes"][64]), len(amn["hashes"][40]),
           len(amn["hashes"][32]), len(amn["packages"]), len(amn["certs"]),
           len(amn["domains"]), len(amn["ips"])))
    print("  excluded (no pack field): %s" % amn["excluded"])

    print("== Échap extraction ==")
    ech = echap_extract(echap_root)
    print("  hashes sha256=%d packages=%d certs=%d domains=%d ips=%d "
          "apps=%d sample_rows=%d" %
          (len(ech["hashes"][64]), len(ech["packages"]), len(ech["certs"]),
           len(ech["domains"]), len(ech["ips"]), ech["apps"],
           ech["sample_rows"]))

    # ---- merge hashes (union, dedup) ----
    merged_hashes = {ln: eset["hashes"][ln] | amn["hashes"][ln] |
                     ech["hashes"][ln] for ln in (64, 40, 32)}
    hashes_bin = build_hashes_bin(merged_hashes)
    counts_bin = parse_hashes_bin(hashes_bin)
    print("hashes.bin sections: %s (%d bytes)" %
          (counts_bin, len(hashes_bin)))

    # ---- merge indicators ----
    packages = merge_indicator_dicts(amn["packages"], ech["packages"])
    certs = merge_indicator_dicts(amn["certs"], ech["certs"])
    domains_list = []
    for src_id, dmap in (("eset", eset["domains"]),
                         ("amnesty", amn["domains"]),
                         ("echap", ech["domains"])):
        for d in sorted(dmap):
            domains_list.append({"domain": d, "source": src_id,
                                 "label": dmap[d]})
    domains_list.sort(key=lambda x: (x["domain"], x["source"]))
    ips_list = []
    for src_id, imap in (("eset", eset["ips"]), ("amnesty", amn["ips"]),
                         ("echap", ech["ips"])):
        for ip in sorted(imap):
            ips_list.append({"ip": ip, "source": src_id,
                             "label": imap[ip]})
    ips_list.sort(key=lambda x: (x["ip"], x["source"]))
    indicators = {
        "packages": {k: packages[k] for k in sorted(packages)},
        "certs": {k: certs[k] for k in sorted(certs)},
        "domains": domains_list,
        "ips": ips_list,
    }
    indicators_json = json.dumps(indicators, indent=1, sort_keys=False,
                                 ensure_ascii=False).encode("utf-8")

    # ---- rules: Amar 13 + Échap 12 + ESET 0 ----
    amar_path = args.amar_rules or os.path.join(
        os.path.dirname(os.path.abspath(src)), "offline-rules",
        "amar-rules.yar")
    if not os.path.exists(amar_path):
        sys.exit("missing Amar rules file: %s" % amar_path)
    amar_text, amar_rules = load_amar_rules(amar_path)
    amar_count = len(amar_rules)
    echap_rules = load_echap_rules(echap_root)
    echap_count = len(echap_rules)
    amar_names = {r[0] for r in amar_rules}
    echap_names = {n for n, _ in echap_rules}
    assert not (amar_names & echap_names), \
        "rule name collision: %s" % (amar_names & echap_names)
    rules_yar = build_rules_yar(amar_text, echap_rules, args.pack_version)
    # validate: every rule in rules.yar carries required meta, names
    # unique, rule references closed within the merged set
    final_rules = split_yara_rules(rules_yar)
    assert len(final_rules) == amar_count + echap_count, \
        "merged rule count %d != amar %d + echap %d" % \
        (len(final_rules), amar_count, echap_count)
    final_names = [n for n, _m, _t, _b in final_rules]
    assert len(set(final_names)) == len(final_names), "duplicate rule names"
    name_set = set(final_names)
    for name, _mods, _tags, body in final_rules:
        entries = {k.lower() for k, _ in rule_meta_entries(body)}
        missing = {"source", "severity", "description"} - entries
        assert not missing, "rule %s missing meta %s" % (name, missing)
        refs = {n for n in name_set
                if n != name and re.search(r"\b%s\b" % re.escape(n),
                                           rule_condition(body))}
        assert refs <= name_set, "unresolved refs in %s" % name
    print("rules.yar rules: %d (amar %d + echap %d + eset 0)" %
          (len(final_rules), amar_count, echap_count))
    amnesty_yar, amnesty_count = build_amnesty_extra_yar(
        amn["yara_files"], args.pack_version)

    notices = build_notices(src, copyrights, args.pack_version)

    files = {
        "rules.yar": rules_yar.encode("utf-8"),
        "amar-rules.yar": amar_text.encode("utf-8"),
        "hashes.bin": hashes_bin,
        "indicators.json": indicators_json,
        "NOTICES.txt": notices.encode("utf-8"),
    }

    # Trusted-apps list (v2.1.2, Jit 8 Dec 2026): curated
    # package + signer-cert list, shipped in the pack with
    # manifest SHA-256 coverage. Canonical source:
    # <src>/trusted/trusted-apps.json (see SOURCES.md there).
    trusted_path = os.path.join(src, "trusted", "trusted-apps.json")
    trusted_count = 0
    if os.path.exists(trusted_path):
        with open(trusted_path, "rb") as f:
            trusted_bytes = f.read()
        trusted_doc = json.loads(trusted_bytes.decode("utf-8"))
        trusted_count = len(trusted_doc.get("entries", []))
        files["trusted-apps.json"] = trusted_bytes
        print("trusted-apps.json entries: %d" % trusted_count)
    else:
        print("WARNING: %s missing — pack built WITHOUT the "
              "trusted-apps list" % trusted_path)

    def src_counts(h, dom, ips, rules=0, pkgs=0, certs_n=0):
        return {"rules": rules, "sha256": len(h[64]), "sha1": len(h[40]),
                "md5": len(h[32]),
                "hashes": len(h[64]) + len(h[40]) + len(h[32]),
                "domains": len(dom), "ips": len(ips), "packages": pkgs,
                "certs": certs_n}

    def fm(sid):
        m = fetch_meta.get(sid, {})
        return m.get("commit", ""), m.get("fetchedMs", args.built_ms)

    c_e, f_e = fm("eset")
    c_a, f_a = fm("amnesty")
    c_h, f_h = fm("echap")
    manifest = {
        "packVersion": args.pack_version,
        "builtMs": args.built_ms,
        "sources": [
            {"id": "eset", "name": "ESET Research malware-ioc",
             "license": "BSD-2-Clause", "commit": c_e, "fetchedMs": f_e,
             "counts": src_counts(eset["hashes"], eset["domains"],
                                  eset["ips"], rules=0)},
            {"id": "amnesty", "name": "Amnesty International investigations",
             "license": "CC-BY-2.0", "commit": c_a, "fetchedMs": f_a,
             "counts": src_counts(amn["hashes"], amn["domains"], amn["ips"],
                                  pkgs=len(amn["packages"]),
                                  certs_n=len(amn["certs"]))},
            {"id": "echap", "name": "Échap stalkerware-indicators",
             "license": "CC-BY-4.0", "commit": c_h, "fetchedMs": f_h,
             "counts": src_counts(ech["hashes"], ech["domains"], ech["ips"],
                                  rules=echap_count,
                                  pkgs=len(ech["packages"]),
                                  certs_n=len(ech["certs"]))},
            {"id": "amar", "name": "Amar Security heuristic rules",
             "license": "Amar Security", "commit": "",
             "fetchedMs": args.built_ms,
             "counts": {"rules": amar_count, "sha256": 0, "sha1": 0,
                        "md5": 0, "hashes": 0, "domains": 0, "ips": 0,
                        "packages": 0, "certs": 0}},
        ],
        "files": {name: sha256_hex(data) for name, data in files.items()},
    }
    if trusted_count > 0:
        manifest["sources"].append(
            {"id": "amar-trusted",
             "name": "Amar Security trusted-apps list",
             "license": "Amar Security", "commit": "",
             "fetchedMs": args.built_ms,
             "counts": {"trusted": trusted_count}})
    manifest_json = json.dumps(manifest, indent=2,
                               ensure_ascii=False).encode("utf-8")

    os.makedirs(args.out, exist_ok=True)
    os.makedirs(args.extras, exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(args.out, name), "wb") as f:
            f.write(data)
    with open(os.path.join(args.out, "manifest.json"), "wb") as f:
        f.write(manifest_json)
    with open(os.path.join(args.extras, "rules-eset-excluded.yar"), "w",
              encoding="utf-8") as f:
        f.write(build_excluded_yar(excluded, args.pack_version))
    with open(os.path.join(args.extras, "rules-amnesty-extra.yar"), "w",
              encoding="utf-8") as f:
        f.write(amnesty_yar)

    from collections import Counter
    excl_reasons = Counter(r["reason"].split(":")[0] for r in excluded)
    report = {
        "packVersion": args.pack_version,
        "builtMs": args.built_ms,
        "json_parse_failures": JSON_PARSE_FAILURES,
        "eset": {"stats": eset["stats"],
                 "included_families": sorted(eset_families),
                 "yara_total": len(excluded),
                 "yara_included": 0,
                 "yara_excluded": len(excluded),
                 "excluded_reasons": dict(excl_reasons),
                 "excluded_rules": [{"file": r["file"], "rule": r["name"],
                                     "reason": r["reason"]}
                                    for r in excluded]},
        "amnesty": {"excluded_no_pack_field": amn["excluded"],
                    "yara_files": [os.path.relpath(p, amnesty_root)
                                   for p in amn["yara_files"]]},
        "echap": {"apps": ech["apps"], "sample_rows": ech["sample_rows"]},
        "amnesty_extra_rules": amnesty_count,
        "amar_rules": amar_count,
        "echap_rules": echap_count,
        "merged": {"hashes_bin_sections": {str(k): v for k, v in
                                           counts_bin.items()},
                   "packages": len(packages), "certs": len(certs),
                   "domains_entries": len(domains_list),
                   "domains_unique": len({d["domain"]
                                          for d in domains_list}),
                   "ips_entries": len(ips_list),
                   "ips_unique": len({i["ip"] for i in ips_list})},
        "file_sizes": {name: len(data) for name, data in files.items()},
        "manifest_size": len(manifest_json),
    }
    report["file_sizes"]["manifest.json"] = len(manifest_json)
    report["total_pack_bytes"] = sum(report["file_sizes"].values())
    with open(os.path.join(args.extras, "build-report.json"), "w",
              encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print("\n== pack written to %s ==" % args.out)
    for name in sorted(report["file_sizes"]):
        print("  %-18s %10d bytes" % (name, report["file_sizes"][name]))
    print("  TOTAL              %10d bytes (%.2f MB)" %
          (report["total_pack_bytes"], report["total_pack_bytes"] / 1e6))
    if report["total_pack_bytes"] > 8_000_000:
        print("WARNING: pack exceeds 8 MB starter budget")
    print("extras + build-report.json in %s" % args.extras)


if __name__ == "__main__":
    main()

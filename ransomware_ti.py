#!/usr/bin/env python3
"""
ransomware_ti.py — Ransomware Threat Intelligence Tool v2
Standalone Analyst Edition

Modular architecture:
  knowledge_base.py  — auto-enriched ransomware family KB (MITRE + ransomware.live)
  allowlist.py       — persistent false-positive allowlist with audit trail
  ransomware_ti.py   — IOC collection, detection engine, alert manager, reports, CLI

Usage:
  python ransomware_ti.py scan --log-file firewall.log
  python ransomware_ti.py scan --check-ioc ip:185.220.101.45
  python ransomware_ti.py kb update
  python ransomware_ti.py kb show
  python ransomware_ti.py allowlist list
  python ransomware_ti.py --debug scan --log-file firewall.log
"""

import re
import json
import csv
import time
import random
import socket
import logging
import argparse
import ipaddress
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.request import urlopen, Request, ProxyHandler, build_opener, getproxies
from urllib.error import URLError, HTTPError
from dataclasses import dataclass, field, asdict

# ── IPv4 preference fix ────────────────────────────────────────────────────────
# Abuse.ch and GitHub raw content return both A (IPv4) and AAAA (IPv6) records.
# Python's urllib prefers IPv6 which is often blocked on corporate/university
# networks, causing getaddrinfo failures even though the browser works fine.
# This patch filters IPv6 results out so urllib always resolves to IPv4.
_orig_getaddrinfo = socket.getaddrinfo

def _ipv4_only_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    results = _orig_getaddrinfo(host, port, family, type, proto, flags)
    ipv4 = [r for r in results if r[0] == socket.AF_INET]
    return ipv4 if ipv4 else results   # fall back to original if no IPv4 results

socket.getaddrinfo = _ipv4_only_getaddrinfo

from knowledge_base import KnowledgeBaseManager, RESPONSE_PLAYBOOKS
from allowlist import AllowlistManager

# 
# Paths & Logging Bootstrap
# 

BASE_DIR    = Path(__file__).parent
DATA_DIR    = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR    = BASE_DIR / "logs"
IOC_CACHE   = DATA_DIR / "ioc_cache.json"

for _d in (DATA_DIR, REPORTS_DIR, LOGS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Logger configured later in main() once --debug flag is known
log = logging.getLogger(__name__)


def configure_logging(debug: bool = False) -> None:
    """
    Set up logging handlers and levels.
    Debug mode:
      - Sets root logger to DEBUG
      - Adds verbose format with module/line info
      - Logs ALL internal decisions (allowlist hits, index lookups, HTTP calls)
    Normal mode:
      - INFO level only
      - Clean analyst-friendly format

    Windows' default console codepage (cp1252) can't represent characters like
    '→' or box-drawing characters used elsewhere in this tool's output. That
    causes a UnicodeEncodeError deep inside logging's StreamHandler.emit(),
    which crashes the whole program the moment a log message contains one.
    Forcing UTF-8 on stdout/stderr/log files (with errors='replace' as a
    belt-and-braces fallback) fixes this for any current or future message,
    rather than needing to hunt down every individual special character.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass  # redirected/piped streams may not support reconfigure — leave as-is

    level = logging.DEBUG if debug else logging.INFO

    fmt = (
        "%(asctime)s [%(levelname)-8s] %(name)s:%(lineno)d — %(message)s"
        if debug else
        "%(asctime)s [%(levelname)s] %(message)s"
    )

    handlers = [
        logging.FileHandler(LOGS_DIR / ("debug.log" if debug else "tool.log"), encoding="utf-8"),
        logging.StreamHandler()
    ]

    logging.basicConfig(level=level, format=fmt, handlers=handlers, force=True)

    if debug:
        # Also write debug output to a dedicated file without clobbering tool.log
        debug_handler = logging.FileHandler(LOGS_DIR / "debug.log", encoding="utf-8")
        debug_handler.setLevel(logging.DEBUG)
        debug_handler.setFormatter(logging.Formatter(fmt))
        logging.getLogger().addHandler(debug_handler)
        log.debug("Debug mode ACTIVE — all internal decisions will be logged")


# ———————————————————————————————————————————————————————————————————————————————
# Threat Feed Sources
# ———————————————————————————————————————————————————————————————————————————————

THREAT_FEEDS = {
    "ransomware_ips": {
        "url": "https://ransomware.abuse.ch/feeds/ransomware_ip/",
        "type": "ip",
        "family": "various",
        "description": "Abuse.ch Ransomware IP Feed",
        "requires_auth": True,
    },
    "urlhaus_urls": {
        "url": "https://urlhaus.abuse.ch/downloads/text/",
        "type": "url",
        "family": "various",
        "description": "URLhaus Malware URL Feed",
        "requires_auth": True,
    },
    "feodo_ips": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "type": "ip",
        "family": "Feodo/Emotet/TrickBot",
        "description": "Feodo Tracker IP Blocklist",
        "requires_auth": False,   # still public, no auth needed
    },
    "bazaar_hashes": {
        "url": "https://bazaar.abuse.ch/export/txt/md5/recent/",
        "type": "hash",
        "family": "various",
        "description": "MalwareBazaar Recent MD5 Hashes",
        "requires_auth": True,
    },
}

# ── Abuse.ch Auth-Key ──────────────────────────────────────────────────────────
# Required for URLhaus, MalwareBazaar, and Ransomware IP feeds (mandatory since
# 30 June 2025). Get a free key at: https://auth.abuse.ch/
# Set via environment variable:   export ABUSECH_AUTH_KEY="your-key-here"
# Or place it in a file:          echo "your-key" > ~/.abusech_auth_key
# Without a key, only Feodo Tracker (no-auth) will be collected.
import os as _os

def _load_auth_key() -> str:
    """Return the abuse.ch Auth-Key from env var or ~/.abusech_auth_key file."""
    key = _os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if key:
        return key
    key_file = _os.path.expanduser("~/.abusech_auth_key")
    if _os.path.isfile(key_file):
        with open(key_file) as f:
            return f.read().strip()
    return ""

ABUSECH_AUTH_KEY: str = _load_auth_key()

IOC_CACHE_TTL_H = 6

# ———————————————————————————————————————————————————————————————————————————————
# Data Classes
# ———————————————————————————————————————————————————————————————————————————————

@dataclass
class IOC:
    value:      str
    ioc_type:   str        # ip | domain | url | hash
    source:     str
    family:     str  = "unknown"
    first_seen: str  = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    severity:   str  = "MEDIUM"

@dataclass
class Alert:
    ioc:             str
    ioc_type:        str
    matched_family:  str
    severity:        str
    source_feed:     str
    log_context:     str
    timestamp:       str   = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    ttps:            list  = field(default_factory=list)
    aliases:         list  = field(default_factory=list)
    victim_count_30d: int  = 0
    last_activity:   Optional[str] = None
    playbook:        str   = ""
    playbook_steps:  list  = field(default_factory=list)
    mitre_group_id:  Optional[str] = None
    false_positive:  bool  = False

# ———————————————————————————————————————————————————————————————————————————————
# IOC Collector
# ———————————————————————————————————————————————————————————————————————————————

class IOCCollector:
    """Downloads and normalises IOCs from threat intelligence feeds with caching."""

    def __init__(self, debug: bool = False):
        self.debug = debug
        self.iocs: dict[str, IOC] = {}

    def _cache_valid(self) -> bool:
        if not IOC_CACHE.exists():
            return False
        age_h = (time.time() - IOC_CACHE.stat().st_mtime) / 3600
        log.debug(f"[IOCCollector] Cache age: {age_h:.1f}h (TTL={IOC_CACHE_TTL_H}h)")
        return age_h < IOC_CACHE_TTL_H

    def _save_cache(self) -> None:
        with open(IOC_CACHE, "w") as f:
            json.dump({k: asdict(v) for k, v in self.iocs.items()}, f, indent=2)
        log.debug(f"[IOCCollector] Cached {len(self.iocs)} IOCs -> {IOC_CACHE.name}")

    def _load_cache(self) -> None:
        with open(IOC_CACHE) as f:
            raw = json.load(f)
        self.iocs = {k: IOC(**v) for k, v in raw.items()}
        log.info(f"[IOCCollector] Loaded {len(self.iocs):,} IOCs from cache")

    def _fetch(self, url: str, timeout: int = 20, auth_key: str = "") -> Optional[str]:
        """HTTP GET with exponential backoff retry and system proxy support.

        Retry strategy (exponential backoff with ±20% jitter):
          Attempt 1 — immediate
          Attempt 2 — wait  2s  (1.6 – 2.4s)
          Attempt 3 — wait  4s  (3.2 – 4.8s)
          Attempt 4 — wait  8s  (6.4 – 9.6s)
          Attempt 5 — wait 16s  (12.8 – 19.2s)
        Worst-case total wait before giving up: ~30s per URL.

        Permanent errors (resource genuinely absent or forbidden) fail immediately.
        getaddrinfo failures and HTTP 400 are treated as transient and retried —
        both occur on flaky networks and rate-limited Abuse.ch endpoints.
        """
        MAX_ATTEMPTS  = 5
        BASE_DELAY    = 2.0
        JITTER_FACTOR = 0.20

        PERMANENT_HTTP_CODES = {401, 403, 404, 410}
        PERMANENT_SSL_MARKER = "certificate verify failed"

        headers = {"User-Agent": "RansomwareTI/2.0"}
        if auth_key:
            headers["Auth-Key"] = auth_key

        proxies = getproxies()
        opener  = build_opener(ProxyHandler(proxies)) if proxies else build_opener()

        last_error = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                req = Request(url, headers=headers)
                log.debug(f"[IOCCollector] GET (attempt {attempt}/{MAX_ATTEMPTS}) {url}")
                with opener.open(req, timeout=timeout) as resp:
                    data = resp.read().decode("utf-8", errors="ignore")
                log.debug(f"[IOCCollector] Received {len(data):,} bytes")
                return data

            except HTTPError as e:
                if e.code in PERMANENT_HTTP_CODES:
                    log.warning(f"[IOCCollector] Permanent HTTP {e.code} from {url} — not retrying")
                    return None
                last_error = e
                log.warning(f"[IOCCollector] HTTP {e.code} (attempt {attempt}/{MAX_ATTEMPTS}) {url}")

            except URLError as e:
                last_error = e
                reason = str(e).lower()
                if PERMANENT_SSL_MARKER in reason:
                    log.warning(f"[IOCCollector] SSL certificate error {url} — not retrying")
                    return None
                log.warning(f"[IOCCollector] Fetch failed (attempt {attempt}/{MAX_ATTEMPTS}) {url}: {e}")

            except Exception as e:
                last_error = e
                log.warning(f"[IOCCollector] Unexpected error (attempt {attempt}/{MAX_ATTEMPTS}) {url}: {e}")

            if attempt < MAX_ATTEMPTS:
                delay  = BASE_DELAY * (2 ** (attempt - 1))
                jitter = delay * JITTER_FACTOR * (2 * random.random() - 1)
                wait   = round(delay + jitter, 2)
                log.info(f"[IOCCollector] Retrying in {wait}s... (attempt {attempt + 1}/{MAX_ATTEMPTS})")
                time.sleep(wait)

        log.warning(f"[IOCCollector] All {MAX_ATTEMPTS} attempts failed for {url}: {last_error}")
        return None

    def _parse_feed(self, content: str, feed_name: str, feed_meta: dict) -> int:
        count = 0
        ioc_type = feed_meta["type"]
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            value = line.split()[0]
            if not value:
                continue
            key = f"{ioc_type}:{value.lower()}"
            if key not in self.iocs:
                self.iocs[key] = IOC(
                    value=value,
                    ioc_type=ioc_type,
                    source=feed_name,
                    family=feed_meta["family"],
                    severity="HIGH"
                )
                count += 1
        log.debug(f"[IOCCollector] {feed_name}: parsed {count} new IOCs")
        return count

    def collect(self, force_refresh: bool = False, offline: bool = False) -> None:
        """Collect IOCs from threat feeds.

        force_refresh=True  -- always re-download, ignore cache age.
        offline=True        -- never touch the network; use cache even if stale,
                               or warn and continue empty if no cache exists.
                               Use this when update_mode="skip" is selected.
        """
        # Offline mode: skip all network activity entirely
        if offline:
            if IOC_CACHE.exists():
                log.info("[IOCCollector] Offline mode -- loading IOC cache (may be stale)")
                self._load_cache()
            else:
                log.warning(
                    "[IOCCollector] Offline mode -- no IOC cache found. "
                    "Run without offline mode at least once to build a cache."
                )
            return

        # Fresh cache: no download needed
        if not force_refresh and self._cache_valid():
            log.info("[IOCCollector] Using cached IOC database")
            self._load_cache()
            return

        # Network download
        if not ABUSECH_AUTH_KEY:
            log.warning(
                "[IOCCollector] No abuse.ch Auth-Key found -- feeds requiring auth will be skipped.\n"
                "  Get a free key at: https://auth.abuse.ch/\n"
                "  Then set it via:   export ABUSECH_AUTH_KEY=\"your-key-here\"\n"
                "  Or save to:        echo \"your-key\" > ~/.abusech_auth_key\n"
                "  Until then only Feodo Tracker (no-auth) will be collected."
            )
        else:
            log.info("[IOCCollector] abuse.ch Auth-Key loaded -- all feeds enabled")

        log.info("[IOCCollector] Downloading threat intelligence feeds...")
        total = 0
        for feed_name, meta in THREAT_FEEDS.items():
            requires_auth = meta.get("requires_auth", False)
            if requires_auth and not ABUSECH_AUTH_KEY:
                log.warning(f"  Skipping {meta['description']} -- Auth-Key required (see above)")
                continue
            log.info(f"  Fetching {meta['description']}")
            auth_key = ABUSECH_AUTH_KEY if requires_auth else ""
            fetched = self._fetch(meta["url"], auth_key=auth_key)
            if fetched:
                n = self._parse_feed(fetched, feed_name, meta)
                log.info(f"    -> {n:,} IOCs loaded")
                total += n
            else:
                log.warning(f"    -> FAILED -- skipping {feed_name}")
        log.info(f"[IOCCollector] Total IOCs collected: {total:,}")

        if total > 0:
            self._save_cache()
        elif IOC_CACHE.exists():
            log.warning("[IOCCollector] All feeds failed -- falling back to cache")
            self._load_cache()
        else:
            log.warning("[IOCCollector] No IOCs available -- check network connectivity")

    def add_manual(self, value: str, ioc_type: str, family: str = "manual", severity: str = "HIGH") -> None:
        key = f"{ioc_type}:{value.lower()}"
        self.iocs[key] = IOC(value=value, ioc_type=ioc_type, source="manual",
                             family=family, severity=severity)
        log.debug(f"[IOCCollector] Manual IOC added: {ioc_type}:{value}")

# ———————————————————————————————————————————————————————————————————————————————
# Detection Engine
#    - Builds O(1) set-based lookup indices from the IOC database.

_RE_IP = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
_RE_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:com|net|org|io|co|ru|cn|tk|top|xyz|onion|bit|info|biz)\b',
    re.IGNORECASE
)
_RE_HASH = re.compile(r'\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b')
_RE_URL  = re.compile(r'https?://[^\s\'"<>]+')
_RE_URL_DOMAIN = re.compile(r'https?://([^/\s?#]+)')  # pre-compiled, used inside URL loop

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

# Pre-computed integer ranges for fast private-IP checking (no ipaddress object overhead)
_PRIVATE_RANGES: list[tuple[int, int]] = [
    (0x0A000000, 0x0AFFFFFF),  # 10.0.0.0/8
    (0xAC100000, 0xAC1FFFFF),  # 172.16.0.0/12
    (0xC0A80000, 0xC0A8FFFF),  # 192.168.0.0/16
    (0x7F000000, 0x7FFFFFFF),  # 127.0.0.0/8
    (0xA9FE0000, 0xA9FEFFFF),  # 169.254.0.0/16
]

def _ip_to_int(ip_str: str) -> int:
    """Convert dotted-decimal IP to integer. Returns -1 on parse failure."""
    try:
        parts = ip_str.split('.')
        if len(parts) != 4:
            return -1
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except (ValueError, AttributeError):
        return -1

_private_ip_cache: dict[str, bool] = {}

def _is_private_ip_fast(ip_str: str) -> bool:
    """Fast private-IP check using integer arithmetic with per-session cache."""
    cached = _private_ip_cache.get(ip_str)
    if cached is not None:
        return cached
    n = _ip_to_int(ip_str)
    if n < 0:
        _private_ip_cache[ip_str] = True
        return True
    result = any(lo <= n <= hi for lo, hi in _PRIVATE_RANGES)
    _private_ip_cache[ip_str] = result
    return result
def _normalize_path(raw: str) -> Path:
    """
    Normalize a user-supplied file path so common copy/paste artifacts
    (especially from Windows) don't cause false 'file not found' errors.

    Handles:
      - Surrounding straight or curly quotes left over from clipboard copies
        (e.g. Windows Explorer's "Copy as path" wraps paths in double quotes)
      - Leading/trailing whitespace
      - '~' home-directory expansion
      - Relative paths resolved against the current working directory
    """
    cleaned = raw.strip().strip('"').strip("'").strip("\u201c\u201d").strip()
    return Path(cleaned).expanduser().resolve()


_BENIGN_DOMAINS = {
    "localhost", "example.com", "example.org", "test.com",
    "microsoft.com", "windows.com", "windowsupdate.com",
    "google.com", "googleapis.com", "gstatic.com",
    "amazon.com", "amazonaws.com", "cloudfront.net",
    "apple.com", "icloud.com", "akamai.net", "akamaiedge.net"
}


class DetectionEngine:
    """
    Builds O(1) set-based lookup indices from the IOC database.
    Extracts candidate IOCs from log text and checks them against the index.
    All allowlist checks are applied before any IOC enters the pipeline.
    """

    def __init__(self, collector: IOCCollector, allowlist: AllowlistManager, debug: bool = False):
        self.collector = collector
        self.allowlist = allowlist
        self.debug     = debug
        self.indices:    dict[str, set]  = {"ip": set(), "domain": set(), "url": set(), "hash": set()}
        self.ioc_lookup: dict[str, IOC]  = {}
        self._allowlist_cache: dict[tuple, bool] = {}  # (value, type) -> bool
        self._build_indices()

    def _build_indices(self) -> None:
        for key, ioc in self.collector.iocs.items():
            val = ioc.value.lower()
            self.indices[ioc.ioc_type].add(val)
            self.ioc_lookup[f"{ioc.ioc_type}:{val}"] = ioc
        sizes = {k: f"{len(v):,}" for k, v in self.indices.items()}
        log.info(f"[DetectionEngine] Indices built: {sizes}")

    def _is_private_ip(self, ip_str: str) -> bool:
        return _is_private_ip_fast(ip_str)

    def _is_benign_domain(self, domain: str) -> bool:
        result = domain.lower() in _BENIGN_DOMAINS
        if result:
            log.debug(f"[DetectionEngine] Benign domain filtered: {domain}")
        return result

    def _allowlisted(self, value: str, ioc_type: str) -> bool:
        """Allowlist check with per-scan cache to avoid redundant dict lookups."""
        key = (value, ioc_type)
        cached = self._allowlist_cache.get(key)
        if cached is not None:
            return cached
        result = self.allowlist.is_allowlisted(value, ioc_type)
        self._allowlist_cache[key] = result
        return result

    def extract_candidates(self, text: str) -> dict[str, list]:
        """
        Extract all candidate IOCs from a text block.
        Applies benign/private/allowlist filters before returning.
        Uses sets internally for O(1) deduplication.
        """
        seen_domains: set[str] = set()
        candidates: dict[str, list] = {"ip": [], "domain": [], "hash": [], "url": []}

        # IPs
        for ip in _RE_IP.findall(text):
            if not _is_private_ip_fast(ip) and not self._allowlisted(ip, "ip"):
                candidates["ip"].append(ip)

        # URLs — also extract domain from each URL
        for url in _RE_URL.findall(text):
            if not self._allowlisted(url, "url"):
                candidates["url"].append(url)
            dm_match = _RE_URL_DOMAIN.match(url)
            if dm_match:
                domain = dm_match.group(1).lower()
                if domain not in seen_domains and not self._is_benign_domain(domain) \
                        and not self._allowlisted(domain, "domain"):
                    seen_domains.add(domain)
                    candidates["domain"].append(domain)

        # Standalone domains
        for domain in _RE_DOMAIN.findall(text):
            domain = domain.lower()
            if domain not in seen_domains and not self._is_benign_domain(domain) \
                    and not self._allowlisted(domain, "domain"):
                seen_domains.add(domain)
                candidates["domain"].append(domain)

        # Hashes
        for h in _RE_HASH.findall(text):
            h = h.lower()
            if not self._allowlisted(h, "hash"):
                candidates["hash"].append(h)

        log.debug(
            f"[DetectionEngine] Extracted candidates: "
            f"ip={len(candidates['ip'])} domain={len(candidates['domain'])} "
            f"hash={len(candidates['hash'])} url={len(candidates['url'])}"
        )
        return candidates

    def check_ioc(self, value: str, ioc_type: str) -> Optional[IOC]:
        """O(1) lookup. Returns IOC object if matched, None otherwise."""
        val = value.lower()
        if val in self.indices.get(ioc_type, set()):
            ioc = self.ioc_lookup.get(f"{ioc_type}:{val}")
            log.debug(f"[DetectionEngine] MATCH {ioc_type}:{value} (source={ioc.source if ioc else '?'})")
            return ioc
        log.debug(f"[DetectionEngine] MISS  {ioc_type}:{value}")
        return None

    def scan_log_file(self, filepath: str) -> list[tuple]:
        """
        Scan a log file line by line.
        Returns list of (ioc_value, ioc_type, line_context, ioc_obj).
        """
        results = []
        path = _normalize_path(filepath)
        if not path.exists():
            log.error(
                f"[DetectionEngine] Log file not found.\n"
                f"    Raw input      : {filepath!r}\n"
                f"    Resolved path  : {path}\n"
                f"    Working dir    : {Path.cwd()}\n"
                f"    Hint: on Windows, 'Copy as path' wraps the path in quotes "
                f"(e.g. \"C:\\...\\file.log\") -- if pasted directly those quote "
                f"characters can end up as part of the argument. This tool strips "
                f"surrounding quotes automatically, but double-check the resolved "
                f"path above matches what you expect (drive letter, slashes, "
                f"extension -- Windows hides known extensions by default)."
            )
            return results

        log.info(f"[DetectionEngine] Scanning: {path.name}")
        lines_scanned = 0
        check_ioc = self.check_ioc  # local reference avoids repeated attribute lookup
        try:
            with open(path, encoding="utf-8", errors="ignore", buffering=1 << 20) as f:
                for lineno, line in enumerate(f, 1):
                    if not line or line[0] == '\n':  # skip blank lines fast
                        continue
                    lines_scanned += 1
                    candidates = self.extract_candidates(line)
                    for ioc_type, vals in candidates.items():
                        for val in vals:
                            match = check_ioc(val, ioc_type)
                            if match:
                                context = f"Line {lineno}: {line.strip()[:140]}"
                                results.append((val, ioc_type, context, match))
        except Exception as e:
            log.error(f"[DetectionEngine] Error reading {filepath}: {e}")

        log.info(f"[DetectionEngine] {path.name}: {lines_scanned:,} lines scanned, "
                 f"{len(results)} IOC match(es)")
        return results

    def check_single(self, value: str, ioc_type: str) -> Optional[IOC]:
        """Check a single IOC with allowlist pre-filter (for manual checks)."""
        if self.allowlist.is_allowlisted(value, ioc_type):
            log.info(f"[DetectionEngine] {value} is allowlisted -- skipping")
            return None
        return self.check_ioc(value, ioc_type)

# ——————————————————————————————————————————————————————————————————————————————
# Alert Manager
# ——————————————————————————————————————————————————————————————————————————————

class AlertManager:
    """
    Correlates IOC matches with the knowledge base.
    Assigns severity, TTPs, aliases, playbooks, and victim intelligence.
    Deduplicates within a configurable time window.
    """

    SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    DEDUP_WINDOW_S = 300  # 5 minutes

    def __init__(self, kb: KnowledgeBaseManager, debug: bool = False):
        self.kb     = kb
        self.debug  = debug
        self.alerts: list[Alert] = []
        self._dedup_ts: dict[str, float] = {}

    def _is_duplicate(self, ioc: str, ioc_type: str) -> bool:
        key = f"{ioc_type}:{ioc}"
        now = time.time()
        last = self._dedup_ts.get(key, 0)
        if now - last < self.DEDUP_WINDOW_S:
            log.debug(f"[AlertManager] Duplicate suppressed (window): {key}")
            return True
        self._dedup_ts[key] = now
        return False

    def _classify(self, ioc_obj: IOC) -> tuple[str, dict]:
        """
        Match IOC to the best-fit ransomware family using feed family field
        and iocs_patterns from the KB. Falls back to Generic.
        """
        family_hint = ioc_obj.family.lower()
        for name, data in self.kb.all_families().items():
            if name == "Generic":
                continue
            for pattern in data.get("iocs_patterns", []):
                if pattern and pattern in family_hint:
                    log.debug(f"[AlertManager] Classified as {name} via pattern '{pattern}'")
                    return name, data
        log.debug(f"[AlertManager] No family match for hint='{family_hint}' -- using Generic")
        return "Generic", self.kb.get_family("Generic") or {}

    def process_match(
        self,
        ioc_value: str,
        ioc_type: str,
        context: str,
        ioc_obj: IOC
    ) -> Optional[Alert]:
        if self._is_duplicate(ioc_value, ioc_type):
            return None

        family_name, family_data = self._classify(ioc_obj)
        playbook_key   = family_data.get("playbook", "generic_ransomware_response")
        playbook_steps = self.kb.get_playbook(playbook_key)

        alert = Alert(
            ioc              = ioc_value,
            ioc_type         = ioc_type,
            matched_family   = family_name,
            severity         = family_data.get("severity", "MEDIUM"),
            source_feed      = ioc_obj.source,
            log_context      = context,
            ttps             = family_data.get("ttps", []),
            aliases          = family_data.get("aliases", []),
            victim_count_30d = family_data.get("victim_count_30d", 0),
            last_activity    = family_data.get("last_activity"),
            playbook         = playbook_key,
            playbook_steps   = playbook_steps,
            mitre_group_id   = family_data.get("mitre_group_id")
        )
        self.alerts.append(alert)
        log.debug(f"[AlertManager] Alert created: [{alert.severity}] {ioc_type}:{ioc_value} -> {family_name}")
        return alert

    def get_sorted(self) -> list[Alert]:
        return sorted(self.alerts, key=lambda a: self.SEVERITY_ORDER.get(a.severity, 99))

    def stats(self) -> dict:
        s = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "total": len(self.alerts)}
        for a in self.alerts:
            s[a.severity] = s.get(a.severity, 0) + 1
        return s

# ———————————————————————————————————————————————————————————————————————————————
# Report Generator
# ———————————————————————————————————————————————————————————————————————————————

class ReportGenerator:
    """Produces HTML dashboard, CSV, and plain-text executive summary."""

    SEV_COLORS = {
        "CRITICAL": "#c0392b", "HIGH": "#e67e22",
        "MEDIUM": "#f1c40f",   "LOW":  "#27ae60"
    }

    def __init__(self, alerts: list[Alert], stats: dict, kb_summary: dict):
        self.alerts     = alerts
        self.stats      = stats
        self.kb_summary = kb_summary
        self.ts         = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    def _badge(self, sev: str) -> str:
        c = self.SEV_COLORS.get(sev, "#95a5a6")
        return (f'<span style="background:{c};color:white;padding:2px 8px;'
                f'border-radius:4px;font-weight:bold;font-size:0.8em">{sev}</span>')

    def generate_html(self) -> str:
        path = REPORTS_DIR / f"threat_report_{self.ts}.html"
        crit  = self.stats.get("CRITICAL", 0)
        high  = self.stats.get("HIGH", 0)
        med   = self.stats.get("MEDIUM", 0)
        total = self.stats.get("total", 0)

        rows = ""
        for a in self.alerts:
            ttps_html   = "<br>".join(a.ttps[:6])
            steps_html  = "".join(f"<li>{s}</li>" for s in a.playbook_steps[:4])
            aliases_str = ", ".join(a.aliases[:4]) or "--"
            mitre_link  = (f'<a href="https://attack.mitre.org/group/{a.mitre_group_id}" '
                           f'target="_blank" style="color:#64ffda">{a.mitre_group_id}</a>'
                           if a.mitre_group_id else "--")
            activity    = a.last_activity or "unknown"
            vc          = str(a.victim_count_30d) if a.victim_count_30d else "--"

            rows += f"""
            <tr>
                <td>{self._badge(a.severity)}</td>
                <td><code>{a.ioc}</code></td>
                <td style="text-transform:uppercase;font-size:0.8em;color:#aaa">{a.ioc_type}</td>
                <td><strong style="color:#e94560">{a.matched_family}</strong><br>
                    <span style="font-size:0.75em;color:#888">{aliases_str}</span></td>
                <td style="font-size:0.75em">{mitre_link}</td>
                <td style="font-size:0.8em;color:#ccc">{vc}</td>
                <td style="font-size:0.78em;color:#aaa">{activity}</td>
                <td style="font-size:0.75em;color:#bbb">{ttps_html}</td>
                <td style="font-size:0.8em;color:#888;max-width:160px;
                    overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
                    title="{a.log_context}">{a.source_feed}</td>
                <td><ul style="margin:0;padding-left:1em;font-size:0.75em;color:#ddd">{steps_html}</ul></td>
            </tr>"""

        kb_info = (
            f"KB: {self.kb_summary.get('total_families',0)} families "
            f"({self.kb_summary.get('enriched',0)} enriched) | "
            f"Source: {self.kb_summary.get('loaded_from','unknown')}"
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Ransomware TI Report -- {self.ts}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#e6edf3}}
  header{{background:linear-gradient(135deg,#161b22,#21262d);padding:28px 36px;
          border-bottom:3px solid #e94560}}
  header h1{{font-size:1.7em;color:#e94560;letter-spacing:1px}}
  header p{{color:#8b949e;margin-top:6px;font-size:0.85em}}
  .summary{{display:flex;gap:16px;padding:24px 36px;background:#161b22}}
  .card{{flex:1;background:#21262d;border-radius:8px;padding:18px;text-align:center;
         border-top:3px solid}}
  .card.critical{{border-color:#c0392b}}.card.high{{border-color:#e67e22}}
  .card.medium{{border-color:#f1c40f}}.card.total{{border-color:#3498db}}
  .card .num{{font-size:2.2em;font-weight:bold}}
  .card .label{{font-size:0.8em;color:#8b949e;margin-top:4px}}
  .kb-bar{{background:#161b22;padding:8px 36px;font-size:0.8em;color:#6e7681;
            border-bottom:1px solid #21262d}}
  .wrap{{padding:0 36px 40px}}
  h2{{color:#e94560;margin:26px 0 12px;font-size:1.1em;letter-spacing:1px}}
  table{{width:100%;border-collapse:collapse;font-size:0.85em;background:#161b22;
         border-radius:8px;overflow:hidden}}
  th{{background:#21262d;padding:10px 8px;text-align:left;color:#e94560;
      font-size:0.78em;text-transform:uppercase;letter-spacing:0.8px}}
  td{{padding:9px 8px;border-bottom:1px solid #21262d;vertical-align:top}}
  tr:hover td{{background:#21262d}}
  code{{background:#21262d;padding:2px 5px;border-radius:3px;
        font-family:monospace;color:#64ffda;font-size:0.95em}}
  .no-alerts{{text-align:center;padding:60px;color:#238636;font-size:1.1em}}
  footer{{text-align:center;padding:18px;color:#6e7681;font-size:0.78em;
          border-top:1px solid #21262d}}
</style>
</head>
<body>
<header>
  <h1> Ransomware Threat Intelligence Report</h1>
  <p>Generated: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")} &nbsp;|&nbsp; Standalone Analyst Tool v2</p>
</header>
<div class="summary">
  <div class="card critical"><div class="num" style="color:#c0392b">{crit}</div><div class="label">CRITICAL</div></div>
  <div class="card high"><div class="num" style="color:#e67e22">{high}</div><div class="label">HIGH</div></div>
  <div class="card medium"><div class="num" style="color:#f1c40f">{med}</div><div class="label">MEDIUM</div></div>
  <div class="card total"><div class="num" style="color:#3498db">{total}</div><div class="label">TOTAL ALERTS</div></div>
</div>
<div class="kb-bar"> 📦 {kb_info}</div>
<div class="wrap">
  <h2>⚠️ THREAT ALERTS</h2>
  {'<p class="no-alerts">✓ No threats detected in this scan</p>' if not self.alerts else f"""
  <table>
    <thead><tr>
      <th>Severity</th><th>Indicator</th><th>Type</th><th>Family / Aliases</th>
      <th>MITRE ID</th><th>Victims/30d</th><th>Last Activity</th>
      <th>TTPs</th><th>Feed</th><th>Response Steps</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>"""}
</div>
<footer>Ransomware TI Tool v2 &nbsp;|&nbsp; Report {self.ts} &nbsp;|&nbsp;
Intel from MITRE ATT&CK, ransomware.live, Abuse.ch feeds</footer>
</body></html>"""

        path.write_text(html, encoding="utf-8")
        log.info(f"[Report] HTML: {path}")
        return str(path)

    def generate_csv(self) -> str:
        path = REPORTS_DIR / f"threat_report_{self.ts}.csv"
        fields = [
            "timestamp", "severity", "ioc", "ioc_type", "matched_family",
            "aliases", "mitre_group_id", "victim_count_30d", "last_activity",
            "ttps", "playbook", "source_feed", "log_context"
        ]
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for a in self.alerts:
                w.writerow({
                    "timestamp":        a.timestamp,
                    "severity":         a.severity,
                    "ioc":              a.ioc,
                    "ioc_type":         a.ioc_type,
                    "matched_family":   a.matched_family,
                    "aliases":          " | ".join(a.aliases),
                    "mitre_group_id":   a.mitre_group_id or "",
                    "victim_count_30d": a.victim_count_30d,
                    "last_activity":    a.last_activity or "",
                    "ttps":             " | ".join(a.ttps),
                    "playbook":         a.playbook,
                    "source_feed":      a.source_feed,
                    "log_context":      a.log_context
                })
        log.info(f"[Report] CSV: {path}")
        return str(path)

    def generate_executive_summary(self) -> str:
        path = REPORTS_DIR / f"executive_summary_{self.ts}.txt"
        lines = [
            "=" * 72,
            "RANSOMWARE THREAT INTELLIGENCE -- EXECUTIVE SUMMARY",
            f"Generated : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"KB Source : {self.kb_summary.get('loaded_from', 'unknown')}",
            f"Families  : {self.kb_summary.get('total_families',0)} total, "
            f"{self.kb_summary.get('enriched',0)} enriched from live feeds",
            "=" * 72, "",
            "SCAN RESULTS",
            "—" * 40,
            f"  Total Alerts  : {self.stats.get('total', 0)}",
            f"  Critical       : {self.stats.get('CRITICAL', 0)}",
            f"  High           : {self.stats.get('HIGH', 0)}",
            f"  Medium         : {self.stats.get('MEDIUM', 0)}",
            ""
        ]

        if not self.alerts:
            lines += ["  No threats detected in this scan.", ""]
        else:
            lines += ["FAMILY BREAKDOWN", "—" * 40]
            counts: dict[str, int] = {}
            for a in self.alerts:
                counts[a.matched_family] = counts.get(a.matched_family, 0) + 1
            for fam, n in sorted(counts.items(), key=lambda x: -x[1]):
                fam_data = {"victim_count_30d": 0}
                if a.matched_family == fam:
                    fam_data = a.__dict__
                vc = fam_data.get("victim_count_30d", 0)
                vc_str = f" | {vc} victims/30d" if vc else ""
                lines.append(f"  {fam:<24} {n} indicator(s){vc_str}")
            lines.append("")

            lines += ["PRIORITY ACTIONS", "—" * 40]
            crits = [a for a in self.alerts if a.severity == "CRITICAL"]
            if crits:
                lines.append("  CRITICAL Immediate action required:")
                for a in crits[:4]:
                    lines.append(f"  • [{a.matched_family}] {a.ioc} ({a.ioc_type})")
                    if a.playbook_steps:
                        lines.append(f"    → {a.playbook_steps[0]}")
                lines.append("")

            lines += ["RESPONSE GUIDANCE BY FAMILY", "—" * 40]
            shown: set = set()
            for a in self.alerts:
                if a.matched_family not in shown and a.playbook_steps:
                    lines.append(f"  [{a.matched_family}]")
                    if a.aliases:
                        lines.append(f"    Also known as: {', '.join(a.aliases[:3])}")
                    if a.mitre_group_id:
                        lines.append(f"    MITRE Group: {a.mitre_group_id}")
                    for step in a.playbook_steps[:4]:
                        lines.append(f"    - {step}")
                    lines.append("")
                    shown.add(a.matched_family)
                    if len(shown) >= 4:
                        break

        lines += [
            "=" * 72,
            "Refer to the HTML report for full indicator details and TTPs.",
            "Use the CSV export for SIEM import or further analysis.",
            "=" * 72
        ]

        path.write_text("\n".join(lines), encoding="utf-8")
        log.info(f"[Report] Executive Summary: {path}")
        return str(path)

# ———————————————————————————————————————————————————————————————————————————————
# False Positive Feedback
# ———————————————————————————————————————————————————————————————————————————————   

def collect_fp_feedback(alerts: list[Alert], allowlist: AllowlistManager) -> None:
    """Interactive post-scan review. Marks false positives and writes to allowlist."""
    if not alerts:
        return

    print("\n" + "=" * 65)
    print("  FALSE POSITIVE REVIEW")
    print("=" * 65)
    print("  Review each detected IOC. Marking as false positive adds it")
    print("  to the global allowlist and excludes it from future scans.\n")

    analyst = input("  Your analyst ID (for audit log) [analyst]: ").strip() or "analyst"
    marked  = 0

    for i, alert in enumerate(alerts, 1):
        print(f"\n  [{i}/{len(alerts)}] {alert.severity:<9} {alert.ioc_type:<8} {alert.ioc}")
        print(f"           Family : {alert.matched_family}")
        print(f"           Source : {alert.source_feed}")
        print(f"           Context: {alert.log_context[:100]}")
        if alert.victim_count_30d:
            print(f"           âš  Note : {alert.victim_count_30d} victims in last 30 days")

        resp = input("  Mark as false positive? (y/N/q=quit review): ").strip().lower()
        if resp == "q":
            print("  Review exited early.")
            break
        if resp == "y":
            reason   = input("  Reason (optional): ").strip() or "analyst-reviewed"
            exp_input = input("  Expires (ISO date e.g. 2026-12-31, blank=permanent): ").strip()
            expires  = exp_input if exp_input else None
            allowlist.add(alert.ioc, alert.ioc_type,
                          reason=reason, analyst=analyst, expires_at=expires)
            alert.false_positive = True
            marked += 1

    print(f"\n  {'[+]' if marked else '[✓]'} {marked} indicator(s) added to allowlist.\n")

# ———————————————————————————————————————————————————————————————————————————————
# CLI Command Handlers
# ———————————————————————————————————————————————————————————————————————————————

def cmd_scan(args, kb: KnowledgeBaseManager, allowlist: AllowlistManager, debug: bool) -> None:
    print("\n" + "=" * 65)
    print("  RANSOMWARE THREAT INTELLIGENCE TOOL v2")
    print("=" * 65)

    # KB load — determine update_mode first so we can mirror it for IOC collection
    update_mode = "force" if args.refresh else ("prompt" if args.prompt_update else "auto")
    kb.load(update_mode=update_mode)
    kb_sum = kb.summary()
    print(f"\n  KB loaded from : {kb_sum['loaded_from']}")
    print(f"  Families       : {kb_sum['total_families']} total | {kb_sum['enriched']} enriched | {kb_sum['critical']} critical")

    # IOC Collection — mirror the KB's offline intent:
    # if the analyst chose skip/offline for the KB, don't attempt network for feeds either.
    offline_mode = (update_mode == "skip") or getattr(args, "_offline_override", False)
    collector = IOCCollector(debug=debug)
    collector.collect(force_refresh=args.refresh, offline=offline_mode)

    if args.ioc:
        for spec in args.ioc:
            parts = spec.split(":", 1)
            if len(parts) == 2:
                collector.add_manual(parts[1], parts[0])
            else:
                log.warning(f"Invalid --ioc format '{spec}' -- use type:value")

    # Detection
    engine  = DetectionEngine(collector, allowlist, debug=debug)
    manager = AlertManager(kb, debug=debug)
    results = []

    if args.log_file:
        for lf in args.log_file:
            results.extend(engine.scan_log_file(lf))

    if args.check_ioc:
        for spec in args.check_ioc:
            parts = spec.split(":", 1)
            if len(parts) == 2:
                ioc_type, ioc_val = parts
                match = engine.check_single(ioc_val, ioc_type)
                if match:
                    results.append((ioc_val, ioc_type, "manual-check", match))
                else:
                    print(f"  [OK] {ioc_val} -- not found in threat database")

    # Alerting
    for ioc_val, ioc_type, context, ioc_obj in results:
        manager.process_match(ioc_val, ioc_type, context, ioc_obj)

    sorted_alerts = manager.get_sorted()
    stats         = manager.stats()

    # Console summary
    print(f"\n{'—'*65}")
    print(f"  SCAN COMPLETE — {stats['total']} alert(s)")
    print(f"  Critical: {stats.get('CRITICAL',0)}  High: {stats.get('HIGH',0)}  Medium: {stats.get('MEDIUM',0)}")
    print(f"{'—'*65}")

    if sorted_alerts:
        print("\n  TOP ALERTS:")
        for a in sorted_alerts[:12]:
            vc_note = f" [{a.victim_count_30d} victims/30d]" if a.victim_count_30d else ""
            print(f"  [{a.severity:<8}] {a.ioc_type:<7} {a.ioc:<46} {a.matched_family}{vc_note}")

    # Reports
    reporter  = ReportGenerator(sorted_alerts, stats, kb_sum)
    html_path = reporter.generate_html()
    csv_path  = reporter.generate_csv()
    txt_path  = reporter.generate_executive_summary()

    print(f"\n  REPORTS GENERATED:")
    print(f"    HTML Dashboard   : {html_path}")
    print(f"    CSV Export       : {csv_path}")
    print(f"    Executive Summary: {txt_path}")

    # False positive review
    if sorted_alerts and not args.no_review:
        collect_fp_feedback(sorted_alerts, allowlist)


def cmd_kb(args, kb: KnowledgeBaseManager) -> None:
    action = args.kb_action

    if action == "update":
        mode = "force" if args.force else "prompt"
        kb.load(update_mode=mode)
        s = kb.summary()
        print(f"\n[KB] Update complete")
        print(f"     Families   : {s['total_families']} total | {s['enriched']} enriched")
        print(f"     Critical   : {s['critical']}")
        print(f"     Source     : {s['loaded_from']}")
        print(f"     Cache      : {s['cache_path']}")

    elif action == "show":
        kb.load(update_mode="skip")
        active_only = getattr(args, "active_only", False)
        kb.print_families(active_only=active_only)
        s = kb.summary()
        print(f"\n  Loaded from: {s['loaded_from']}")

    elif action == "status":
        cache_path = Path(DATA_DIR / "kb_cache.json")
        if cache_path.exists():
            import time as _t
            age_h = (_t.time() - cache_path.stat().st_mtime) / 3600
            print(f"\n[KB] Cache    : {cache_path}")
            print(f"     Age       : {age_h:.1f} hours (TTL={KB_TTL_H}h)")
            print(f"     Status    : {'FRESH' if age_h < KB_TTL_H else 'STALE — run kb update'}")
            with open(cache_path) as f:
                cached = json.load(f)
            print(f"     Generated : {cached.get('generated_at','unknown')}")
            print(f"     Families  : {cached.get('family_count','?')}")
        else:
            print("\n[KB] No cache found — run: python ransomware_ti.py kb update")

        mitre_cache_path = Path(DATA_DIR / "mitre_cache.json")
        if mitre_cache_path.exists():
            import time as _t
            m_age_h = (_t.time() - mitre_cache_path.stat().st_mtime) / 3600
            m_ttl_h = 24 * 7
            print(f"\n[KB] MITRE cache : {mitre_cache_path}")
            print(f"     Age          : {m_age_h:.1f} hours (TTL={m_ttl_h}h)")
            print(f"     Status       : {'FRESH' if m_age_h < m_ttl_h else 'STALE — will refresh next update'}")

        lock_path = Path(DATA_DIR / ".kb_refresh.lock")
        if lock_path.exists():
            import time as _t
            lock_age_min = (_t.time() - lock_path.stat().st_mtime) / 60
            print(f"\n[KB] Background refresh in progress (started {lock_age_min:.1f}m ago)")


def cmd_allowlist(args, allowlist: AllowlistManager) -> None:
    action = args.allowlist_action

    if action == "list":
        data  = allowlist.list_all()
        total = allowlist.total_count()
        print(f"\n  ALLOWLIST ({total} entries)")
        print("  " + "=" * 80)
        for ioc_type, entries in data.items():
            if entries:
                print(f"\n  {ioc_type.upper()}:")
                for ioc, meta in entries.items():
                    exp = meta.get("expires_at") or "permanent"
                    print(f"    {ioc:<48} {meta['analyst']:<16} {exp}")

    elif action == "add":
        if not args.ioc_value or not args.ioc_type:
            print("Error: --ioc-value and --ioc-type are required")
            return
        allowlist.add(args.ioc_value, args.ioc_type,
                      reason=args.reason or "manual-add",
                      analyst=args.analyst or "cli",
                      expires_at=getattr(args, "expires_at", None))

    elif action == "remove":
        if not args.ioc_value or not args.ioc_type:
            print("Error: --ioc-value and --ioc-type are required")
            return
        allowlist.remove(args.ioc_value, args.ioc_type,
                         analyst=args.analyst or "cli")

    elif action == "audit":
        n = getattr(args, "last_n", None) or 20
        print(f"\n  ALLOWLIST AUDIT LOG (last {n} entries)")
        allowlist.show_audit_log(last_n=n)


# ———————————————————————————————————————————————————————————————————————————————
# KB_TTL_H import for cmd_kb
# ———————————————————————————————————————————————————————————————————————————————
from knowledge_base import KB_TTL_H  # noqa: E402

# ———————————————————————————————————————————————————————————————————————————————
# Entry Point
# ———————————————————————————————————————————————————————————————————————————————


def _prompt_auth_key_setup() -> None:
    """
    If no abuse.ch Auth-Key is detected at startup, offer to collect and
    save it right inside the tool — no terminal exports needed.
    The key is written to ~/.abusech_auth_key and reloaded into the
    global ABUSECH_AUTH_KEY so the current session benefits immediately.
    """
    global ABUSECH_AUTH_KEY

    if ABUSECH_AUTH_KEY:
        return  # already set, nothing to do

    print("\n" + "=" * 65)
    print("  ABUSE.CH AUTH-KEY NOT DETECTED")
    print("=" * 65)
    print("  URLhaus, MalwareBazaar and the Ransomware IP feed all")
    print("  require a free Auth-Key (mandatory since June 2025).")
    print("  Without it only Feodo Tracker will be collected.")
    print()
    print("  To get your free key:")
    print("  1. Go to  https://auth.abuse.ch/")
    print("  2. Sign in with GitHub, Google or LinkedIn")
    print("  3. Generate an Auth-Key from your profile page")
    print("=" * 65)

    choice = input("  Enter your Auth-Key now, or press Enter to skip: ").strip()

    if not choice:
        print("  [!] Continuing without Auth-Key — only Feodo Tracker will be collected.")
        return

    # Save to ~/.abusech_auth_key so it loads automatically next time
    key_file = _os.path.expanduser("~/.abusech_auth_key")
    try:
        with open(key_file, "w") as f:
            f.write(choice)
        print(f"  [+] Auth-Key saved to {key_file} — will load automatically from now on.")
    except OSError as e:
        print(f"  [!] Could not save key to file ({e}) — active for this session only.")

    # Reload into the global so the current session uses it immediately
    ABUSECH_AUTH_KEY = choice
    print("  [+] Auth-Key loaded — all feeds enabled for this session.")


def show_main_menu(kb: KnowledgeBaseManager, allowlist: AllowlistManager, debug: bool) -> None:
    """Interactive numbered menu shown when the tool is run with no arguments."""
    _prompt_auth_key_setup()
    while True:
        print("\n" + "=" * 65)
        print("  RANSOMWARE THREAT INTELLIGENCE TOOL v2")
        print("  Standalone Analyst Edition")
        print("=" * 65)
        print("  [1]  Scan a log file")
        print("  [2]  Check a specific IOC")
        print("  [3]  Update knowledge base")
        print("  [4]  Show ransomware families (KB)")
        print("  [5]  Manage allowlist")
        print("  [6]  Exit")
        print("=" * 65)

        choice = input("  Select an option [1-6]: ").strip()

        # Option 1: Scan log file
        if choice == "1":
            log_input = input("\n  Enter log file path(s) separated by spaces:\n  > ").strip()
            if not log_input:
                print("  [!] No file path entered.")
                input("  Press Enter to return to the main menu.")
                continue
            log_files = log_input.split()

            print("\n  Feed and KB refresh options:")
            print("  [1]  Auto   - use cache if fresh, else refresh")
            print("  [2]  Force  - always fetch latest feeds and KB")
            print("  [3]  Skip   - use cached data only (offline / fastest)")
            refresh_choice = input("  Select [1/2/3, default=1]: ").strip()

            args = argparse.Namespace(
                log_file      = log_files,
                check_ioc     = None,
                ioc           = None,
                refresh       = refresh_choice == "2",   # force = refresh
                prompt_update = False,
                no_review     = False,
            )
            if refresh_choice == "3":
                kb.load(update_mode="skip")
                # mirror: tell cmd_scan to use offline mode for IOC feeds too
                args.refresh       = False
                args.prompt_update = False
                # inject offline flag so cmd_scan knows not to hit the network
                args._offline_override = True
            elif refresh_choice == "2":
                kb.load(update_mode="force")
                args._offline_override = False
            else:
                kb.load(update_mode="auto")
                args._offline_override = False
            cmd_scan(args, kb, allowlist, debug=debug)
            input("\n  Press Enter to return to the main menu.")

        # Option 2: Check a specific IOC
        elif choice == "2":
            print("\n  Enter IOC to check - format: type:value")
            print("  Examples:  ip:185.220.101.45   domain:evil-c2.ru   hash:44d88612...")
            ioc_input = input("  > ").strip()
            if not ioc_input:
                print("  [!] No IOC entered.")
                input("  Press Enter to return to the main menu.")
                continue

            args = argparse.Namespace(
                log_file      = None,
                check_ioc     = [ioc_input],
                ioc           = None,
                refresh       = False,
                prompt_update = False,
                no_review     = True,
            )
            kb.load(update_mode="auto")
            cmd_scan(args, kb, allowlist, debug=debug)
            input("\n  Press Enter to return to the main menu.")

        # Option 3: Update knowledge base
        elif choice == "3":
            print("\n  Knowledge base update options:")
            print("  [1]  Auto   - refresh only if cache is stale")
            print("  [2]  Force  - always fetch latest from MITRE + ransomware.live")
            print("  [3]  Skip   - use cached/static data (offline / fastest)")
            kb_choice = input("  Select [1/2/3, default=1]: ").strip()
            mode_map  = {"1": "auto", "2": "force", "3": "skip"}
            mode      = mode_map.get(kb_choice, "auto")
            kb.load(update_mode=mode)
            s = kb.summary()
            print(f"\n  [KB] Update complete")
            print(f"       Families : {s['total_families']} total | {s['enriched']} enriched")
            print(f"       Critical : {s['critical']}")
            print(f"       Source   : {s['loaded_from']}")
            input("\n  Press Enter to return to the main menu.")

        # Option 4: Show ransomware families
        elif choice == "4":
            kb.load(update_mode="skip")
            active_input = input("\n  Show active families only? (y/N): ").strip().lower()
            kb.print_families(active_only=(active_input == "y"))
            s = kb.summary()
            print(f"\n  Loaded from: {s['loaded_from']}")
            input("\n  Press Enter to return to the main menu.")

        # Option 5: Manage allowlist
        elif choice == "5":
            while True:
                print("\n  --- ALLOWLIST MANAGEMENT ---")
                print("  [1]  List all allowlisted entries")
                print("  [2]  Add an IOC to the allowlist")
                print("  [3]  Remove an IOC from the allowlist")
                print("  [4]  View audit log")
                print("  [5]  Back to main menu")
                print("  ----------------------------")
                al_choice = input("  Select [1-5]: ").strip()

                if al_choice == "1":
                    data  = allowlist.list_all()
                    total = allowlist.total_count()
                    print(f"\n  ALLOWLIST ({total} entries)")
                    print("  " + "=" * 80)
                    for ioc_type, entries in data.items():
                        if entries:
                            print(f"\n  {ioc_type.upper()}:")
                            for ioc, meta in entries.items():
                                exp = meta.get("expires_at") or "permanent"
                                print(f"    {ioc:<48} {meta['analyst']:<16} {exp}")
                    input("\n  Press Enter to continue.")

                elif al_choice == "2":
                    ioc_val  = input("  IOC value               : ").strip()
                    ioc_type = input("  IOC type (ip/domain/url/hash): ").strip().lower()
                    reason   = input("  Reason                  : ").strip() or "manual-add"
                    analyst  = input("  Analyst ID              : ").strip() or "analyst"
                    expires  = input("  Expires (YYYY-MM-DD, blank=permanent): ").strip() or None
                    if ioc_val and ioc_type:
                        allowlist.add(ioc_val, ioc_type, reason=reason,
                                      analyst=analyst, expires_at=expires)
                    else:
                        print("  [!] IOC value and type are required.")
                    input("\n  Press Enter to continue.")

                elif al_choice == "3":
                    ioc_val  = input("  IOC value to remove     : ").strip()
                    ioc_type = input("  IOC type (ip/domain/url/hash): ").strip().lower()
                    analyst  = input("  Analyst ID              : ").strip() or "analyst"
                    if ioc_val and ioc_type:
                        allowlist.remove(ioc_val, ioc_type, analyst=analyst)
                    else:
                        print("  [!] IOC value and type are required.")
                    input("\n  Press Enter to continue.")

                elif al_choice == "4":
                    n_input = input("  How many recent entries to show? [default=20]: ").strip()
                    n = int(n_input) if n_input.isdigit() else 20
                    allowlist.show_audit_log(last_n=n)
                    input("\n  Press Enter to continue.")

                elif al_choice == "5":
                    break
                else:
                    print("  [!] Invalid option.")

        # Option 6: Exit
        elif choice == "6":
            print("\n  Goodbye.\n")
            break

        else:
            print("  [!] Invalid option - please enter a number from 1 to 6.")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ransomware_ti",
        description="Ransomware Threat Intelligence Tool v2 -- Standalone Analyst Edition",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Scan a log file (prompt for KB update at startup):
    python ransomware_ti.py scan -l firewall.log --prompt-update

  Force-refresh feeds and KB, then scan:
    python ransomware_ti.py scan -l fw.log auth.log --refresh

  Check a single IOC:
    python ransomware_ti.py scan --check-ioc ip:185.220.101.45

  Run in debug mode (verbose internal logging):
    python ransomware_ti.py --debug scan -l firewall.log

  Update knowledge base (interactive):
    python ransomware_ti.py kb update

  Force-refresh knowledge base:
    python ransomware_ti.py kb update --force

  Show all known ransomware families:
    python ransomware_ti.py kb show

  Check KB cache status:
    python ransomware_ti.py kb status

  Manage allowlist:
    python ransomware_ti.py allowlist list
    python ransomware_ti.py allowlist add --ioc-type ip --ioc-value 203.0.113.5 --reason "corporate proxy" --analyst jsmith
    python ransomware_ti.py allowlist remove --ioc-type ip --ioc-value 203.0.113.5
    python ransomware_ti.py allowlist audit --last-n 50
        """
    )

    # Global flags (before subcommand)
    parser.add_argument(
        "--debug", "-d",
        action="store_true",
        help="Enable debug mode: verbose internal logging of all decisions, "
             "index lookups, allowlist checks, HTTP calls, and KB enrichment steps. "
             "Output written to logs/debug.log and console."
    )

    subparsers = parser.add_subparsers(dest="command")

    #  scan ———————————————————————————————————————————————————————————————————————————————
    sp = subparsers.add_parser("scan", help="Scan log files or check specific IOCs")
    sp.add_argument("--log-file",      "-l", nargs="+", metavar="FILE",
                    help="Log file(s) to scan")
    sp.add_argument("--check-ioc",     "-c", nargs="+", metavar="TYPE:VALUE",
                    help="Check specific IOC(s) — format: type:value  e.g. ip:1.2.3.4")
    sp.add_argument("--ioc",           nargs="+", metavar="TYPE:VALUE",
                    help="Add manual IOC(s) to threat DB for this scan only")
    sp.add_argument("--refresh",       "-r", action="store_true",
                    help="Force-refresh both IOC feeds and knowledge base")
    sp.add_argument("--prompt-update", "-p", action="store_true",
                    help="Prompt to choose KB update mode at startup")
    sp.add_argument("--no-review",     action="store_true",
                    help="Skip interactive false positive review after scan")

    # ———————————————————————————————————————————————————————————————————————————————
    kp = subparsers.add_parser("kb", help="Manage the ransomware knowledge base")
    kp.add_argument("kb_action", choices=["update", "show", "status"],
                    help="update: fetch live enrichment | show: list families | status: cache info")
    kp.add_argument("--force",       action="store_true",
                    help="Force fetch from MITRE + ransomware.live (for update)")
    kp.add_argument("--active-only", action="store_true",
                    help="Show only currently active families (for show)")

    # ———————————————————————————————————————————————————————————————————————————————
    ap = subparsers.add_parser("allowlist", help="Manage the false positive allowlist")
    ap.add_argument("allowlist_action", choices=["list", "add", "remove", "audit"])
    ap.add_argument("--ioc-value",  help="IOC value to add/remove")
    ap.add_argument("--ioc-type",   choices=["ip", "domain", "url", "hash"],
                    help="IOC type")
    ap.add_argument("--reason",     help="Reason for allowlisting")
    ap.add_argument("--analyst",    help="Analyst name/ID for audit log")
    ap.add_argument("--expires-at", dest="expires_at",
                    help="Expiry date in ISO format e.g. 2026-12-31 (blank = permanent)")
    ap.add_argument("--last-n",     type=int, dest="last_n",
                    help="Number of audit log entries to display")

    args = parser.parse_args()

    # Configure logging first -- debug flag is global
    configure_logging(debug=args.debug)

    if args.debug:
        log.debug("=" * 60)
        log.debug("DEBUG MODE ENABLED")
        log.debug(f"Args: {vars(args)}")
        log.debug("=" * 60)

    # Initialise shared components
    allowlist = AllowlistManager(debug=args.debug)
    kb        = KnowledgeBaseManager(debug=args.debug)

    if args.command == "scan":
        if not args.log_file and not args.check_ioc:
            sp.print_help()
            return
        cmd_scan(args, kb, allowlist, debug=args.debug)

    elif args.command == "kb":
        cmd_kb(args, kb)

    elif args.command == "allowlist":
        cmd_allowlist(args, allowlist)

    else:
        # No subcommand given — launch interactive menu
        show_main_menu(kb, allowlist, debug=args.debug)


if __name__ == "__main__":
    main()
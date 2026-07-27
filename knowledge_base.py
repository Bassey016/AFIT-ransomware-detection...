"""
knowledge_base.py — Ransomware Family Knowledge Base
Auto-enriched from MITRE ATT&CK (TAXII) and Ransomware.live API.
Falls back to bundled static KB if live sources are unavailable.
"""

import json
import time
import random
import socket
import logging
import re
import os
import sys
import gzip
import subprocess
import threading
import concurrent.futures
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen, Request, ProxyHandler, build_opener, getproxies
from urllib.error import URLError
from urllib.error import HTTPError
from typing import Optional

# ── IPv4 preference fix ────────────────────────────────────────────────────────
# raw.githubusercontent.com returns both A and AAAA records. Python's urllib
# prefers IPv6 (AAAA) which is commonly blocked or misconfigured on university
# and corporate networks, producing getaddrinfo failures even though the browser
# works fine (browsers silently fall back to IPv4). Patching getaddrinfo to
# filter out IPv6 results forces Python to always resolve via IPv4.
_orig_getaddrinfo = socket.getaddrinfo

def _ipv4_only_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    results = _orig_getaddrinfo(host, port, family, type, proto, flags)
    ipv4 = [r for r in results if r[0] == socket.AF_INET]
    return ipv4 if ipv4 else results   # fall back to original if no IPv4 found

socket.getaddrinfo = _ipv4_only_getaddrinfo

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────────────────────────────────────

BASE_DIR   = Path(__file__).parent
DATA_DIR   = BASE_DIR / "data"
KB_CACHE   = DATA_DIR / "kb_cache.json"
KB_TTL_H   = 24          # hours before auto-refresh is considered stale

# MITRE ATT&CK groups/TTPs change far less often than ransomware.live victim
# counts do. Downloading and re-parsing the ~tens-of-MB STIX bundle every time
# the 24h KB cache goes stale was the single biggest source of the 5-15 minute
# refresh delay. Giving it its own, much longer-lived cache means that on most
# refreshes only the small ransomware.live payloads get re-fetched.
MITRE_CACHE = DATA_DIR / "mitre_cache.json"
MITRE_TTL_H = 24 * 7     # 1 week — ATT&CK group/TTP data is updated infrequently

# Lock file used to prevent piling up duplicate background refresh processes
# if the CLI is invoked several times in quick succession while stale.
KB_REFRESH_LOCK = DATA_DIR / ".kb_refresh.lock"
KB_REFRESH_LOCK_STALE_MIN = 20  # a refresh should never legitimately take this long anymore

# ─────────────────────────────────────────────────────────────────────────────
# Static Bundled Knowledge Base (fallback / seed)
# Always used to guarantee playbooks and base patterns even offline.
# ─────────────────────────────────────────────────────────────────────────────

STATIC_KB: dict = {
    "LockBit": {
        "severity": "CRITICAL",
        "description": "LockBit ransomware-as-a-service, known for fast encryption and double extortion.",
        "ttps": ["T1486 - Data Encrypted for Impact", "T1490 - Inhibit System Recovery",
                 "T1562 - Impair Defenses", "T1027 - Obfuscated Files or Information"],
        "aliases": ["LockBit 2.0", "LockBit 3.0", "LockBit Black", "ABCD ransomware"],
        "playbook": "lockbit_response",
        "iocs_patterns": ["lockbit", "lb3", "lockbit3", "lockbit 2", "lockbit 3"],
        "mitre_group_id": "G0140",
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "BlackCat": {
        "severity": "CRITICAL",
        "description": "ALPHV/BlackCat, Rust-based RaaS targeting Windows, Linux, and VMware ESXi.",
        "ttps": ["T1486", "T1078 - Valid Accounts", "T1003 - OS Credential Dumping",
                 "T1190 - Exploit Public-Facing Application"],
        "aliases": ["ALPHV", "Noberus"],
        "playbook": "blackcat_response",
        "iocs_patterns": ["blackcat", "alphv", "noberus"],
        "mitre_group_id": "G1016",
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "Cl0p": {
        "severity": "CRITICAL",
        "description": "Cl0p ransomware known for mass exploitation of managed file transfer vulnerabilities.",
        "ttps": ["T1190 - Exploit Public-Facing Application", "T1567 - Exfiltration Over Web Service",
                 "T1486", "T1485 - Data Destruction"],
        "aliases": ["Clop", "Ta505", "FIN11"],
        "playbook": "clop_response",
        "iocs_patterns": ["cl0p", "clop", "ta505", "fin11"],
        "mitre_group_id": "G0092",
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "RansomHub": {
        "severity": "CRITICAL",
        "description": "Emerging RaaS group with affiliates from disbanded operations. Rapidly growing victim count.",
        "ttps": ["T1486", "T1489 - Service Stop", "T1485 - Data Destruction",
                 "T1078 - Valid Accounts"],
        "aliases": ["Cyclops", "Knight"],
        "playbook": "generic_ransomware_response",
        "iocs_patterns": ["ransomhub", "cyclops", "knight ransomware"],
        "mitre_group_id": None,
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "BlackBasta": {
        "severity": "HIGH",
        "description": "BlackBasta, linked to former Conti members, targets critical infrastructure.",
        "ttps": ["T1566 - Phishing", "T1486", "T1059 - Command and Scripting Interpreter",
                 "T1055 - Process Injection"],
        "aliases": ["Black Basta"],
        "playbook": "blackbasta_response",
        "iocs_patterns": ["blackbasta", "black basta"],
        "mitre_group_id": "G1040",
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "Akira": {
        "severity": "HIGH",
        "description": "Akira ransomware targeting SMBs and enterprise via VPN exploitation.",
        "ttps": ["T1133 - External Remote Services", "T1486",
                 "T1048 - Exfiltration Over Alternative Protocol"],
        "aliases": [],
        "playbook": "generic_ransomware_response",
        "iocs_patterns": ["akira"],
        "mitre_group_id": None,
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "Play": {
        "severity": "HIGH",
        "description": "Play ransomware targeting Exchange and FortiOS vulnerabilities.",
        "ttps": ["T1190", "T1486", "T1071 - Application Layer Protocol"],
        "aliases": ["PlayCrypt"],
        "playbook": "generic_ransomware_response",
        "iocs_patterns": ["play ransomware", "playcrypt", "playransomware"],
        "mitre_group_id": "G1040",
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "Hunters": {
        "severity": "HIGH",
        "description": "Hunters International RaaS, suspected successor to Hive ransomware.",
        "ttps": ["T1486", "T1078", "T1190"],
        "aliases": ["Hunters International"],
        "playbook": "generic_ransomware_response",
        "iocs_patterns": ["hunters", "hunters international"],
        "mitre_group_id": None,
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "Feodo": {
        "severity": "HIGH",
        "description": "Feodo/Emotet/TrickBot botnet infrastructure — ransomware deployment precursor.",
        "ttps": ["T1071", "T1055 - Process Injection", "T1027 - Obfuscated Files"],
        "aliases": ["Emotet", "TrickBot", "BazarLoader", "Dridex"],
        "playbook": "botnet_precursor_response",
        "iocs_patterns": ["feodo", "emotet", "trickbot", "bazarloader", "dridex"],
        "mitre_group_id": "G0080",
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    },
    "Generic": {
        "severity": "MEDIUM",
        "description": "Unclassified ransomware or malware indicator from threat intelligence feed.",
        "ttps": ["T1486"],
        "aliases": [],
        "playbook": "generic_ransomware_response",
        "iocs_patterns": [],
        "mitre_group_id": None,
        "source": "static",
        "last_updated": None,
        "victim_count_30d": 0,
        "last_activity": None,
        "active": True
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Response Playbooks (static — human-reviewed, not auto-generated)
# ─────────────────────────────────────────────────────────────────────────────

RESPONSE_PLAYBOOKS: dict = {
    "lockbit_response": [
        "IMMEDIATE: Isolate affected systems from network",
        "IMMEDIATE: Disable SMB shares and block lateral movement paths",
        "Block all identified LockBit C2 IPs at perimeter firewall",
        "Search for affiliate tools: Cobalt Strike, Mimikatz, rclone, WinSCP",
        "Check for scheduled tasks and new admin accounts (persistence)",
        "Preserve memory dumps before any remediation activity",
        "Notify CISA and FBI — LockBit is a designated priority target",
        "Engage your incident response retainer immediately"
    ],
    "blackcat_response": [
        "IMMEDIATE: Isolate affected systems from network",
        "IMMEDIATE: Revoke all potentially compromised credentials — ALPHV uses valid accounts",
        "Check VMware ESXi for encryption of .vmdk/.vmx virtual disk files",
        "Hunt for ExMatter exfiltration tool presence on endpoints",
        "Review all VPN and RDP logs for unauthorized or anomalous access",
        "Block all identified C2 infrastructure at network egress points",
        "Audit Active Directory for newly created admin accounts",
        "Engage incident response retainer"
    ],
    "clop_response": [
        "IMMEDIATE: Audit all managed file transfer systems (GoAnywhere, MOVEit, Accellion, SolarWinds)",
        "IMMEDIATE: Patch or take offline any vulnerable file transfer systems",
        "Identify all data that may have transited affected MFT systems",
        "Prepare for public data leak — Cl0p operates an active leak site",
        "Notify legal and compliance teams for breach notification assessment",
        "Block all identified C2 IPs and domains at perimeter",
        "Preserve evidence for law enforcement referral"
    ],
    "blackbasta_response": [
        "IMMEDIATE: Isolate affected systems",
        "Hunt for QBot/QakBot loader — primary BlackBasta initial access vector",
        "Scan all endpoints for Cobalt Strike beacon activity",
        "Review Active Directory for new admin accounts or privilege escalation",
        "Check for credential harvesting tools (Mimikatz, LaZagne)",
        "Block all identified C2 infrastructure at perimeter firewall",
        "Engage incident response retainer"
    ],
    "botnet_precursor_response": [
        "CRITICAL WARNING: Botnet C2 activity detected — ransomware deployment likely imminent",
        "IMMEDIATE: Isolate all infected hosts from network",
        "IMMEDIATE: Reset all credentials on affected and adjacent systems",
        "Block all Feodo Tracker C2 IPs at perimeter and internal firewalls",
        "Hunt for lateral movement indicators and new persistence mechanisms",
        "Increase SOC monitoring level across entire environment",
        "Proactively hunt for ransomware staging tools (rclone, Cobalt Strike)",
        "Consider emergency change freeze pending full investigation"
    ],
    "generic_ransomware_response": [
        "Isolate any systems with confirmed IOC matches",
        "Block identified malicious IPs and domains at all firewall tiers",
        "Trigger AV/EDR full scan with updated signatures across environment",
        "Review recent authentication logs for anomalous activity",
        "Verify backup integrity — confirm backups are offline or air-gapped",
        "Brief security leadership on current findings and risk level",
        "Increase monitoring sensitivity and alert thresholds",
        "Engage IR retainer if activity escalates"
    ]
}

# ─────────────────────────────────────────────────────────────────────────────
# MITRE ATT&CK Enrichment (TAXII / STIX via REST fallback)
# Uses the public MITRE CTI GitHub JSON as a dependency-free alternative
# to the taxii2-client library, maintaining zero required dependencies.
# ─────────────────────────────────────────────────────────────────────────────

# Primary: mitre-attack/attack-stix-data — the actively maintained STIX 2.1 repo (v18.1+)
# Fallback: mitre/cti — the older STIX 2.0 repo, still online but no longer primary
MITRE_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)
MITRE_ENTERPRISE_URL_FALLBACK = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)

RANSOMWARE_LIVE_GROUPS_URL = "https://api.ransomware.live/v2/groups"
RANSOMWARE_LIVE_VICTIMS_URL = "https://api.ransomware.live/v2/recentvictims"


def _fetch(url: str, timeout: int = 20, debug: bool = False) -> Optional[str]:
    """HTTP GET with exponential backoff retry and system proxy support.

    Retry strategy (exponential backoff with ±20% jitter):
      Attempt 1 — immediate
      Attempt 2 — wait  2s  (1.6 – 2.4s)
      Attempt 3 — wait  4s  (3.2 – 4.8s)
    Worst-case total wait before giving up: ~6s per URL, plus the request
    timeout itself on each attempt.

    Trimmed from 5 to 3 attempts as a fast-fail safety net: if a source is
    genuinely down, 3 tries with backoff is enough to rule out a blip without
    tying up several minutes per URL. This is not the main fix for slowness —
    on a working network these calls succeed on attempt 1 either way — but it
    bounds the worst case if a source ever does start failing.

    Permanent errors (resource genuinely absent or forbidden) fail immediately.
    Everything else — including DNS failures and HTTP 400 — is retried, because
    both are commonly transient on flaky or rate-limited endpoints.
    """
    MAX_ATTEMPTS  = 3
    BASE_DELAY    = 2.0   # seconds — doubles each attempt
    JITTER_FACTOR = 0.20  # ±20% randomisation to avoid thundering herd

    # Only errors where retrying is pointless:
    #   401 — auth required (credentials won't appear on retry)
    #   403 — explicitly forbidden
    #   404 — resource does not exist
    #   410 — resource permanently gone
    #   SSL certificate failure — won't fix itself at runtime
    PERMANENT_HTTP_CODES = {401, 403, 404, 410}
    PERMANENT_SSL_MARKER = "certificate verify failed"

    proxies = getproxies()
    opener  = build_opener(ProxyHandler(proxies)) if proxies else build_opener()

    last_error = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            # urllib does NOT auto-negotiate/decompress gzip the way `requests` does,
            # so we have to ask for it and unpack it ourselves. For the multi-MB MITRE
            # STIX bundle this cuts the transfer size (and thus wait time) substantially.
            req = Request(url, headers={
                "User-Agent": "RansomwareTI/2.0 (analyst-tool)",
                "Accept-Encoding": "gzip",
            })
            log.debug(f"[KB] Fetching (attempt {attempt}/{MAX_ATTEMPTS}): {url}")
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                    try:
                        raw = gzip.decompress(raw)
                    except OSError:
                        pass  # header lied or double-decoded already — use bytes as-is
                data = raw.decode("utf-8", errors="ignore")
                log.debug(f"[KB] Received {len(data):,} bytes from {url} "
                          f"(encoding={resp.headers.get('Content-Encoding', 'none')})")
                return data

        except HTTPError as e:
            if e.code in PERMANENT_HTTP_CODES:
                log.warning(f"[KB] Permanent HTTP {e.code} from {url} — not retrying")
                return None
            # 400, 429, 5xx — all retryable
            last_error = e
            log.warning(f"[KB] HTTP {e.code} from {url} (attempt {attempt}/{MAX_ATTEMPTS})")

        except URLError as e:
            last_error = e
            reason = str(e).lower()
            if PERMANENT_SSL_MARKER in reason:
                log.warning(f"[KB] SSL certificate error for {url} — not retrying")
                return None
            # getaddrinfo failures, connection reset, timeout — all transient, retry
            log.warning(f"[KB] Fetch failed (attempt {attempt}/{MAX_ATTEMPTS}) ({url}): {e}")

        except Exception as e:
            last_error = e
            log.warning(f"[KB] Unexpected error (attempt {attempt}/{MAX_ATTEMPTS}) ({url}): {e}")

        if attempt < MAX_ATTEMPTS:
            delay  = BASE_DELAY * (2 ** (attempt - 1))
            jitter = delay * JITTER_FACTOR * (2 * random.random() - 1)
            wait   = round(delay + jitter, 2)
            log.info(f"[KB] Retrying in {wait}s... (attempt {attempt + 1}/{MAX_ATTEMPTS})")
            time.sleep(wait)

    log.warning(f"[KB] All {MAX_ATTEMPTS} attempts failed for {url}: {last_error}")
    return None


def _fetch_json(url: str, timeout: int = 20, debug: bool = False) -> Optional[dict | list]:
    raw = _fetch(url, timeout=timeout, debug=debug)
    if raw:
        try:
            return json.loads(raw)
        except json.JSONDecodeError as e:
            log.warning(f"[KB] JSON parse error from {url}: {e}")
    return None


# ─── MITRE enrichment ────────────────────────────────────────────────────────

def _parse_mitre_stix(stix_bundle: dict, debug: bool = False) -> dict:
    """
    Extract ransomware/cybercrime intrusion-sets from MITRE STIX bundle.
    Returns dict keyed by group name with TTPs and metadata.
    """
    groups = {}
    techniques_by_id = {}

    objects = stix_bundle.get("objects", [])
    log.debug(f"[MITRE] Parsing {len(objects)} STIX objects")

    # First pass: index all techniques by STIX ID
    for obj in objects:
        if obj.get("type") == "attack-pattern":
            ext_refs = obj.get("external_references", [])
            for ref in ext_refs:
                if ref.get("source_name") == "mitre-attack":
                    tid = ref.get("external_id", "")
                    techniques_by_id[obj["id"]] = {
                        "id": tid,
                        "name": obj.get("name", ""),
                        "description": obj.get("description", "")[:200]
                    }

    # Second pass: find ransomware intrusion-sets and their relationships
    stix_id_to_group = {}
    for obj in objects:
        if obj.get("type") == "intrusion-set":
            tags = obj.get("labels", []) + obj.get("x_mitre_domains", [])
            desc = obj.get("description", "").lower()
            name = obj.get("name", "")

            # Filter for ransomware-relevant groups
            is_ransomware = (
                "ransomware" in desc or
                "ransom" in desc or
                "extortion" in desc or
                any("ransomware" in t.lower() for t in tags)
            )
            if not is_ransomware:
                continue

            ext_refs = obj.get("external_references", [])
            mitre_id = next(
                (r["external_id"] for r in ext_refs if r.get("source_name") == "mitre-attack"),
                None
            )
            aliases = obj.get("aliases", [])

            groups[name] = {
                "mitre_group_id": mitre_id,
                "description": obj.get("description", "")[:400],
                "aliases": [a for a in aliases if a != name],
                "ttps": [],
                "stix_id": obj["id"]
            }
            stix_id_to_group[obj["id"]] = name

    # Third pass: map relationships (group → technique)
    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "uses":
            src = obj.get("source_ref", "")
            tgt = obj.get("target_ref", "")
            if src in stix_id_to_group and tgt in techniques_by_id:
                group_name = stix_id_to_group[src]
                tech = techniques_by_id[tgt]
                ttp_str = f"{tech['id']} - {tech['name']}"
                if ttp_str not in groups[group_name]["ttps"]:
                    groups[group_name]["ttps"].append(ttp_str)

    log.debug(f"[MITRE] Extracted {len(groups)} ransomware-relevant groups")
    return groups


def _mitre_cache_is_fresh() -> bool:
    if not MITRE_CACHE.exists():
        return False
    age_hours = (time.time() - MITRE_CACHE.stat().st_mtime) / 3600
    log.debug(f"[KB] MITRE cache age: {age_hours:.1f}h (TTL={MITRE_TTL_H}h)")
    return age_hours < MITRE_TTL_H


def _load_mitre_cache() -> dict:
    try:
        with open(MITRE_CACHE) as f:
            cached = json.load(f)
        return cached.get("groups", {})
    except Exception as e:
        log.warning(f"[KB] MITRE cache load error: {e}")
        return {}


def _save_mitre_cache(groups: dict) -> None:
    try:
        with open(MITRE_CACHE, "w") as f:
            json.dump({
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "groups": groups
            }, f, indent=2)
        log.info(f"[KB] MITRE cache saved: {len(groups)} groups -> {MITRE_CACHE}")
    except Exception as e:
        log.warning(f"[KB] MITRE cache save failed: {e}")


def fetch_mitre_enrichment(debug: bool = False, force: bool = False) -> dict:
    """
    Return MITRE ATT&CK ransomware-group enrichment data.

    Uses a locally cached parse (MITRE_TTL_H hours, default 1 week) instead of
    re-downloading and re-parsing the full STIX bundle on every KB refresh.
    The bundle is tens of MB and ATT&CK group/TTP data barely changes week to
    week, so this was the largest single contributor to slow refreshes.

    Tries the primary repo (mitre-attack/attack-stix-data, STIX 2.1) first,
    then falls back to the legacy repo (mitre/cti, STIX 2.0) if that fails.
    Returns dict of group_name -> enrichment data.
    """
    if not force and _mitre_cache_is_fresh():
        groups = _load_mitre_cache()
        if groups:
            log.info(f"[KB] MITRE: using cached parse ({len(groups)} groups, < {MITRE_TTL_H}h old)")
            return groups

    log.info("[KB] Fetching MITRE ATT&CK enterprise dataset (this may take a moment)...")

    data = _fetch_json(MITRE_ENTERPRISE_URL, timeout=60, debug=debug)
    if not data:
        log.warning("[KB] Primary MITRE URL failed — trying fallback (mitre/cti)...")
        data = _fetch_json(MITRE_ENTERPRISE_URL_FALLBACK, timeout=60, debug=debug)

    if not data:
        log.warning("[KB] Both MITRE URLs failed — skipping MITRE enrichment")
        stale = _load_mitre_cache()
        if stale:
            log.info(f"[KB] Falling back to stale MITRE cache ({len(stale)} groups)")
            return stale
        return {}

    groups = _parse_mitre_stix(data, debug=debug)
    log.info(f"[KB] MITRE: extracted {len(groups)} ransomware group profiles")
    _save_mitre_cache(groups)
    return groups


# ─── Ransomware.live enrichment ──────────────────────────────────────────────

def fetch_ransomware_live(debug: bool = False) -> dict:
    """
    Fetch active ransomware groups and recent victim counts from ransomware.live.
    Returns dict of normalised_group_name -> operational metadata.
    """
    log.info("[KB] Fetching ransomware.live group activity data...")
    result = {}

    # Groups and victims endpoints are independent of each other — fetch both
    # concurrently instead of waiting for one to finish before starting the next.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        groups_future  = pool.submit(_fetch_json, RANSOMWARE_LIVE_GROUPS_URL, timeout=20, debug=debug)
        victims_future = pool.submit(_fetch_json, RANSOMWARE_LIVE_VICTIMS_URL, timeout=20, debug=debug)
        groups_data  = groups_future.result()
        victims_data = victims_future.result()

    if groups_data:
        entries = groups_data if isinstance(groups_data, list) else groups_data.get("groups", [])
        for entry in entries:
            name = entry.get("name", "").strip()
            if not name:
                continue
            result[name.lower()] = {
                "name": name,
                "description": entry.get("description", ""),
                "last_activity": entry.get("last_activity") or entry.get("lastActivity"),
                "active": entry.get("active", True),
                "locations": entry.get("locations", []),
                "domains": entry.get("domains", []),
            }
        log.info(f"[KB] ransomware.live: {len(result)} groups retrieved")
    else:
        log.warning("[KB] ransomware.live groups fetch failed")

    # Victims endpoint — count per group in last 30 days (already fetched above)
    if victims_data:
        victims = victims_data if isinstance(victims_data, list) else victims_data.get("victims", [])
        counts: dict[str, int] = {}
        cutoff = time.time() - (30 * 86400)
        for v in victims:
            group = (v.get("group") or v.get("group_name") or "").strip().lower()
            # parse date
            date_str = v.get("date") or v.get("published") or ""
            try:
                ts = datetime.fromisoformat(date_str.replace("Z", "+00:00")).timestamp()
                if ts >= cutoff:
                    counts[group] = counts.get(group, 0) + 1
            except Exception:
                pass
        for group_key in result:
            result[group_key]["victim_count_30d"] = counts.get(group_key, 0)
        log.info(f"[KB] ransomware.live: victim counts processed for last 30 days")
    else:
        log.warning("[KB] ransomware.live victims fetch failed")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Merge & Enrich
# ─────────────────────────────────────────────────────────────────────────────

def _severity_from_victims(victim_count: int, base_severity: str) -> str:
    """Escalate severity based on recent victim activity."""
    if victim_count >= 30:
        return "CRITICAL"
    if victim_count >= 10:
        return "HIGH" if base_severity not in ("CRITICAL",) else base_severity
    return base_severity


def _match_name(name: str, aliases: list, lookup_dict: dict) -> Optional[str]:
    """
    Fuzzy match a group name+aliases against a lookup dict (lowercase keys).
    Returns matched key or None.
    """
    candidates = [name.lower()] + [a.lower() for a in aliases]
    for c in candidates:
        if c in lookup_dict:
            return c
        # Partial match fallback
        for key in lookup_dict:
            if c in key or key in c:
                return key
    return None


def build_enriched_kb(
    mitre_data: dict,
    live_data: dict,
    debug: bool = False
) -> dict:
    """
    Merge MITRE and ransomware.live data into the static KB.
    Static playbooks and ioc_patterns are always preserved.
    Live data enriches TTPs, descriptions, aliases, severity, and activity metadata.
    """
    kb = json.loads(json.dumps(STATIC_KB))  # deep copy
    now = datetime.now(timezone.utc).isoformat()
    enriched_count = 0
    new_families_count = 0

    # ── Enrich existing static families ──────────────────────────────────────
    for family_name, entry in kb.items():
        if family_name == "Generic":
            continue

        aliases = entry.get("aliases", [])
        # _match_name is matched against a lowercase-keyed view of mitre_data and
        # returns that lowercase key — it must be resolved back to mitre_data's
        # actual (original-case) key before being used to index into mitre_data,
        # otherwise this raises KeyError as soon as a match is found.
        mitre_lookup   = {k.lower(): k for k in mitre_data}
        mitre_key_low  = _match_name(family_name, aliases, mitre_lookup)
        mitre_key      = mitre_lookup.get(mitre_key_low) if mitre_key_low else None
        live_key       = _match_name(family_name, aliases, live_data)

        enriched = False

        if mitre_key:
            mitre_entry = mitre_data[mitre_key]
            # Merge TTPs — deduplicate, preserve existing
            existing_ids = {t.split(" - ")[0] for t in entry.get("ttps", [])}
            for ttp in mitre_entry.get("ttps", []):
                tid = ttp.split(" - ")[0]
                if tid not in existing_ids:
                    entry["ttps"].append(ttp)
                    existing_ids.add(tid)
            # Update aliases
            for alias in mitre_entry.get("aliases", []):
                if alias not in entry["aliases"]:
                    entry["aliases"].append(alias)
            # Fill description if MITRE has a richer one
            if mitre_entry.get("description") and len(mitre_entry["description"]) > len(entry.get("description", "")):
                entry["description"] = mitre_entry["description"]
            if mitre_entry.get("mitre_group_id") and not entry.get("mitre_group_id"):
                entry["mitre_group_id"] = mitre_entry["mitre_group_id"]
            enriched = True
            log.debug(f"[KB] MITRE enriched: {family_name} (+{len(mitre_entry.get('ttps',[]))} TTPs)")

        if live_key:
            live_entry = live_data[live_key]
            entry["last_activity"] = live_entry.get("last_activity")
            entry["active"]        = live_entry.get("active", True)
            vc = live_entry.get("victim_count_30d", 0)
            entry["victim_count_30d"] = vc
            entry["severity"] = _severity_from_victims(vc, entry["severity"])
            # Merge domains from live as IOC patterns
            for domain in live_entry.get("domains", []):
                pattern = domain.lower().replace("http://", "").replace("https://", "").split("/")[0]
                if pattern and pattern not in entry["iocs_patterns"]:
                    entry["iocs_patterns"].append(pattern)
            enriched = True
            log.debug(f"[KB] Live enriched: {family_name} | victims_30d={vc} | active={entry['active']}")

        if enriched:
            entry["source"]       = "mitre+ransomware.live" if (mitre_key and live_key) else ("mitre" if mitre_key else "ransomware.live")
            entry["last_updated"] = now
            enriched_count += 1

    # ── Add new families discovered from ransomware.live ─────────────────────
    existing_patterns = set()
    for family_name, e in kb.items():
        existing_patterns.update(p.lower() for p in e.get("iocs_patterns", []))
        existing_patterns.add(family_name.lower())

    for live_key, live_entry in live_data.items():
        name = live_entry.get("name", live_key)
        # Skip if already in KB under any alias
        already_known = _match_name(name, [], {k.lower(): k for k in kb})
        if already_known:
            continue

        vc = live_entry.get("victim_count_30d", 0)
        severity = _severity_from_victims(vc, "MEDIUM")

        # Try to find MITRE data for this new family (see note above on why the
        # matched lowercase key must be resolved back to mitre_data's real key)
        mitre_lookup  = {k.lower(): k for k in mitre_data}
        mitre_key_low = _match_name(name, [], mitre_lookup)
        mitre_key     = mitre_lookup.get(mitre_key_low) if mitre_key_low else None
        ttps = mitre_data[mitre_key]["ttps"] if mitre_key else ["T1486 - Data Encrypted for Impact"]

        # Build iocs_patterns from name and aliases
        patterns = [name.lower()]
        for alias in live_entry.get("aliases", []):
            patterns.append(alias.lower())

        kb[name] = {
            "severity":       severity,
            "description":    live_entry.get("description") or f"{name} ransomware group tracked by ransomware.live.",
            "ttps":           ttps,
            "aliases":        live_entry.get("aliases", []),
            "playbook":       "generic_ransomware_response",
            "iocs_patterns":  patterns,
            "mitre_group_id": mitre_data[mitre_key]["mitre_group_id"] if mitre_key else None,
            "source":         "ransomware.live",
            "last_updated":   now,
            "victim_count_30d": vc,
            "last_activity":  live_entry.get("last_activity"),
            "active":         live_entry.get("active", True)
        }
        new_families_count += 1
        log.debug(f"[KB] New family added: {name} (severity={severity}, victims_30d={vc})")

    log.info(f"[KB] Enrichment complete: {enriched_count} existing families enriched, "
             f"{new_families_count} new families added — KB total: {len(kb)} families")
    return kb


# ─────────────────────────────────────────────────────────────────────────────
# KnowledgeBaseManager
# ─────────────────────────────────────────────────────────────────────────────

class KnowledgeBaseManager:
    """
    Manages the ransomware family knowledge base lifecycle:
    load → enrich → cache → serve.

    Update modes:
      - "auto"   : refresh if cache is older than KB_TTL_H hours
      - "force"  : always fetch fresh from MITRE + ransomware.live
      - "skip"   : always use cache or static fallback (offline / fast mode)
      - "prompt" : ask the analyst interactively at startup
    """

    def __init__(self, debug: bool = False):
        self.debug = debug
        self.kb: dict = {}
        self.playbooks: dict = dict(RESPONSE_PLAYBOOKS)
        self._loaded_from: str = "none"
        DATA_DIR.mkdir(parents=True, exist_ok=True)

    # ── Public interface ──────────────────────────────────────────────────────

    def load(self, update_mode: str = "auto") -> None:
        """
        Load the knowledge base according to update_mode.
        update_mode: "auto" | "force" | "skip" | "prompt"

        "auto" no longer blocks the analyst waiting on the network. This tool
        is a one-shot CLI, not a long-running service — a stale cache used to
        mean sitting through a multi-minute synchronous refresh before every
        scan. Instead, "auto" now serves the current cache/static data
        immediately and, if it's stale, kicks off a refresh in a detached
        background process. That process outlives this run (a thread would
        not — it dies the instant this process exits), and the *next*
        invocation picks up the freshly written cache. "force" (e.g.
        `kb update --force`) still refreshes synchronously, since that's an
        explicit request to see updated data right now.
        """
        mode = self._resolve_mode(update_mode)
        log.debug(f"[KB] Resolved update mode: {mode}")

        if mode == "skip":
            self._load_cache_or_static()
        elif mode == "force":
            self._fetch_and_enrich()
        elif mode == "auto":
            log.info("[KB] Loading current cache/static data (instant, non-blocking)")
            self._load_cache_or_static()
            if not self._cache_is_fresh():
                log.info("[KB] Cache stale — starting background refresh for next run")
                self._start_background_refresh()

    def get_family(self, name: str) -> Optional[dict]:
        return self.kb.get(name)

    def all_families(self) -> dict:
        return self.kb

    def get_playbook(self, key: str) -> list:
        return self.playbooks.get(key, self.playbooks["generic_ransomware_response"])

    def loaded_from(self) -> str:
        return self._loaded_from

    def summary(self) -> dict:
        active   = sum(1 for name, f in self.kb.items() if f.get("active", True) and name != "Generic")
        critical = sum(1 for f in self.kb.values() if f.get("severity") == "CRITICAL")
        enriched = sum(1 for f in self.kb.values() if f.get("source", "static") != "static")
        return {
            "total_families": len(self.kb),
            "active":         active,
            "critical":       critical,
            "enriched":       enriched,
            "loaded_from":    self._loaded_from,
            "cache_path":     str(KB_CACHE)
        }

    def print_families(self, active_only: bool = False) -> None:
        """Print a formatted table of known families."""
        families = {k: v for k, v in self.kb.items()
                    if not active_only or v.get("active", True)}
        families = dict(sorted(families.items(),
                               key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(x[1].get("severity", "MEDIUM"), 3)))
        print(f"\n{'─'*110}")
        print(f"  {'FAMILY':<22} {'SEVERITY':<10} {'VICTIMS/30d':<12} {'LAST ACTIVITY':<18} {'SOURCE':<22} {'TTPs'}")
        print(f"{'─'*110}")
        for name, data in families.items():
            if name == "Generic":
                continue
            print(
                f"  {name:<22} "
                f"{data.get('severity','?'):<10} "
                f"{str(data.get('victim_count_30d', 0)):<12} "
                f"{str(data.get('last_activity') or 'unknown'):<18} "
                f"{data.get('source','static'):<22} "
                f"{len(data.get('ttps', []))} techniques"
            )
        print(f"{'─'*110}")

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _resolve_mode(self, update_mode: str) -> str:
        if update_mode == "prompt":
            return self._prompt_user()
        return update_mode

    @staticmethod
    def _prompt_user() -> str:
        print("\n" + "─" * 55)
        print("  KNOWLEDGE BASE UPDATE")
        print("─" * 55)
        print("  [1] Auto   — refresh only if cache is stale (default)")
        print("  [2] Force  — always fetch latest from MITRE + ransomware.live")
        print("  [3] Skip   — use cached/static data (offline / fastest)")
        print("─" * 55)
        choice = input("  Select update mode [1/2/3, default=1]: ").strip()
        return {"1": "auto", "2": "force", "3": "skip"}.get(choice, "auto")

    def _cache_is_fresh(self) -> bool:
        if not KB_CACHE.exists():
            return False
        age_hours = (time.time() - KB_CACHE.stat().st_mtime) / 3600
        log.debug(f"[KB] Cache age: {age_hours:.1f}h (TTL={KB_TTL_H}h)")
        return age_hours < KB_TTL_H

    def _load_cache_or_static(self) -> None:
        if KB_CACHE.exists():
            try:
                with open(KB_CACHE) as f:
                    cached = json.load(f)
                self.kb = cached.get("families", STATIC_KB)
                self._loaded_from = f"cache ({KB_CACHE.name})"
                log.info(f"[KB] Loaded {len(self.kb)} families from cache")
                return
            except Exception as e:
                log.warning(f"[KB] Cache load error: {e} — falling back to static KB")
        self.kb = json.loads(json.dumps(STATIC_KB))
        self._loaded_from = "static-fallback"
        log.info(f"[KB] Loaded {len(self.kb)} families from static KB")

    def _fetch_and_enrich(self) -> None:
        # MITRE enrichment and ransomware.live enrichment are independent —
        # run them concurrently instead of one after the other.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            mitre_future = pool.submit(fetch_mitre_enrichment, debug=self.debug)
            live_future  = pool.submit(fetch_ransomware_live, debug=self.debug)
            mitre_data = mitre_future.result()
            live_data  = live_future.result()

        if not mitre_data and not live_data:
            log.warning("[KB] Both live sources failed — falling back to cache/static")
            self._load_cache_or_static()
            return

        self.kb = build_enriched_kb(mitre_data, live_data, debug=self.debug)
        self._loaded_from = "mitre+ransomware.live (live)"
        self._save_cache()

    def _start_background_refresh(self) -> None:
        """
        Launch a detached OS subprocess that refreshes the KB cache on disk.

        A background *thread* would be simpler but doesn't work for a one-shot
        CLI: once cmd_scan()/main() returns and the process exits, any thread
        it started (daemon or not) is torn down mid-refresh. A separate
        process, started detached from this one, keeps running after this CLI
        invocation ends and finishes writing kb_cache.json / mitre_cache.json
        for the next run to pick up.

        A lock file prevents piling up duplicate refreshes if the CLI is run
        several times in a row while the cache is stale.
        """
        if KB_REFRESH_LOCK.exists():
            age_min = (time.time() - KB_REFRESH_LOCK.stat().st_mtime) / 60
            if age_min < KB_REFRESH_LOCK_STALE_MIN:
                log.debug(f"[KB] Background refresh already in progress (lock age {age_min:.1f}m) — skipping")
                return
            log.debug("[KB] Stale refresh lock found — clearing it and starting a new refresh")
            try:
                KB_REFRESH_LOCK.unlink()
            except OSError:
                pass

        worker_script = str(BASE_DIR / "_kb_background_refresh.py")
        if not Path(worker_script).exists():
            log.warning(f"[KB] Background refresh worker not found at {worker_script} — "
                        f"skipping background refresh (cache will refresh next time 'force' is used)")
            return

        try:
            popen_kwargs = dict(
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
            if os.name == "nt":
                popen_kwargs["creationflags"] = (
                    getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                    | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                )
            else:
                popen_kwargs["start_new_session"] = True

            subprocess.Popen([sys.executable, worker_script], **popen_kwargs)
            log.info("[KB] Background refresh started (detached process) — "
                     "this run continues using existing cache/static data")
        except Exception as e:
            log.warning(f"[KB] Could not start background refresh: {e}")

    def _save_cache(self) -> None:
        try:
            with open(KB_CACHE, "w") as f:
                json.dump({
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "family_count": len(self.kb),
                    "families": self.kb
                }, f, indent=2)
            log.info(f"[KB] Cache saved: {len(self.kb)} families -> {KB_CACHE}")
        except Exception as e:
            log.warning(f"[KB] Cache save failed: {e}")

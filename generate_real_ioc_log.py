#!/usr/bin/env python3
"""
generate_real_ioc_log.py -- Real IOC Log Generator for Ransomware TI Tool v2

Downloads the same live threat feeds the tool uses, picks a sample of real
malicious IOCs, and generates a realistic firewall/proxy/EDR log file that
the tool will actually detect.

Usage:
    python generate_real_ioc_log.py

Output:
    real_ioc_test.log  -- the generated log file, ready to scan
    real_ioc_test.txt  -- summary of what IOCs were embedded

Then scan it:
    python ransomware_ti.py scan --log-file real_ioc_test.log
    (No --ioc flags needed -- these are real IOCs from live feeds)
"""

import json
import random
import datetime
import urllib.request
import sys

random.seed(None)   # different sample each run

# ---------------------------------------------------------------------------
# Feed definitions (same as the tool)
# ---------------------------------------------------------------------------

FEEDS = {
    "feodo_ips": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "type": "ip",
        "family": "Feodo/Emotet/TrickBot",
        "parse": "lines",
    },
    "ransomware_ips": {
        "url": "https://ransomware.abuse.ch/feeds/ransomware_ip/",
        "type": "ip",
        "family": "various ransomware",
        "parse": "lines",
    },
    "urlhaus_urls": {
        "url": "https://urlhaus.abuse.ch/downloads/text_recent/",
        "type": "url",
        "family": "various malware",
        "parse": "lines",
    },
}

SAMPLE_SIZE = 6   # IOCs per feed to embed in the log

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def fetch(url, timeout=30):
    print(f"  Fetching: {url}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "RansomwareTI/2.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="ignore")
    except Exception as e:
        print(f"  FAILED: {e}")
        return None

def parse_lines(text):
    """Return non-comment, non-empty lines, first token only."""
    result = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        result.append(line.split()[0])
    return result

def ts(base, offset_minutes):
    t = base + datetime.timedelta(minutes=offset_minutes)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")

def win_ts(base, offset_minutes):
    t = base + datetime.timedelta(minutes=offset_minutes)
    return t.strftime("%m/%d/%Y %I:%M:%S %p")

INTERNAL = [
    "10.10.1.45", "10.10.1.67", "10.10.2.112", "10.10.2.200",
    "10.10.3.5",  "10.10.3.88", "172.16.4.20",
]

def src():
    return random.choice(INTERNAL)

# ---------------------------------------------------------------------------
# Fetch real IOCs
# ---------------------------------------------------------------------------

print("=" * 60)
print("  Real IOC Log Generator")
print("=" * 60)
print()
print("Downloading live threat feeds...")
print()

collected = {}   # feed_name -> list of ioc strings

for feed_name, meta in FEEDS.items():
    text = fetch(meta["url"])
    if not text:
        print(f"  Skipping {feed_name} (download failed)")
        continue
    iocs = parse_lines(text)
    if not iocs:
        print(f"  Skipping {feed_name} (no IOCs parsed)")
        continue
    sample = random.sample(iocs, min(SAMPLE_SIZE, len(iocs)))
    collected[feed_name] = {"iocs": sample, "meta": meta}
    print(f"  {feed_name}: {len(iocs):,} total -> sampled {len(sample)}")

if not collected:
    print()
    print("ERROR: All feeds failed. Check your internet connection.")
    print("If you are behind a corporate proxy, set:")
    print("  set HTTPS_PROXY=http://proxy.corp.com:8080")
    sys.exit(1)

print()
total_iocs = sum(len(v["iocs"]) for v in collected.values())
print(f"Total real IOCs to embed: {total_iocs}")
print()

# ---------------------------------------------------------------------------
# Build log file
# ---------------------------------------------------------------------------

BASE = datetime.datetime(2026, 7, 1, 8, 0, 0)
lines = []
minute = 0
embedded = []   # (ioc, type, family, feed, log_line_number)

def add(text):
    lines.append(text)

add("# ================================================================")
add("# REAL IOC TEST LOG -- Ransomware TI Tool v2")
add(f"# Generated: {ts(BASE, 0)}")
add("# IOCs sourced from live Abuse.ch threat feeds")
add("# Scan with: python ransomware_ti.py scan --log-file real_ioc_test.log")
add("# ================================================================")
add("")

# -- Section 1: clean background traffic ---------------------------------
add("# -- Section 1: Normal outbound traffic (background noise) ----------")
clean_dsts = [
    ("172.217.14.196", 443, "HTTPS"),
    ("13.107.42.14",   443, "HTTPS"),
    ("52.114.128.9",   443, "HTTPS"),
    ("8.8.8.8",        53,  "DNS"),
    ("1.1.1.1",        53,  "DNS"),
]
for dst_ip, port, proto in clean_dsts:
    add(f"{ts(BASE, minute)} FIREWALL ALLOW {proto} src={src()} dst={dst_ip}:{port} bytes=1240 policy=outbound-web")
    minute += 1
add("")

# -- Section 2: Feodo / Emotet IPs --------------------------------------
if "feodo_ips" in collected:
    add("# -- Section 2: Feodo/Emotet C2 beacons (Feodo Tracker IPs) --------")
    for ioc in collected["feodo_ips"]["iocs"]:
        lno = len(lines) + 1
        port = random.choice([443, 8080, 4444, 8443])
        add(f"{ts(BASE, minute)} FIREWALL ALLOW HTTPS src={src()} dst={ioc}:{port} bytes={random.randint(300,4000)} policy=outbound-web")
        embedded.append((ioc, "ip", "Feodo/Emotet/TrickBot", "feodo_ips", lno))
        minute += 2
        # Some get multiple hits (realistic -- beacon repeats)
        if random.random() > 0.5:
            add(f"{ts(BASE, minute)} FIREWALL ALLOW HTTPS src={src()} dst={ioc}:{port} bytes={random.randint(200,1200)} policy=outbound-web")
            minute += 1
    add("")

# -- Section 3: Ransomware IPs ------------------------------------------
if "ransomware_ips" in collected:
    add("# -- Section 3: Active ransomware C2 IPs (Abuse.ch Ransomware feed) -")
    for ioc in collected["ransomware_ips"]["iocs"]:
        lno = len(lines) + 1
        port = random.choice([443, 8443, 80, 4444])
        action = random.choice(["ALLOW", "DENY"])
        reason = " policy=threat-block threat=ransomware-c2" if action == "DENY" else " policy=outbound-web"
        add(f"{ts(BASE, minute)} FIREWALL {action} HTTPS src={src()} dst={ioc}:{port} bytes={random.randint(200,8000)}{reason}")
        embedded.append((ioc, "ip", "various ransomware", "ransomware_ips", lno))
        minute += 3
    add("")

# -- Section 4: URLhaus malware URLs ------------------------------------
if "urlhaus_urls" in collected:
    add("# -- Section 4: Active malware delivery URLs (URLhaus) --------------")
    for ioc in collected["urlhaus_urls"]["iocs"]:
        lno = len(lines) + 1
        add(f"{ts(BASE, minute)} PROXY GET src={src()} url={ioc} status=200 bytes={random.randint(50000,5000000)} category=malware")
        embedded.append((ioc, "url", "various malware", "urlhaus_urls", lno))
        minute += 2
        # Add corresponding firewall block for the domain
        try:
            domain = ioc.split("//")[1].split("/")[0]
            add(f"{ts(BASE, minute)} FIREWALL DENY HTTPS src={src()} dst={domain}:443 bytes=0 policy=threat-block threat=malware-url")
        except Exception:
            pass
        minute += 1
    add("")

# -- Section 5: Windows event log noise ----------------------------------
add("# -- Section 5: Windows Event Log (normal auth -- background noise) --")
for i, user in enumerate(["jsmith", "agarcia", "mwilliams", "rthompson"]):
    add(f"{win_ts(BASE, minute)} Security EventID=4624 LogonType=3 Account={user}@corp.local IpAddress=10.10.1.{45+i} Status=Success")
    minute += 1
add("")

add("# -- END OF LOG -----------------------------------------------------")

# ---------------------------------------------------------------------------
# Write log file
# ---------------------------------------------------------------------------

log_content = "\n".join(lines)
log_path = "real_ioc_test.log"
with open(log_path, "w", encoding="utf-8") as f:
    f.write(log_content)

print(f"Log file written: {log_path}  ({len(lines)} lines, {len(log_content):,} bytes)")
print()

# ---------------------------------------------------------------------------
# Write summary file
# ---------------------------------------------------------------------------

summary_lines = [
    "REAL IOC TEST LOG -- EMBEDDED IOC SUMMARY",
    "=" * 65,
    f"Generated : {ts(BASE, 0)}",
    f"Log file  : {log_path}",
    f"Total IOCs: {len(embedded)}",
    "",
    "These IOCs are REAL entries from live Abuse.ch feeds.",
    "The tool should detect ALL of them without any --ioc flags.",
    "",
    "Scan command:",
    "  python ransomware_ti.py scan --log-file real_ioc_test.log",
    "",
    "-" * 65,
    f"  {'LINE':>5}  {'TYPE':<7} {'FEED':<20} {'FAMILY':<25} IOC",
    "-" * 65,
]
for ioc, itype, family, feed, lno in embedded:
    summary_lines.append(f"  {lno:>5}  {itype:<7} {feed:<20} {family:<25} {ioc}")

summary_lines += [
    "",
    "=" * 65,
    "If any IOC shows 0 matches, the feed may have rotated it out.",
    "Re-run generate_real_ioc_log.py to get a fresh sample.",
    "=" * 65,
]

summary_path = "real_ioc_test.txt"
with open(summary_path, "w", encoding="utf-8") as f:
    f.write("\n".join(summary_lines))

print(f"Summary written: {summary_path}")
print()
print("=" * 60)
print("  DONE -- run the scan now:")
print(f"  python ransomware_ti.py scan --log-file {log_path}")
print("=" * 60)

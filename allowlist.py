"""
allowlist.py - Persistent False Positive Allowlist
Global across sessions, with optional expiry and full audit trail.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

BASE_DIR            = Path(__file__).parent
DATA_DIR            = BASE_DIR / "data"
LOGS_DIR            = BASE_DIR / "logs"
ALLOWLIST_PATH      = DATA_DIR / "allowlist.json"
ALLOWLIST_AUDIT_PATH = LOGS_DIR / "allowlist_audit.jsonl"

VALID_IOC_TYPES = {"ip", "domain", "url", "hash"}


class AllowlistManager:
    """
    Manages a persistent, globally-scoped allowlist for false positive IOCs.

    Design:
      - Entries survive across sessions (written to disk immediately on change)
      - Each entry carries: reason, analyst, added_at, optional expires_at
      - Every mutation is appended to an audit log (JSONL) for accountability
      - Expired entries are skipped automatically at check time (not deleted)
    """

    def __init__(
        self,
        allowlist_path: Path = ALLOWLIST_PATH,
        audit_path: Path     = ALLOWLIST_AUDIT_PATH,
        debug: bool          = False
    ):
        self.path       = Path(allowlist_path)
        self.audit_path = Path(audit_path)
        self.debug      = debug
        self.allowlist  = self._load()

    # -- Public API ------------------------------------------------------------

    def is_allowlisted(self, ioc: str, ioc_type: str) -> bool:
        """
        Returns True if ioc is on the allowlist and not expired.
        Logs a debug message explaining the decision.
        """
        ioc = ioc.strip().lower()
        entries = self.allowlist.get(ioc_type, {})

        if ioc not in entries:
            log.debug(f"[Allowlist] MISS  {ioc_type}:{ioc}")
            return False

        entry = entries[ioc]
        expires = entry.get("expires_at")
        if expires:
            now = datetime.now(timezone.utc).isoformat()
            if now > expires:
                log.debug(f"[Allowlist] EXPIRED {ioc_type}:{ioc} (expired {expires})")
                return False

        log.debug(f"[Allowlist] HIT   {ioc_type}:{ioc} - reason: {entry.get('reason')}")
        return True

    def add(
        self,
        ioc: str,
        ioc_type: str,
        reason: str             = "analyst-reviewed",
        analyst: str            = "unknown",
        expires_at: Optional[str] = None
    ) -> bool:
        """
        Add an IOC to the allowlist.
        Returns True if added, False if already present and unchanged.
        """
        ioc = ioc.strip().lower()
        if ioc_type not in VALID_IOC_TYPES:
            log.warning(f"[Allowlist] Invalid IOC type '{ioc_type}' - must be one of {VALID_IOC_TYPES}")
            return False

        if ioc_type not in self.allowlist:
            self.allowlist[ioc_type] = {}

        self.allowlist[ioc_type][ioc] = {
            "reason":     reason,
            "analyst":    analyst,
            "added_at":   datetime.now(timezone.utc).isoformat(),
            "expires_at": expires_at
        }
        self._save()
        self._audit("ADD", ioc, ioc_type, reason, analyst, expires_at)
        exp_note = f" (expires {expires_at})" if expires_at else " (permanent)"
        log.info(f"[Allowlist] + {ioc_type.upper():<7} {ioc}{exp_note}")
        return True

    def remove(self, ioc: str, ioc_type: str, analyst: str = "unknown") -> bool:
        """Remove an IOC from the allowlist. Returns True if removed."""
        ioc = ioc.strip().lower()
        if ioc in self.allowlist.get(ioc_type, {}):
            del self.allowlist[ioc_type][ioc]
            self._save()
            self._audit("REMOVE", ioc, ioc_type, "manually removed", analyst)
            log.info(f"[Allowlist] - {ioc_type.upper():<7} {ioc}")
            return True
        log.warning(f"[Allowlist] Remove: '{ioc}' not found in {ioc_type} allowlist")
        return False

    def list_all(self) -> dict:
        return self.allowlist

    def total_count(self) -> int:
        return sum(len(v) for v in self.allowlist.values())

    def show_audit_log(self, last_n: int = 20) -> None:
        if not self.audit_path.exists():
            print("  No audit log found.")
            return
        lines = self.audit_path.read_text().strip().splitlines()
        if not lines:
            print("  Audit log is empty.")
            return
        subset = lines[-last_n:]
        print(f"\n  {'TIMESTAMP':<32} {'ACTION':<8} {'TYPE':<8} {'IOC':<45} {'ANALYST':<16} REASON")
        print("  " + "-" * 130)
        for line in subset:
            try:
                e = json.loads(line)
                print(
                    f"  {e.get('timestamp','?'):<32} "
                    f"{e.get('action','?'):<8} "
                    f"{e.get('ioc_type','?'):<8} "
                    f"{e.get('ioc','?'):<45} "
                    f"{e.get('analyst','?'):<16} "
                    f"{e.get('reason','')}"
                )
            except json.JSONDecodeError:
                print(f"  [malformed entry] {line}")

    # -- Internal helpers ------------------------------------------------------

    def _load(self) -> dict:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                with open(self.path) as f:
                    data = json.load(f)
                count = sum(len(v) for v in data.values())
                log.debug(f"[Allowlist] Loaded {count} entries from {self.path.name}")
                return data
            except Exception as e:
                log.warning(f"[Allowlist] Load error ({self.path}): {e} - starting empty")
        return {t: {} for t in VALID_IOC_TYPES}

    def _save(self) -> None:
        try:
            with open(self.path, "w") as f:
                json.dump(self.allowlist, f, indent=2)
        except Exception as e:
            log.error(f"[Allowlist] Save failed: {e}")

    def _audit(
        self,
        action: str,
        ioc: str,
        ioc_type: str,
        reason: str,
        analyst: str,
        expires_at: Optional[str] = None
    ) -> None:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp":  datetime.now(timezone.utc).isoformat(),
            "action":     action,
            "ioc":        ioc,
            "ioc_type":   ioc_type,
            "reason":     reason,
            "analyst":    analyst,
            "expires_at": expires_at
        }
        try:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            log.error(f"[Allowlist] Audit write failed: {e}")

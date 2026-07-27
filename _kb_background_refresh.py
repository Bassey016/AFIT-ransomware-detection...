#!/usr/bin/env python3
"""
_kb_background_refresh.py — Detached background KB refresh worker.

Launched by KnowledgeBaseManager._start_background_refresh() via
subprocess.Popen(..., start_new_session=True) (or the Windows equivalent),
so it keeps running after the parent CLI invocation exits. It writes
kb_cache.json and mitre_cache.json for the *next* run to pick up.

Not meant to be run directly, but it's harmless to do so:
    python _kb_background_refresh.py
"""

import sys
import time
from pathlib import Path

# Same fix as ransomware_ti.py's configure_logging(): this process runs
# standalone (that's the point — it survives after the parent CLI exits), so
# it doesn't inherit the parent's logging setup and needs its own guard
# against UnicodeEncodeError on Windows' default cp1252 console/pipe encoding.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

sys.path.insert(0, str(Path(__file__).parent))

from knowledge_base import KnowledgeBaseManager, KB_REFRESH_LOCK, DATA_DIR  # noqa: E402


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    KB_REFRESH_LOCK.touch()
    try:
        mgr = KnowledgeBaseManager(debug=False)
        mgr._fetch_and_enrich()
    except Exception:
        # Best-effort background job — failures here should never surface to
        # the analyst mid-scan. Next 'auto' load will just try again, and
        # 'kb update --force' remains available for an explicit, visible retry.
        pass
    finally:
        try:
            KB_REFRESH_LOCK.unlink()
        except OSError:
            pass


if __name__ == "__main__":
    main()

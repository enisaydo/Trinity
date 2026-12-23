"""İşlem ve dış çağrı kaydı:  logs/trinity-YYYY-MM-DD.jsonl  (bir satır = bir olay) + journalctl için tek satırlık özet

Yalnızca kim / ne / nereye / sonuç / süre yazılır. İstek ve yanıt gövdeleri ile kimlik başlıkları hiç yazılmaz.
"""
from __future__ import annotations

import os
import threading
import time
from datetime import date, timedelta
from pathlib import Path

from .env import ROOT
from .store import append_line, iso_now

LOG_DIR = Path(os.environ.get("LOG_DIR") or ROOT / "logs")
RETENTION = int(os.environ.get("LOG_RETENTION_DAYS", "90") or 0)
_lock = threading.Lock()
_cleaned = 0.0


def log(category: str, action: str, user=None, error=None, **detail) -> None:
    global _cleaned
    row = {"time": iso_now(), "category": category, "action": str(action)[:300], "user": user, "ok": not error,
           **({"error": str(error)[:500]} if error else {}), **{k: v for k, v in detail.items() if v is not None}}
    print(f"[{category}] {row['action']}{' · ' + str(user) if user else ''}{' · HATA: ' + row['error'] if error else ''}", flush=True)
    try:
        with _lock:
            append_line(LOG_DIR / f"trinity-{row['time'][:10]}.jsonl", row)
            if RETENTION > 0 and time.time() - _cleaned > 12 * 3600:
                _cleaned = time.time()
                limit = f"trinity-{(date.today() - timedelta(days=RETENTION)).isoformat()}.jsonl"
                for p in LOG_DIR.glob("trinity-*.jsonl"):
                    if p.name < limit:
                        p.unlink()
    except OSError as e:
        print(f"[log] yazılamadı: {e}", flush=True)

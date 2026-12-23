"""Bağımlılıksız .env yükleyici.

Zaten tanımlı ortam değişkenlerini ezmez (systemd / Podman değerleri önceliklidir).
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Konsol UTF-8 değilse (ör. Windows cp1254) bir günlük satırı uygulamanın işini yarıda kesmesin
for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8", errors="replace")


def _unquote(v: str) -> str:
    return v[1:-1] if len(v) > 1 and v[0] == v[-1] and v[0] in "\"'" else v


def load_env(file: Path | None = None) -> None:
    # Podman --env-file tırnakları değerin parçası sayar: X="a b" → a b
    for k, v in list(os.environ.items()):
        os.environ[k] = _unquote(v)
    file = file or ROOT / ".env"
    if not file.exists():
        return
    for raw in file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = re.sub(r"^export\s+", "", key.strip())
        os.environ.setdefault(key, _unquote(val.strip()))


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def bool_env(name: str) -> bool:
    return bool(re.match(r"^(1|true|yes|on)$", os.environ.get(name, ""), re.I))

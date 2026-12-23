"""Orkestrasyon için API anahtarları   (data/api-keys.json; anahtarın kendisi değil SHA-256 özeti saklanır)

  Authorization: Bearer trn_…     scope: read (okuma) | operate (okuma + tarama başlatma, sonuç bildirme, aksiyon güncelleme)
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time

from . import auth, satellite
from .api import SCOPES
from .errors import ApiError
from .store import iso_now, read_json, write_json

FILE = "api-keys.json"
_lock = threading.RLock()
_used: dict = {}  # id → son yazma zamanı (her istekte diske yazmamak için)


def _all() -> list:
    return read_json(FILE, []) or []


def listing() -> list:
    return [{k: v for k, v in x.items() if k != "hash"} for x in _all()]


def create(body: dict, user=None) -> dict:
    # Giriş kapalıyken üretilen anahtar, giriş sonradan açılsa da geçerli kalırdı
    if not auth.is_enabled() and not satellite.is_demo():
        raise ApiError("Anahtar üretmeden önce girişi açın: .env dosyasında ADMIN_PASSWORD veya LDAP_SERVER tanımlayın")
    name, scope = str(body.get("name") or "").strip()[:60], body.get("scope", "read")
    if not name or scope not in SCOPES:
        raise ApiError("Anahtar için bir ad ve yetki seçin")
    key = "trn_" + secrets.token_urlsafe(32)
    with _lock:
        rows = _all()
        if any(x["name"].lower() == name.lower() for x in rows):
            raise ApiError("Bu adda bir anahtar zaten var")
        rows.append({"id": secrets.token_hex(6), "name": name, "scope": scope, "hash": hashlib.sha256(key.encode()).hexdigest(), "createdAt": iso_now(), "createdBy": user, "lastUsedAt": None})
        write_json(FILE, rows)
    return {"key": key, "items": listing()}


def revoke(kid: str) -> dict:
    with _lock:
        rows = _all()
        if not any(x["id"] == kid for x in rows):
            raise ApiError("Anahtar bulunamadı", 404)
        write_json(FILE, [x for x in rows if x["id"] != kid])
    return {"items": listing()}


def check(header: str):
    """Geçerliyse anahtar kaydı, değilse None"""
    kind, _, key = (header or "").partition(" ")
    if kind.lower() != "bearer" or not key.strip():
        return None
    digest = hashlib.sha256(key.strip().encode()).hexdigest()
    hit = next((x for x in _all() if hmac.compare_digest(x["hash"], digest)), None)
    if hit and time.time() - _used.get(hit["id"], 0) > 60:
        _used[hit["id"]] = time.time()
        with _lock:
            rows = _all()
            for x in rows:
                if x["id"] == hit["id"]:
                    x["lastUsedAt"] = iso_now()
            write_json(FILE, rows)
    return hit

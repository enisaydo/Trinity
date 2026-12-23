"""Orkestrasyona olay bildirimi (webhook)   (data/integrations.json → "webhook", data/events.json)

  scan.completed    tarama bitti; yeni acil CVE'ler ve toplamlar
  scan.failed       tarama başarısız
  patch.requested   yama talebi: hangi açık, hangi sunucular (patchrequests.py); yanıtta bakım penceresi beklenir
  check.completed   sunucu kontrolü bitti; yama işi varsa geçiş kararıyla birlikte

İmza Standard Webhooks biçimindedir (https://www.standardwebhooks.com): webhook-id, webhook-timestamp ve
webhook-signature: v1,base64(HMAC-SHA256(gizli anahtar, "id.timestamp.gövde")). Alıcı aynı id'yi iki kez işlememelidir.
Bildirim ulaşmasa da olaylar GET /events ile okunabilir.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import queue
import secrets
import threading
import time
import uuid
from urllib.parse import urlsplit

from . import logger, satellite
from .errors import ApiError
from .http_client import request
from .store import iso_now, read_json, write_json

FILE, KEEP = "events.json", 200
MASK = satellite.MASK
DELAYS = [0, 5, 30, 120]  # saniye
_lock = threading.RLock()
_queue: queue.Queue = queue.Queue()
_worker = None
on_result: dict = {}  # olay türü → fonksiyon(data, delivery, yanıt gövdesi)
PRIORITY = ("off", "P1", "P2", "P3", "P4")


def get() -> dict:
    return {"url": "", "secret": "", "authorization": "", "insecureTls": False, "requestPriority": "P4", **((read_json(satellite.FILE, {}) or {}).get("webhook") or {})}


def view() -> dict:
    c = get()
    last = next((e for e in rows() if e["delivery"]), None)
    return {**c, "secret": MASK if c["secret"] else "", "authorization": MASK if c["authorization"] else "", "last": {"at": last["at"], "type": last["type"], **last["delivery"]} if last else None}


def _key(secret: str) -> bytes:
    try:
        raw = base64.b64decode(secret[6:] if secret.startswith("whsec_") else "", validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if not 24 <= len(raw) <= 64:
        raise ApiError("İmza anahtarı whsec_ ile başlayan, 24-64 baytlık base64 bir değer olmalı; boş bırakırsanız üretilir")
    return raw


def save(d: dict, user=None) -> dict:
    cur, url, secret, made = get(), str(d.get("url") or "").strip(), str(d.get("secret") or "").strip(), None
    u = urlsplit(url)
    if url and not (u.hostname and not u.username and (u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost")))):
        raise ApiError("Webhook adresi https:// ile başlamalı ve kullanıcı adı/parola içermemeli")
    if secret == MASK:
        if url and cur["secret"] and url != cur["url"]:
            raise ApiError("Webhook adresi değişti; imza anahtarını yeniden girin veya boş bırakıp yenisini üretin")
        secret = cur["secret"]
    auth = str(d.get("authorization") or "").strip()
    if auth == MASK:
        if url and cur["authorization"] and url != cur["url"]:
            raise ApiError("Webhook adresi değişti; Authorization değerini yeniden girin")
        auth = cur["authorization"]
    if len(auth) > 4000 or not auth.isascii() or not (auth.isprintable() or not auth):
        raise ApiError("Authorization değeri tek satır olmalı")
    prio = d.get("requestPriority", cur["requestPriority"])
    if prio not in PRIORITY:
        raise ApiError("Talep önceliği off, P1, P2, P3 veya P4 olmalı")
    if url and not secret:
        secret = made = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    if url:
        _key(secret)
    all_ = read_json(satellite.FILE, {}) or {}
    all_["webhook"] = {"url": url, "secret": secret if url else "", "authorization": auth if url else "", "insecureTls": bool(d.get("insecureTls")), "requestPriority": prio, "updatedAt": iso_now(), "updatedBy": user}
    write_json(satellite.FILE, all_)
    return {**view(), "newSecret": made}


def rows() -> list:
    """En yeni üstte"""
    with _lock:
        return read_json(FILE, []) or []


def _headers(secret: str, event_id: str, ts: int, body: str) -> dict:
    sig = hmac.new(_key(secret), f"{event_id}.{ts}.{body}".encode(), hashlib.sha256).digest()
    return {"content-type": "application/json", "webhook-id": event_id, "webhook-timestamp": str(ts), "webhook-signature": "v1," + base64.b64encode(sig).decode()}


def _post(c: dict, e: dict):
    """Yanıtın JSON gövdesini döndürür"""
    body = json.dumps({k: e[k] for k in ("id", "type", "at", "demo", "data")}, ensure_ascii=False)
    headers = _headers(c["secret"], e["id"], int(time.time()), body)
    if c["authorization"]:
        headers["authorization"] = c["authorization"]
    r = request("webhook", e["type"], c["url"], "POST", headers, body, c["insecureTls"], 15000, follow=False)
    if not 200 <= r["status"] < 300:
        raise RuntimeError(f"HTTP {r['status']}")
    return r["json"]


def test() -> dict:
    c = get()
    if not c["url"]:
        raise ApiError("Önce webhook adresini kaydedin")
    _post(c, {"id": "msg_" + uuid.uuid4().hex, "type": "test", "at": iso_now(), "demo": satellite.is_demo(), "data": {}})
    return {"ok": True}


def _mark(event: dict, delivery: dict, response=None) -> None:
    with _lock:
        all_ = rows()
        for e in all_:
            if e["id"] == event["id"]:
                e["delivery"] = delivery
        write_json(FILE, all_)
    if event["type"] in on_result:
        on_result[event["type"]](event["data"], delivery, response)


def _loop() -> None:
    while True:
        due, n, e = _queue.get()
        try:
            if due > time.monotonic():  # sıradaki yeni olaylar bekleyen yeniden denemenin arkasında kalmasın
                _queue.put((due, n, e))
                time.sleep(.2)
                continue
            c = get()
            if not c["url"]:
                continue
            try:
                res = _post(c, e)
            except Exception as ex:
                again = n + 1 < len(DELAYS)
                _mark(e, {"status": "retrying" if again else "failed", "attempts": n + 1, "error": str(ex)[:200]})
                if again:
                    _queue.put((time.monotonic() + DELAYS[n + 1], n + 1, e))
            else:
                _mark(e, {"status": "delivered", "attempts": n + 1, "error": None}, res)
        except Exception as ex:
            logger.log("olay", "Webhook kuyruğu", error=ex)


def emit(kind: str, data: dict) -> None:
    """Kaydeder ve adres tanımlıysa gönderir; bildirimdeki hata taramayı veya kontrolü bozmaz"""
    global _worker
    try:
        e = {"id": "msg_" + uuid.uuid4().hex, "type": kind, "at": iso_now(), "demo": satellite.is_demo(), "data": data, "delivery": None}
        send = bool(get()["url"])
        if send:
            e["delivery"] = {"status": "retrying", "attempts": 0, "error": None}
        with _lock:
            write_json(FILE, ([e] + rows())[:KEEP])
            if send and _worker is None:
                _worker = threading.Thread(target=_loop, daemon=True, name="webhook")
                _worker.start()
        if send:
            _queue.put((0, 0, e))
    except Exception as ex:
        logger.log("olay", "Olay kaydedilemedi", error=ex)


def recover() -> None:
    """Yeniden başlatmada yarım kalan bildirimler 'gönderiliyor' görünmesin"""
    with _lock:
        all_ = rows()
        stuck = [e for e in all_ if (e["delivery"] or {}).get("status") == "retrying"]
        for e in stuck:
            e["delivery"].update(status="failed", error="Servis yeniden başladı")
        if stuck:
            write_json(FILE, all_)

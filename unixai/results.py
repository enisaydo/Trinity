"""Orkestrasyonun bildirdiği yama sonuçları   (data/results.json)

"success" bildirimi tek başına yeterli sayılmaz: bildirimden SONRA başlayan ilk tarama açığın kapandığını doğrular.
  pending     bildirildi, henüz tarama yok (bu sürede plana yeniden girmez)
  verified    tarama kapandığını gördü
  still_open  başarılı dendi ama açık duruyor (plana yeniden girer)
"""
from __future__ import annotations

import threading
import uuid

from . import logger, satellite
from .errors import ApiError
from .store import iso_now, read_json, write_json

FILE = "results.json"
MAX_BATCH, KEEP = 500, 5000
_lock = threading.RLock()


def rows() -> list:
    """En yeni üstte"""
    with _lock:
        return read_json(FILE, []) or []


def add(body: dict, client, find_host) -> dict:
    items = body.get("results")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        raise ApiError(f"results 1-{MAX_BATCH} kayıtlık bir liste olmalı")
    run, now, new = str(body.get("runId") or uuid.uuid4().hex[:12]).strip()[:120], iso_now(), {}
    for i, r in enumerate(items):  # hepsi geçerli değilse hiçbiri yazılmaz
        at = f"results[{i}]"
        if not isinstance(r, dict) or not r.get("host"):
            raise ApiError(f"{at}: host zorunlu")
        ids = r.get("errata")
        if not isinstance(ids, list) or not ids or not all(isinstance(e, str) and satellite.ADVISORY_RE.match(e) for e in ids):
            raise ApiError(f"{at}: errata, RHSA-2024:4312 biçiminde numaralardan oluşan dolu bir liste olmalı")
        if r.get("status") not in ("success", "failed"):
            raise ApiError(f"{at}: status success veya failed olmalı")
        h = find_host(str(r["host"]))
        if h["id"] in new:
            raise ApiError(f"{at}: {h['name']} aynı istekte iki kez var")
        new[h["id"]] = {"runId": run, "host": h["name"], "hostId": h["id"], "errata": sorted(set(ids)), "status": r["status"], "message": str(r.get("message") or "")[:1000] or None,
                        "rebooted": bool(r.get("rebooted")), "at": now, "by": client, "verification": "pending" if r["status"] == "success" else None, "verifiedAt": None, "stillOpen": []}
    with _lock:
        old = [x for x in rows() if not (x["runId"] == run and x["hostId"] in new)]
        write_json(FILE, (list(new.values()) + old)[:KEEP])
    bad = sum(1 for r in new.values() if r["status"] == "failed")
    logger.log("sonuc", f"{len(new)} sunucu için yama sonucu bildirildi", user=client, runId=run, failed=bad)
    return {"runId": run, "accepted": len(new), "failed": bad}


def pending() -> dict:
    return {f"{r['hostId']}|{e}": "awaiting_verification" for r in rows() if r["verification"] == "pending" for e in r["errata"]}


def latest() -> dict:
    out: dict = {}
    for r in rows():
        out.setdefault(r["hostId"], {k: r[k] for k in ("runId", "status", "message", "at", "verification")})
    return out


def verify(s: dict, started: str) -> None:
    """Tarama bitince: yalnızca tarama başlamadan önce bildirilenler ve bu taramada okunabilen sunucular değerlendirilir"""
    seen = {h["id"]: {e["id"] for e in h["errata"]} for h in s["hosts"] if not h["error"]}
    with _lock:
        all_, changed = rows(), False
        for r in all_:
            if r["verification"] in ("pending", "still_open") and r["at"] < started and r["hostId"] in seen:
                left = sorted(set(r["errata"]) & seen[r["hostId"]])
                r.update(verification="still_open" if left else "verified", stillOpen=left, verifiedAt=s["at"])
                changed = True
        if changed:
            write_json(FILE, all_)

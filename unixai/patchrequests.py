"""Yama talepleri: Trinity orkestrasyona "şu açık var, şu sunuculara geçilmeli" der, bakım penceresini orkestrasyon bildirir
(data/patch_requests.json)

  Tarama bitince henüz talep edilmemiş yamalar için bir talep oluşur ve "patch.requested" olayıyla gönderilir (events.py).
  Pencere iki yoldan gelir: isteğin yanıt gövdesinde veya sonradan POST /patch-requests/{id}/windows ile.

  Sunucu durumu:  waiting    pencere bekleniyor            scheduled  pencere bildirildi     declined  orkestrasyon reddetti
                  done       tarama açığın kapandığını gördü          missed    pencere geçti, açık duruyor (yeniden talep edilir)
                  removed    sunucu artık Satellite'ta yok

Orkestrasyonun biçimi farklıysa yalnızca payload() (giden) ve answer() (gelen) uyarlanır.
"""
from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone

from . import events, logger
from .errors import ApiError
from .store import iso_now, now_local, parse_iso, read_json, write_json

FILE, KEEP, EVENT = "patch_requests.json", 500, "patch.requested"
ACTIVE = ("waiting", "scheduled", "declined")
MAX_DAYS = 31
_lock = threading.RLock()


def rows() -> list:
    """En yeni üstte"""
    with _lock:
        return read_json(FILE, []) or []


def _status(r: dict) -> str:
    st = {h["status"] for h in r["hosts"]}
    return next((s for s in ("waiting", "scheduled", "declined") if s in st), "closed")


def view(r: dict) -> dict:
    return {**r, "status": _status(r)}


def get(rid: str) -> dict:
    r = next((r for r in rows() if r["id"] == rid), None)
    if not r:
        raise ApiError("Yama talebi bulunamadı", 404)
    return r


def _update(rid: str, fn) -> dict:
    with _lock:
        all_ = rows()
        r = next((r for r in all_ if r["id"] == rid), None)
        if not r:
            raise ApiError("Yama talebi bulunamadı", 404)
        fn(r)
        write_json(FILE, all_)
        return r


# ------------------------------------------------------------------
#  Orkestrasyonla konuşulan biçim
# ------------------------------------------------------------------
def payload(r: dict) -> dict:
    """Giden istek: hangi açık, hangi sunucular"""
    return {"requestId": r["id"], "priority": r["priority"], "vulnerabilities": r["vulnerabilities"],
            "hosts": [{k: h[k] for k in ("id", "name", "ip", "os", "wave", "priority", "due", "errata", "rebootSuggested")} for h in r["hosts"]],
            "answer": {"method": "POST", "path": f"/api/v1/patch-requests/{r['id']}/windows", "example": {"windows": [{"start": "2026-12-26T22:00:00+03:00", "end": "2026-12-27T05:00:00+03:00", "hosts": ["web01"]}]}}}


def answer(body) -> dict:
    """Gelen yanıt → {"windows": [{start, end, hosts?, wave?}], "decline": {reason, hosts?} | None};  pencere içermiyorsa boş"""
    if not isinstance(body, dict):
        return {"windows": [], "decline": None}
    wins = body.get("windows")
    if wins is None and ("start" in body or "end" in body):
        wins = [body]
    if wins is not None and not isinstance(wins, list):
        raise ApiError("windows bir liste olmalı")
    return {"windows": wins or [], "decline": body.get("decline")}


# ------------------------------------------------------------------
#  Talep oluşturma ve gönderme
# ------------------------------------------------------------------
def create(s: dict, by, limit=4, wave=None, cve=None):
    """Plandaki, henüz talep edilmemiş yamalar için tek talep; yeni bir şey yoksa None"""
    from . import plan  # plan bu modülü kullanır
    with _lock:
        all_ = rows()
        taken = {(h["id"], e) for r in all_ for h in r["hosts"] if h["status"] in ACTIVE for e in h["errata"]}
        hosts, where = [], {}
        for w in plan.build(s, limit, wave, cve)["waves"]:
            for h in w["hosts"]:
                ids = [e for e in h["errata"] if (h["id"], e) not in taken]
                if not ids:
                    continue
                er = [s["errata"][e] for e in ids]
                hosts.append({"id": h["id"], "name": h["name"], "ip": h["ip"], "os": h["os"], "wave": w["name"], "priority": f"P{min(e['tier'] for e in er)}",
                              "due": min((e["due"] for e in er if e["due"]), default=None), "errata": ids, "rebootSuggested": any(e["reboot"] for e in er), "status": "waiting", "window": None, "reason": None})
                for e in er:
                    for c in e["cves"]:
                        x = where.setdefault(c, {"hosts": [], "errata": set()})
                        x["errata"].add(e["id"])
                        if h["name"] not in x["hosts"]:
                            x["hosts"].append(h["name"])
        if not hosts:
            return None
        vulns = [{"cve": c["id"], "title": c.get("title"), "priority": f"P{c['tier']}", "reasons": c["why"], "knownExploited": bool(c["kev"]), "due": c["due"],
                  "errata": sorted(where[c["id"]]["errata"]), "hosts": where[c["id"]]["hosts"]} for c in sorted((s["cves"][c] for c in where), key=lambda c: (c["tier"], -c["score"], c["id"]))]
        r = {"id": "pr-" + uuid.uuid4().hex[:12], "createdAt": iso_now(), "by": by, "priority": min(h["priority"] for h in hosts), "vulnerabilities": vulns, "hosts": hosts, "delivery": None, "answerError": None}
        write_json(FILE, ([r] + all_)[:KEEP])
    logger.log("talep", f"Yama talebi oluşturuldu: {len(vulns)} CVE, {len(hosts)} sunucu", user=by, request=r["id"])
    return r


def send(r: dict) -> None:
    if events.get()["url"]:
        _update(r["id"], lambda x: x.update(delivery={"status": "retrying", "attempts": 0, "error": None, "at": iso_now()}))
    events.emit(EVENT, payload(r))


def _delivered(data: dict, delivery: dict, response) -> None:
    """events.py her denemeden sonra çağırır; yanıt pencere içeriyorsa işlenir"""
    rid = data["requestId"]
    _update(rid, lambda r: r.update(delivery={**delivery, "at": iso_now()}))
    if delivery["status"] != "delivered":
        return
    try:
        a = answer(response)
        if a["windows"] or a["decline"]:
            respond(rid, response, "orkestrasyon yanıtı")
    except ApiError as e:
        logger.log("talep", "Orkestrasyonun yanıtı işlenemedi", error=e, request=rid)
        _update(rid, lambda r: r.update(answerError=str(e)[:300]))


events.on_result[EVENT] = _delivered


def recover() -> None:
    with _lock:
        all_ = rows()
        stuck = [r for r in all_ if (r["delivery"] or {}).get("status") == "retrying"]
        for r in stuck:
            r["delivery"].update(status="failed", error="Servis yeniden başladı")
        if stuck:
            write_json(FILE, all_)


# ------------------------------------------------------------------
#  Orkestrasyonun yanıtı
# ------------------------------------------------------------------
def _time(v, at) -> datetime:
    try:
        d = parse_iso(str(v))
    except ValueError:
        d = None
    if d is None or d.tzinfo is None:  # saat dilimsiz zaman yanlış saatte yama demektir
        raise ApiError(f"{at} saat dilimiyle verilmeli (ör. 2026-12-26T22:00:00+03:00)")
    return d


def _pick(r: dict, item: dict, at: str) -> list:
    names, wave = item.get("hosts"), item.get("wave")
    if names is None:
        out = [h for h in r["hosts"] if wave in (None, h["wave"])]
        if not out:
            raise ApiError(f"{at}: talepte bu dalgadan sunucu yok: {wave}", 404)
        return out
    if not isinstance(names, list) or not names:
        raise ApiError(f"{at}: hosts dolu bir liste olmalı")
    out = []
    for n in names:
        k = str(n).lower()
        hit = [h for h in r["hosts"] if str(h["id"]) == k or h["name"].lower() == k] or [h for h in r["hosts"] if h["name"].split(".")[0].lower() == k]
        if len(hit) != 1:
            raise ApiError(f"{at}: sunucu bu talepte {'birden fazla kez eşleşiyor' if hit else 'yok'}: {n}", 409 if hit else 404)
        out += hit
    return out


def respond(rid: str, body: dict, by) -> dict:
    """Bakım penceresini (veya reddi) işler; geçersiz bir satır varsa hiçbiri yazılmaz. Yeniden bildirilirse son bildirim geçerlidir."""
    a = answer(body)
    if not a["windows"] and not a["decline"]:
        raise ApiError("windows veya decline gerekli")
    now = datetime.now(timezone.utc)

    def apply(r):
        for i, w in enumerate(a["windows"]):
            at = f"windows[{i}]"
            if not isinstance(w, dict):
                raise ApiError(f"{at}: start ve end gerekli")
            start, end = _time(w.get("start"), at + ".start"), _time(w.get("end"), at + ".end")
            if not start < end or end <= now or end - start > timedelta(days=MAX_DAYS):
                raise ApiError(f"{at}: bitiş başlangıçtan ve şu andan sonra olmalı, pencere {MAX_DAYS} günü geçmemeli")
            hosts = [h for h in _pick(r, w, at) if h["status"] in ACTIVE]
            if not hosts:
                raise ApiError(f"{at}: bu sunucular için talep kapanmış", 409)
            for h in hosts:
                h.update(status="scheduled", reason=None, window={"start": start.isoformat(timespec="minutes"), "end": end.isoformat(timespec="minutes")})
        d = a["decline"]
        if d:
            if not isinstance(d, dict):
                raise ApiError("decline {reason, hosts} biçiminde olmalı")
            for h in _pick(r, d, "decline"):
                if h["status"] in ACTIVE:
                    h.update(status="declined", window=None, reason=str(d.get("reason") or "")[:300] or None)
        r.update(answerError=None, answeredAt=iso_now(), answeredBy=by)

    r = _update(rid, apply)
    logger.log("talep", "Bakım penceresi bildirildi", user=by, request=rid, scheduled=sum(1 for h in r["hosts"] if h["status"] == "scheduled"), declined=sum(1 for h in r["hosts"] if h["status"] == "declined"))
    return view(r)


# ------------------------------------------------------------------
#  Tarama sonrası
# ------------------------------------------------------------------
def sync(s: dict, started: str) -> None:
    """Kapanan ve penceresi geçen sunucuları işaretler, ulaşmamış talepleri yeniden gönderir, yeni yamalar için talep açar"""
    seen, begin = {h["id"]: h for h in s["hosts"]}, parse_iso(started)
    conf = events.get()
    with _lock:
        all_ = rows()
        for r in all_:
            for h in r["hosts"]:
                if h["status"] not in ACTIVE:
                    continue
                cur = seen.get(h["id"])
                if not cur:
                    h["status"] = "removed"
                elif cur["error"]:
                    continue
                elif not set(h["errata"]) & {e["id"] for e in cur["errata"]}:
                    h["status"] = "done"
                elif h["status"] == "scheduled" and parse_iso(h["window"]["end"]) < begin:
                    h["status"] = "missed"
        write_json(FILE, all_)
    if conf["url"]:
        for r in reversed(all_):
            if _status(r) == "waiting" and (r["delivery"] or {}).get("status") in (None, "failed"):
                send(r)
    if conf["requestPriority"] != "off":
        r = create(s, "tarama", int(conf["requestPriority"][1]))
        if r:
            send(r)


def declined() -> dict:
    return {f"{h['id']}|{e}": "declined" for r in rows() for h in r["hosts"] if h["status"] == "declined" for e in h["errata"]}


class Windows:
    """Orkestrasyonun bildirdiği pencereler, sunucu bazında. Pencere bildirilmemişse open None'dır ve hiçbir şeyi durdurmaz."""

    def __init__(self, now=None):
        self.now, self._by = now or now_local(), {}
        for r in rows():
            for h in r["hosts"]:
                if h["status"] == "scheduled":
                    self._by.setdefault(h["id"], []).append((parse_iso(h["window"]["start"]), parse_iso(h["window"]["end"])))

    def status(self, host_id: int) -> dict:
        """{open: true | false | None, reason, openedAt, opensAt, closesAt}"""
        iso = lambda d: d.astimezone(self.now.tzinfo).isoformat(timespec="minutes")
        out, all_ = {"open": None, "reason": "no_window", "openedAt": None, "opensAt": None, "closesAt": None}, sorted(self._by.get(host_id, []))
        cur = [w for w in all_ if w[0] <= self.now < w[1]]
        if cur:
            return {**out, "open": True, "reason": None, "openedAt": iso(cur[0][0]), "closesAt": iso(max(w[1] for w in cur))}
        nxt = [w for w in all_ if w[0] > self.now]
        if nxt:
            return {**out, "open": False, "reason": "outside_window", "opensAt": iso(nxt[0][0]), "closesAt": iso(nxt[0][1])}
        return {**out, "open": False, "reason": "window_ended"} if all_ else out


def summary() -> dict:
    """Özet ekranı: penceresi beklenen sunucular ve sıradaki pencereler"""
    now, groups, waiting, declined_ = now_local(), {}, set(), set()
    for r in rows():
        for h in r["hosts"]:
            if h["status"] == "waiting":
                waiting.add(h["name"])
            elif h["status"] == "declined":
                declined_.add(h["name"])
            elif h["status"] == "scheduled" and parse_iso(h["window"]["end"]) > now:
                groups.setdefault((parse_iso(h["window"]["start"]), parse_iso(h["window"]["end"])), set()).add(h["name"])
    return {"waiting": len(waiting), "declined": len(declined_), "windows": [{"start": a.isoformat(), "end": b.isoformat(), "open": a <= now, "hosts": sorted(v)} for (a, b), v in sorted(groups.items())[:6]]}

"""Tarama: Satellite → istihbarat → öncelik → minor upgrade kararı → aksiyonlar   (data/scan.json, data/history.json)"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch

from . import actions, config, events, intel, lifecycle, logger, metrics, patchrequests, priority, results, satellite
from .errors import ApiError
from .store import day_of, iso_now, now_local, read_json, write_json

FILE, HISTORY = "scan.json", "history.json"
_lock = threading.RLock()
_running = threading.Lock()
_state = {"running": False, "step": None, "done": 0, "total": 0, "error": None, "errorAt": None}
_cache = None


def state() -> dict:
    return dict(_state)


def raw():
    global _cache
    with _lock:
        if _cache is None:
            _cache = read_json(FILE) or {}
        return _cache


def _wave(h: dict, waves: list) -> str:
    """Ortam biliniyorsa yalnızca ortama bakılır; host adındaki rastlantısal 'test' üretimi test dalgasına düşürmesin"""
    text = str(h.get("environment") or h["name"].split(".")[0]).lower()
    return next((w["name"] for w in waves if any(m == "*" or m.lower() in text for m in w["match"])), waves[-1]["name"])


def start(user=None) -> dict:
    if not satellite.is_configured():
        raise ApiError("Önce Satellite bağlantısını girin (Ayarlar → Satellite)")
    if not _running.acquire(blocking=False):
        raise ApiError("Tarama zaten sürüyor", 409)
    _state.update(running=True, step="Satellite'tan sunucular okunuyor", done=0, total=0, error=None)
    threading.Thread(target=_run, args=(user,), daemon=True, name="tarama").start()
    return state()


def _run(user) -> None:
    t0 = time.monotonic()
    try:
        res = _scan(user)
        logger.log("tarama", "Tarama bitti", user=user, hosts=len(res["hosts"]), errata=len(res["errata"]), cves=len(res["cves"]),
                   errors=sum(1 for h in res["hosts"] if h["error"]), durationMs=int((time.monotonic() - t0) * 1000))
    except Exception as e:  # son başarılı tarama korunur
        _state.update(error=str(e)[:400], errorAt=iso_now())
        logger.log("tarama", "Tarama başarısız", user=user, error=e)
        events.emit("scan.failed", {"error": str(e)[:400]})
    finally:
        _state.update(running=False, step=None)
        _running.release()


def _scan(user) -> dict:
    global _cache
    cfg, now = config.get(), iso_now()
    stale_days = satellite.get()["staleDays"]
    prev = raw()
    old_hosts = {h["id"]: h for h in prev.get("hosts", [])}
    hosts = satellite.hosts()
    _state.update(step="Sunucuların eksik errata'ları okunuyor", total=len(hosts))
    errata: dict = {}

    def one(h):
        old = old_hosts.get(h["id"]) or {}
        seen = {e["id"]: e.get("first") for e in old.get("errata", [])}
        try:
            rows, err = satellite.host_errata(h["id"]), None
        except Exception as e:
            rows, err = None, str(e)[:200]
        _state["done"] += 1
        return h, old, seen, rows, err

    out = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        for h, old, seen, rows, err in pool.map(one, hosts):
            h.update(stale=satellite.is_stale(h["lastCheckin"], stale_days), wave=_wave(h, cfg["waves"]), error=err,
                     critical=any(fnmatch(h["name"].lower(), p.lower()) or fnmatch(h["name"].split(".")[0].lower(), p.lower()) for p in cfg["criticalHosts"]))
            if rows is None:  # bu host okunamadı: kapanmış saymamak için eski içerik korunur
                h["errata"] = old.get("errata", [])
                for e in h["errata"]:
                    if e["id"] in prev.get("errata", {}):
                        errata.setdefault(e["id"], {k: v for k, v in prev["errata"][e["id"]].items() if k in ("id", "title", "severity", "issued", "reboot", "cves")})
            else:
                for e in rows:
                    errata.setdefault(e["id"], {k: e[k] for k in ("id", "title", "severity", "issued", "reboot", "cves")})
                h["errata"] = [{"id": e["id"], "ready": e["ready"], "first": seen.get(e["id"]) or now} for e in rows]
            out.append(h)
    if hosts and all(h["error"] for h in out):
        raise ApiError(f"Hiçbir sunucunun errata bilgisi okunamadı: {out[0]['error']}")

    _state.update(step="İstismar bilgisi (CISA KEV, EPSS) güncelleniyor")
    intel.refresh()
    where: dict = {}
    for h in out:
        for e in h["errata"]:
            where.setdefault(e["id"], set()).add(h["id"])
    crit = {h["id"] for h in out if h["critical"]}
    cves: dict = {}
    for e in errata.values():
        for c in e["cves"]:
            x = cves.setdefault(c, {"id": c, "errata": [], "hosts": set(), "severity": e["severity"], "issued": e["issued"]})
            x["errata"].append(e["id"])
            x["hosts"] |= where.get(e["id"], set())
            if priority.RANK.get(e["severity"], 9) < priority.RANK.get(x["severity"], 9):
                x["severity"] = e["severity"]
            x["issued"] = min(filter(None, (x["issued"], e["issued"])), default=None)

    def rate(c, rh):
        lk = intel.lookup(c["id"])
        rh = rh or {}
        sev = satellite.severity(rh.get("severity")) or c["severity"]
        c.update(kev=lk["kev"], epss=lk["epss"], cvss=rh.get("cvss"), vector=rh.get("vector"), title=rh.get("title"), cwe=rh.get("cwe"), rated=sev,
                 **priority.assess(sev, c["issued"], cfg["sla"], lk["kev"], lk["epss"], rh.get("cvss"), rh.get("vector"),
                                   len(c["hosts"]), len(out), len(c["hosts"] & crit)))

    for c in cves.values():
        rate(c, None)
    _state.update(step="Red Hat CVE ayrıntıları okunuyor", done=0, total=0)
    ranked = sorted(cves.values(), key=lambda c: (c["tier"], -c["score"]))
    for cid, rh in intel.redhat_many([c["id"] for c in ranked]).items():
        rate(cves[cid], rh)

    _state.update(step="Aksiyonlar hazırlanıyor")
    for e in errata.values():
        own = priority.assess(e["severity"], e["issued"], cfg["sla"], hosts=len(where.get(e["id"], ())), total=len(out), critical_hosts=len(where.get(e["id"], set()) & crit))
        best = min((cves[c] for c in e["cves"]), key=lambda c: (c["tier"], -c["score"]), default=None)
        top = best if best and (best["tier"], -best["score"]) <= (own["tier"], -own["score"]) else own
        due = min(filter(None, [own["due"]] + [cves[c]["due"] for c in e["cves"]]), default=None)
        late = max([own["lateDays"]] + [cves[c]["lateDays"] for c in e["cves"]])
        e.update(tier=top["tier"], score=top["score"], why=top["why"], topCve=best["id"] if best else None, due=due, lateDays=late, hosts=len(where.get(e["id"], ())),
                 kev=any(cves[c]["kev"] for c in e["cves"]))
    for h in out:
        h["minor"] = lifecycle.decide(h["os"], cfg["extendedSupport"], h["releaseLock"], cfg["extraReleases"])
        tiers = [errata[e["id"]]["tier"] for e in h["errata"]]
        h["tier"] = min(tiers, default=None)
        h["counts"] = {str(t): tiers.count(t) for t in (1, 2, 3, 4)}
        h["score"] = round(sum(errata[e["id"]]["score"] for e in h["errata"]), 1)
    for c in cves.values():
        c["hosts"] = sorted(c["hosts"])
    res = {"at": iso_now(), "by": user, "hosts": out, "errata": errata, "cves": cves, "intel": intel.status(), "demo": satellite.is_demo()}
    with _lock:
        write_json(FILE, res)
        _cache = res
    acts = actions.sync(res)
    results.verify(res, now)
    _history(res, acts)
    closed, before = metrics.record(prev, res), {c["id"] for c in prev.get("cves", {}).values() if c["tier"] == 1}
    urgent = sorted((c for c in cves.values() if c["tier"] == 1 and c["id"] not in before), key=lambda c: -c["score"])
    events.emit("scan.completed", {"scannedAt": res["at"], "totals": totals(res), "closedFixes": closed, "newUrgentCount": len(urgent),
                                   "newUrgent": [{"cve": c["id"], "title": c.get("title"), "reasons": c["why"], "due": c["due"], "hostsAffected": len(c["hosts"])} for c in urgent[:50]]})
    patchrequests.sync(res, now)
    return res


def _history(res, acts) -> None:
    rows = [r for r in read_json(HISTORY, []) or [] if r["date"] != day_of()]
    t = totals(res)
    rows.append({"date": day_of(), "p1": t["tiers"]["1"], "p2": t["tiers"]["2"], "errata": t["errata"], "vulnerable": t["vulnerable"], "hosts": t["hosts"], "actions": len(acts)})
    write_json(HISTORY, rows[-400:])


def totals(s: dict) -> dict:
    hosts, errata = s.get("hosts", []), s.get("errata", {})
    return {"hosts": len(hosts), "vulnerable": sum(1 for h in hosts if h["errata"]), "errata": len(errata), "cves": len(s.get("cves", {})),
            "tiers": {str(t): sum(1 for e in errata.values() if e["tier"] == t) for t in (1, 2, 3, 4)},
            "kev": sum(1 for c in s.get("cves", {}).values() if c["kev"]), "late": sum(1 for e in errata.values() if e["lateDays"]),
            "stale": sum(1 for h in hosts if h["stale"]), "errors": sum(1 for h in hosts if h["error"])}


# ------------------------------------------------------------------
#  Ekranlar
# ------------------------------------------------------------------
def _host_row(h: dict) -> dict:
    return {**{k: h.get(k) for k in ("id", "name", "ip", "os", "environment", "contentView", "lastCheckin", "stale", "wave", "critical", "error", "minor", "tier", "counts", "score")},
            "errata": len(h["errata"]), "ready": sum(1 for e in h["errata"] if e["ready"])}


def host_order(h):
    return (h["tier"] or 9, not h["critical"], -h["score"], h["name"])


def overview() -> dict:
    s = raw()
    base = {"configured": satellite.is_configured(), "demo": satellite.is_demo(), "state": state(), "scanned": bool(s)}
    if not s:
        return base
    hosts = s["hosts"]
    dec = {k: [h for h in hosts if h["minor"]["decision"] == k] for k in ("upgrade", "plan", "major", "stay", "unknown")}
    names = {h["id"]: h["name"] for h in hosts}
    top = sorted(s["cves"].values(), key=lambda c: (c["tier"], -c["score"]))[:8]
    groups: dict = {}
    for h in dec["upgrade"] + dec["plan"] + dec["major"]:
        g = groups.setdefault((h["minor"]["current"], h["minor"]["target"]), {"from": h["minor"]["current"], "to": h["minor"]["target"], "decision": h["minor"]["decision"],
                                                                                "reason": h["minor"]["reason"], "hosts": 0})
        g["hosts"] += 1
    return {**base, "at": s["at"], "by": s["by"], "intel": s["intel"], "totals": totals(s), "history": (read_json(HISTORY, []) or [])[-30:],
            "top": [{**{k: c.get(k) for k in ("id", "title", "tier", "why", "rated", "kev", "epss", "due", "lateDays")}, "hosts": len(c["hosts"]),
                     "sample": [names.get(i) for i in c["hosts"][:3]]} for c in top],
            "minor": {"counts": {k: len(v) for k, v in dec.items()}, "groups": sorted(groups.values(), key=lambda g: -g["hosts"])},
            "hosts": [_host_row(h) for h in sorted([h for h in hosts if h["errata"]], key=host_order)[:8]], "actions": actions.summary(), "report": metrics.report(s), "patchRequests": patchrequests.summary()}


def cve_list() -> list:
    s = raw()
    ready = {}
    for h in s.get("hosts", []):
        for e in h["errata"]:
            ready.setdefault(e["id"], set())
            if e["ready"]:
                ready[e["id"]].add(h["id"])
    return [{**{k: c.get(k) for k in ("id", "title", "tier", "score", "why", "rated", "cvss", "epss", "kev", "due", "lateDays", "errata")}, "hosts": len(c["hosts"]),
             "ready": len(set().union(*[ready.get(e, set()) for e in c["errata"]]))}
            for c in sorted(s.get("cves", {}).values(), key=lambda c: (c["tier"], -c["score"], c["id"]))]


def cve_detail(cve: str) -> dict:
    """Açık listesinde olmayan CVE de sorulabilir: 'bundan etkileniyor muyuz?'"""
    cve = str(cve or "").strip().upper()
    if not satellite.CVE_RE.match(cve):
        raise ApiError("Geçersiz CVE numarası (ör. CVE-2024-6387)")
    s = raw()
    c = s.get("cves", {}).get(cve)
    rh = intel.redhat(cve) or {}
    out = {"id": cve, "open": bool(c), "scannedAt": s.get("at"), "redhat": None if rh.get("error") else rh or None, "redhatError": rh.get("error"),
           "vectorText": intel.explain_vector(rh.get("vector")), "links": {"redhat": f"https://access.redhat.com/security/cve/{cve}"}}
    if not c:
        lk = intel.lookup(cve)
        out.update(kev=lk["kev"], epss=lk["epss"], hosts=[], errata=[], rated=satellite.severity(rh.get("severity")))
        try:
            out["errata"] = satellite.errata_for_cve(cve)
        except ApiError as e:
            out["satelliteError"] = str(e)
        return out
    ids = set(c["errata"])
    out.update({k: v for k, v in c.items() if k not in ("hosts", "errata")})
    out["errata"] = [s["errata"][i] for i in c["errata"]]
    out["hosts"] = [{**_host_row(h), "fix": [{"id": e["id"], "ready": e["ready"]} for e in h["errata"] if e["id"] in ids]}
                    for h in sorted(s["hosts"], key=host_order) if ids & {e["id"] for e in h["errata"]}]
    return out


def host_list() -> list:
    return [_host_row(h) for h in sorted(raw().get("hosts", []), key=host_order)]


def host_detail(host_id: int):
    s = raw()
    h = next((h for h in s.get("hosts", []) if h["id"] == host_id), None)
    if not h:
        raise ApiError("Sunucu son taramada yok", 404)
    rows = sorted(({**s["errata"][e["id"]], "ready": e["ready"], "first": e["first"]} for e in h["errata"]), key=lambda e: (e["tier"], -e["score"]))
    return {**_host_row(h), "releaseLock": h["releaseLock"], "items": rows}


def start_scheduler() -> None:
    def loop():
        last = None
        while True:
            time.sleep(20)
            try:
                sc, now = config.get()["schedule"], now_local()
                if sc["enabled"] and now.strftime("%H:%M") == sc["time"] and last != now.date() and satellite.is_configured():
                    last = now.date()
                    start("zamanlayıcı")
            except Exception as e:
                logger.log("tarama", "Zamanlayıcı", error=e)

    threading.Thread(target=loop, daemon=True, name="zamanlayici").start()

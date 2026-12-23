"""Sunucu kontrolleri   (data/checks.json, ölçümler data/snapshots/)

  before  yama öncesi ölçüm: sunucu yamaya hazır mı?       after  aynı runId'nin öncesiyle karşılaştırma
  now     tek seferlik durum kontrolü                       watch  periyodik izleme: son ölçümle karşılaştırma
"""
from __future__ import annotations

import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch

from . import anomaly, config, diagnose, events, logger, patchrequests, plan, remote, satellite, scan, verify
from .errors import ApiError
from .store import iso_now, read_json, write_json, parse_iso

FILE, KEEP = "checks.json", 300
PHASES = ("before", "after", "now")
RETRY, SETTLE = 20, 300  # saniye: ulaşılamayan sunucuyu deneme aralığı, açılıştan sonra servislere tanınan süre
_lock = threading.RLock()


def rows() -> list:
    with _lock:
        return read_json(FILE, []) or []


def get(cid: str) -> dict:
    c = next((c for c in rows() if c["id"] == cid), None)
    if not c:
        raise ApiError("Kontrol bulunamadı", 404)
    return c


def _save(c: dict) -> None:
    with _lock:
        old = rows()
        write_json(FILE, [c if x["id"] == c["id"] else x for x in old] if any(x["id"] == c["id"] for x in old) else ([c] + old)[:KEEP])


def snapshots(host_id) -> dict:
    return read_json(f"snapshots/{int(host_id)}.json", {}) or {}


def _store(host_id, snap, phase, run) -> None:
    """Her sunucuda son 5 yama işinin öncesi ve sonrası saklanır"""
    with _lock:
        d = snapshots(host_id)
        d["last"] = snap
        if run and phase in ("before", "after"):
            d[phase] = dict(list({**{k: v for k, v in d.get(phase, {}).items() if k != run}, run: snap}.items())[-5:])
        write_json(f"snapshots/{int(host_id)}.json", d)


def recover() -> None:
    for c in rows():
        if c["status"] == "running":
            for h in c["hosts"]:
                if h["verdict"] is None:
                    h.update(verdict="unknown", error="Servis yeniden başladı")
            c.update(status="interrupted", finishedAt=iso_now())
            _save(c)


def _targets(body, s, find_host, run, phase) -> list:
    hosts, wave, cve, prio = (body.get(k) for k in ("hosts", "wave", "cve", "priority"))
    if hosts is not None:
        if not isinstance(hosts, list) or not hosts:
            raise ApiError("hosts dolu bir liste olmalı")
        return list({h["id"]: h for h in (find_host(str(x)) for x in hosts)}.values())
    if cve or prio:
        if prio not in (None, "P1", "P2", "P3", "P4"):
            raise ApiError("priority P1, P2, P3 veya P4 olmalı")
        ids = {h["id"] for w in plan.build(s, int((prio or "P4")[1]), wave, str(cve).upper() if cve else None)["waves"] for h in w["hosts"]}
        return [h for h in s["hosts"] if h["id"] in ids]
    if phase == "after" and run:
        ids = {h["id"] for c in rows() if c["runId"] == run and c["phase"] == "before" for h in c["hosts"]}
        return [h for h in s["hosts"] if h["id"] in ids and wave in (None, h["wave"])]
    if wave:
        return [h for h in s["hosts"] if h["wave"] == wave]
    raise ApiError("Kapsam belirtin: hosts, wave, cve veya priority")


def start(body: dict, client, s: dict, find_host) -> dict:
    phase, run = body.get("phase"), str(body.get("runId") or "").strip()[:120] or None
    if phase not in PHASES:
        raise ApiError(f"phase şunlardan biri olmalı: {', '.join(PHASES)}")
    if phase == "after" and not run:
        raise ApiError("after için, before çağrısında kullanılan runId gerekli")
    try:
        wait = int(body.get("waitMinutes", 10 if phase == "after" else 0))
    except (TypeError, ValueError):
        wait = -1
    if not 0 <= wait <= 60:
        raise ApiError("waitMinutes 0-60 arasında bir tam sayı olmalı")
    target = str(body.get("targetRelease") or "").strip() or None
    if target and (phase != "before" or not re.match(r"^\d{1,2}\.\d{1,2}$", target)):
        raise ApiError("targetRelease yalnızca before çağrısında ve 9.9 biçiminde verilir")
    if not remote.is_configured():
        raise ApiError("Sunucu bağlantısı tanımlı değil (Ayarlar → Sunucu bağlantısı)")
    hosts = _targets(body, s, find_host, run, phase)
    if not hosts:
        raise ApiError("Bu kapsamda sunucu yok", 409)
    ids = {h["id"] for h in hosts}
    with _lock:
        same = [c for c in rows() if run and c["runId"] == run]
        for c in same:  # yinelenen istek ikinci bir ölçüm başlatmasın
            if c["status"] == "running" and c["phase"] == phase and {h["id"] for h in c["hosts"]} == ids:
                return c
        if phase == "before" and any(c["phase"] == "after" and ids & {h["id"] for h in c["hosts"]} for c in same):
            raise ApiError("Bu runId için yama sonrası ölçüm yapılmış; önceki ölçümün üzerine yazılamaz. Yeni bir runId kullanın", 409)
        cve = str(body.get("cve") or "").upper()
        goals = {}
        for h in hosts:
            if phase == "after":  # hedef, yama öncesinde belirlenir: tarama arada yenilenmiş olabilir
                goals[h["id"]] = next((x["errata"] for c in same if c["phase"] == "before" for x in c["hosts"] if x["id"] == h["id"]), [])
            elif phase == "before":
                goals[h["id"]] = [{"id": e["id"], "cves": s["errata"][e["id"]]["cves"]} for e in h["errata"]
                                  if e["ready"] and (not cve or cve in s["errata"][e["id"]]["cves"]) and s["errata"][e["id"]]["tier"] <= int((body.get("priority") or "P4")[1])]
        return _launch(phase, run or (uuid.uuid4().hex[:12] if phase == "before" else None), hosts, client, wait, goals, target or next((c.get("targetRelease") for c in same if c["phase"] == "before" and ids & {h["id"] for h in c["hosts"]}), None))


def _launch(phase, run, hosts, client, wait, goals=None, target=None) -> dict:
    c = {"id": uuid.uuid4().hex[:12], "runId": run, "phase": phase, "targetRelease": target, "status": "running", "by": client, "startedAt": iso_now(), "finishedAt": None,
         "hosts": [{"id": h["id"], "name": h["name"], "wave": h["wave"], "verdict": None, "error": None, "baselineAt": None, "errata": (goals or {}).get(h["id"], []), "fixes": [], "findings": [], "changes": {}, "diagnosis": [], "diagnosisError": None}
                   for h in hosts]}
    _save(c)
    logger.log("kontrol", f"{phase} kontrolü başladı: {len(hosts)} sunucu", user=client, check=c["id"], runId=run)
    threading.Thread(target=_work, args=(c, wait), daemon=True, name="kontrol").start()
    return c


def _work(c, wait) -> None:
    cfg = config.get()["checks"]
    try:
        need = {}
        for eid in sorted({e["id"] for h in c["hosts"] for e in h["errata"]}):
            try:
                need[eid] = satellite.errata_packages(eid)
            except ApiError as e:
                need[eid] = []
                logger.log("kontrol", f"{eid} paket listesi alınamadı", error=e)
        with ThreadPoolExecutor(max_workers=remote.get()["parallel"]) as pool:
            list(pool.map(lambda h: _host(c, h, cfg, wait, need), c["hosts"]))
    finally:
        c.update(status="finished", finishedAt=iso_now())
        _save(c)
        n = lambda v: sum(1 for h in c["hosts"] if h["verdict"] == v)
        logger.log("kontrol", f"{c['phase']} kontrolü bitti", user=c["by"], check=c["id"], critical=n("critical"), warning=n("warning"), unreachable=n("unreachable"))
        if c["phase"] != "watch" or n("critical") or n("warning"):
            events.emit("check.completed", {"checkId": c["id"], "runId": c["runId"], "phase": c["phase"], "verdicts": {v: n(v) for v in ("ok", "warning", "critical", "unreachable", "unknown")},
                                            "problems": [{"host": h["name"], "verdict": h["verdict"], "reasons": [f["title"] for f in h["findings"] if f["severity"] == "critical"][:10] or ([h["error"]] if h["error"] else [])}
                                                         for h in c["hosts"] if h["verdict"] not in ("ok", "warning")][:50], "gate": _decision(c)})


def _decision(c):
    try:
        g = gate(c["runId"]) if c["runId"] else None
    except ApiError:  # öncesi olmayan iş
        g = None
    return {k: g[k] for k in ("decision", "reason", "nextWave", "nextHosts", "opensAt")} if g else None


def _host(c, h, cfg, wait, need) -> None:
    end = time.monotonic() + wait * 60
    saved = snapshots(h["id"])
    base = (saved.get("before") or {}).get(c["runId"]) if c["phase"] == "after" else saved.get("last") if c["phase"] == "watch" else None
    required = [x if "." in x else x + ".service" for r in cfg["requiredServices"] if fnmatch(h["name"].lower(), r["match"].lower()) or fnmatch(h["name"].split(".")[0].lower(), r["match"].lower()) for x in r["services"]]
    while True:
        try:
            snap = remote.collect(h["name"])
            fixes = [verify.erratum(e["id"], e["cves"], need.get(e["id"]), snap, base) for e in h["errata"]]
            found = anomaly.evaluate(snap, base, c["phase"], required, cfg["ignore"], fixes, c.get("targetRelease"))
            h.update(verdict=anomaly.verdict(found), error=None, findings=found, baselineAt=base["at"] if base else None, fixes=fixes, changes=_count(anomaly.changes(snap, base)) if base else {})
            again = h["verdict"] == "critical" and (snap["uptime"] or SETTLE) < SETTLE  # yeni açılmış: servisler hâlâ kalkıyor olabilir
        except remote.RemoteError as e:
            snap, again = None, True
            h.update(verdict="unreachable", error=str(e))
        except Exception as e:
            snap, again = None, False
            h.update(verdict="unknown", error=f"Beklenmeyen hata: {str(e)[:200]}")
        if not again or time.monotonic() + RETRY > end:
            break
        time.sleep(RETRY)
    broken = diagnose.units(h["findings"]) if snap and base else []
    if broken:
        try:
            h["diagnosis"] = diagnose.build(remote.inspect(h["name"], broken), anomaly.changes(snap, base))
        except Exception as e:  # inceleme yapılamasa da bulgular geçerlidir
            h["diagnosisError"] = str(e)[:200]
    if snap:
        _store(h["id"], snap, c["phase"], c["runId"])
        if c["phase"] == "after" and not base:
            h.update(verdict="unknown", error="Bu runId için yama öncesi ölçüm yok; karşılaştırılamadı")
    _save(c)


def _count(rows) -> dict:
    out: dict = {}
    for x in rows:
        out[x["area"]] = out.get(x["area"], 0) + 1
    return out


def compare(run: str, host: dict) -> dict:
    """Bir sunucunun yama öncesi ve sonrası snapshot'ı yan yana"""
    d = snapshots(host["id"])
    b, a = (d.get("before") or {}).get(run), (d.get("after") or {}).get(run)
    if not b:
        raise ApiError("Bu sunucunun bu yama işi için yama öncesi snapshot'ı yok", 404)
    last = {}
    for c in reversed(rows()):
        for h in c["hosts"] if c["runId"] == run else ():
            if h["id"] == host["id"]:
                last[c["phase"]] = h
    now = last.get("after") if a else last.get("before")
    now = now or {"verdict": None, "fixes": [], "findings": []}
    return {"runId": run, "host": host["name"], "hostId": host["id"], "beforeAt": b["at"], "afterAt": a["at"] if a else None, "verdict": now["verdict"], "error": now.get("error"), "diagnosis": now.get("diagnosis", []), "diagnosisError": now.get("diagnosisError"), "findings": now["findings"],
            "fixes": now["fixes"], "metrics": anomaly.metrics(a or b, b), "changes": anomaly.changes(a, b) if a else []}


def summary(run: str) -> dict:
    """Yama işinin özeti: hangi sunucuda ne kapandı, ne değişti"""
    mine = [c for c in reversed(rows()) if c["runId"] == run]
    if not mine:
        raise ApiError("Bu runId için kontrol yok", 404)
    hosts: dict = {}
    for c in mine:
        for h in c["hosts"]:
            x = hosts.setdefault(h["id"], {"id": h["id"], "name": h["name"], "wave": h["wave"], "before": None, "after": None, "fixes": {}, "changes": {}})
            x[c["phase"]] = h["verdict"]
            if c["phase"] == "after":
                x.update(fixes={e["errata"]: e["status"] for e in h["fixes"]}, changes=h["changes"])
    st = [v for h in hosts.values() for v in h["fixes"].values()]
    return {"runId": run, "fixes": {k: st.count(k) for k in ("fixed", "reboot_needed", "not_fixed", "not_installed", "unknown")}, "hosts": list(hosts.values())}


def packages(run: str) -> dict:
    """İşteki bütün sunucularda değişen bütün paketler, eski ve yeni sürümüyle (yalnızca zafiyetle ilgili olanlar değil)"""
    s = summary(run)
    groups, waiting = {}, []
    for h in s["hosts"]:
        d = snapshots(h["id"])
        b, a = (d.get("before") or {}).get(run), (d.get("after") or {}).get(run)
        if not b or not a:
            waiting.append(h["name"])
            continue
        fix = {p["name"] for c in rows() if c["runId"] == run and c["phase"] == "after" for x in c["hosts"] if x["id"] == h["id"] for e in x["fixes"] for p in e["packages"]}
        for c in anomaly.changes(a, b):
            if c["area"] == "package":
                g = groups.setdefault((c["item"], c["before"], c["after"]), {"name": c["item"], "before": c["before"], "after": c["after"], "change": c["change"], "security": False, "hosts": []})
                g["hosts"].append(h["name"])
                g["security"] = g["security"] or c["item"] in fix
    order = {"removed": 0, "downgraded": 1, "added": 2, "updated": 3}
    return {"runId": run, "notCompared": waiting, "items": sorted(groups.values(), key=lambda g: (order[g["change"]], g["name"], str(g["after"])))}


def gate(run: str) -> dict:
    """Orkestrasyon sonraki dalgaya geçsin mi?  proceed | wait | stop | done"""
    mine = [c for c in reversed(rows()) if c["runId"] == run]  # eskiden yeniye: aynı sunucunun son ölçümü geçerli
    if not any(c["phase"] == "before" for c in mine):
        raise ApiError("Bu runId için yama öncesi kontrol yok", 404)
    pre, post, first = {}, {}, {}
    for c in mine:
        for h in c["hosts"]:
            (pre if c["phase"] == "before" else post)[h["id"]] = h
            if c["phase"] == "after":
                first.setdefault(h["wave"], parse_iso(c["startedAt"]))
    cfg = config.get()
    order, cal = [w["name"] for w in cfg["waves"]], patchrequests.Windows()
    names = sorted({h["wave"] for h in pre.values()}, key=lambda w: (order.index(w) if w in order else 99, w))
    brief = lambda h: {"id": h["id"], "name": h["name"], "wave": h["wave"], "verdict": h["verdict"], "reasons": [f["title"] for f in h["findings"] if f["severity"] == "critical"] or ([h["error"]] if h["error"] else [])}
    ready = {i for i, h in pre.items() if h["verdict"] in ("ok", "warning")}
    out = {"runId": run, "decision": "done", "reason": "Tüm dalgalar kontrol edildi, anomali yok.", "nextWave": None, "nextHosts": [], "opensAt": None, "problems": [], "notReady": [brief(h) for i, h in pre.items() if i not in ready and h["verdict"]],
           "waves": [{"name": w, "hosts": sum(1 for h in pre.values() if h["wave"] == w), "ready": sum(1 for i in ready if pre[i]["wave"] == w),
                      "checkedAfter": sum(1 for h in post.values() if h["wave"] == w and h["verdict"])} for w in names]}
    bad = [brief(h) for h in post.values() if h["verdict"] not in ("ok", "warning", None)]
    if bad:
        return {**out, "decision": "stop", "reason": f"{len(bad)} sunucuda yama sonrası sorun var.", "problems": bad}
    if any(c["status"] == "running" for c in mine):
        return {**out, "decision": "wait", "reason": "Kontrol sürüyor."}
    for w in names:
        left = [(pre[i], cal.status(i)) for i in ready if pre[i]["wave"] == w and i not in post]
        # dalganın kalanı uygulanırken penceresi kapalı olanlar ayrı sıra bekler
        due = [h for h, s in left if s["open"] is not False and not (w in first and s["openedAt"] and parse_iso(s["openedAt"]) > first[w])]
        if due and w in first:
            return {**out, "decision": "wait", "reason": f"{w} dalgasında {len(due)} sunucu yama sonrası kontrol edilmedi.", "nextWave": w}
        opens = min((s["opensAt"] for _, s in left if s["opensAt"]), default=None)
        if left and all(s["open"] is False for _, s in left):
            why = "bakım penceresi kapalı" if opens else "bakım penceresi sona erdi, yeni pencere gerekiyor"
            return {**out, "decision": "wait", "reason": f"{w} dalgasında {why}." + (f" Açılış: {parse_iso(opens):%d.%m.%Y %H:%M}." if opens else ""), "nextWave": w, "opensAt": opens}
        left = [h for h, s in left if s["open"] is not False]
        if left:
            return {**out, "decision": "proceed", "reason": f"{w} dalgasına geçilebilir.", "nextWave": w, "nextHosts": sorted(h["name"] for h in left), "opensAt": opens}
    return out if post else {**out, "decision": "stop", "reason": "Yamaya hazır sunucu yok."}


def start_watch() -> None:
    def loop():
        last = time.monotonic()
        while True:
            time.sleep(60)
            try:
                hours = config.get()["checks"]["watchHours"]
                if hours and time.monotonic() - last >= hours * 3600 and remote.is_configured():
                    last = time.monotonic()
                    hosts = [h for h in scan.raw().get("hosts", []) if not h["stale"]]
                    if hosts:
                        _launch("watch", None, hosts, "zamanlayıcı", 0)
            except Exception as e:
                logger.log("kontrol", "Periyodik izleme", error=e)

    threading.Thread(target=loop, daemon=True, name="izleme").start()

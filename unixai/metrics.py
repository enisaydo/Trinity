"""Yama sürecinin ölçümleri: açıklar ne kadar sürede kapanıyor, süreye uyuluyor mu?   (data/closed.json)

Bir açık, art arda iki taramada da okunabilen sunucuda ikinci taramada görünmüyorsa kapanmış sayılır.
Süre, Trinity'nin açığı ilk gördüğü andan ölçülür; Trinity kurulmadan önceki bekleme bu süreye girmez.
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from statistics import median

from .store import parse_iso, read_json, write_json

FILE, KEEP = "closed.json", 50000
_lock = threading.RLock()


def record(prev: dict, cur: dict) -> int:
    now, new = {h["id"]: h for h in cur["hosts"]}, []
    for h in prev.get("hosts", []):
        n = now.get(h["id"])
        if not n or n["error"]:
            continue
        left = {e["id"] for e in n["errata"]}
        for e in h["errata"]:
            x = prev["errata"].get(e["id"])
            if x and e["id"] not in left:
                new.append({"host": h["name"], "wave": h["wave"], "errata": e["id"], "tier": x["tier"], "first": e["first"], "closed": cur["at"], "due": x.get("due")})
    if new:
        with _lock:
            write_json(FILE, (new + (read_json(FILE, []) or []))[:KEEP])
    return len(new)


def _days(r) -> float:
    return max(0.0, (parse_iso(r["closed"]) - parse_iso(r["first"])).total_seconds() / 86400)


def _sum(rows: list) -> dict:
    d = [_days(r) for r in rows]
    dated = [r for r in rows if r["due"]]
    return {"closed": len(rows), "meanDays": round(sum(d) / len(d), 1) if d else None, "medianDays": round(median(d), 1) if d else None,
            "onTimePercent": round(100 * sum(1 for r in dated if r["closed"][:10] <= r["due"]) / len(dated)) if dated else None}


def report(s: dict, days: int = 90) -> dict:
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = [r for r in read_json(FILE, []) or [] if r["closed"] >= since]
    open_ = [(s["errata"][e["id"]], h) for h in s["hosts"] for e in h["errata"]]

    def opened(items):
        late = sum(1 for e, _ in items if e["lateDays"])
        return {"open": len(items), "overdue": late, "withinSlaPercent": round(100 * (len(items) - late) / len(items)) if items else None}

    return {"days": days, "total": {**_sum(rows), **opened(open_)},
            "byPriority": [{"priority": f"P{t}", **_sum([r for r in rows if r["tier"] == t]), **opened([x for x in open_ if x[0]["tier"] == t])} for t in (1, 2, 3, 4)],
            "byWave": [{"wave": w, **_sum([r for r in rows if r["wave"] == w]), **opened([x for x in open_ if x[1]["wave"] == w])} for w in sorted({h["wave"] for h in s["hosts"]} | {r["wave"] for r in rows})]}


def prometheus(s: dict, t: dict, state: dict) -> str:
    r, out = report(s, 30) if s else None, []

    def put(name, text, rows):
        rows = [(labels, v) for labels, v in rows if v is not None]
        if rows:
            out.extend([f"# HELP trinity_{name} {text}", f"# TYPE trinity_{name} gauge"] + [f"trinity_{name}{labels} {v}" for labels, v in rows])

    put("scan_failed", "Son tarama basarisiz (1) veya basarili (0)", [("", int(bool(state["error"])))])
    if s:
        prio = lambda k: [(f'{{priority="{p["priority"]}"}}', p[k]) for p in r["byPriority"]]
        put("last_scan_timestamp_seconds", "Son basarili taramanin zamani", [("", int(parse_iso(s["at"]).timestamp()))])
        put("hosts", "Sunucu sayisi", [('{state="total"}', t["hosts"]), ('{state="vulnerable"}', t["vulnerable"]), ('{state="stale"}', t["stale"]), ('{state="unreadable"}', t["errors"])])
        put("open_fixes", "Bekleyen guvenlik guncellemesi (sunucu x errata)", prio("open"))
        put("overdue_fixes", "Kapatma suresi gecen (sunucu x errata)", prio("overdue"))
        put("known_exploited_cves", "Acik olan, sahada istismar edilen CVE", [("", t["kev"])])
        put("closed_fixes_30d", "Son 30 gunde kapanan", prio("closed"))
        put("mean_days_to_fix_30d", "Son 30 gunde kapananlarin ortalama suresi, gun", prio("meanDays"))
    return "\n".join(out) + "\n"

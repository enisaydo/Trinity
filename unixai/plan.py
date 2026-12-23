"""Yama planı: hangi sunucuya, hangi sırayla, hangi errata. Uygulamayı yama geçen sistem yapar."""
from __future__ import annotations

import hashlib
import json

from . import actions, config, patchrequests, results, scan
from .errors import ApiError


def build(s: dict, limit: int = 4, wave=None, cve=None, open_now=False) -> dict:
    """limit: en düşük öncelik (2 → P1 ve P2);  open_now: yalnızca orkestrasyonun bildirdiği penceresi şu an açık olanlar"""
    cfg = config.get()
    names, cal = [w["name"] for w in cfg["waves"]], patchrequests.Windows()
    if wave and wave not in names:
        raise ApiError(f"Bilinmeyen dalga. Tanımlı olanlar: {', '.join(names)}")
    held, last = {**actions.held(), **results.pending(), **patchrequests.declined()}, results.latest()
    waves, blocked, skipped = {}, [], []
    for h in sorted(s["hosts"], key=scan.host_order):
        if wave and h["wave"] != wave:
            continue
        ids = [e for e in h["errata"] if s["errata"][e["id"]]["tier"] <= limit and (not cve or cve in s["errata"][e["id"]]["cves"])]
        if not ids:
            continue
        who = {"id": h["id"], "name": h["name"], "wave": h["wave"]}
        why = "host_unreadable" if h["error"] else "host_stale" if h["stale"] else None  # bilgisi güvenilir olmayan sunucuya otomatik işlem yapılmaz
        if why:
            skipped.append({**who, "reason": why, "errata": [e["id"] for e in ids]})
            continue
        wait, go, groups = [], [], {}
        for e in ids:
            reason = held.get(f"{h['id']}|{e['id']}")
            if reason:
                groups.setdefault(reason, []).append(e["id"])
            else:
                (go if e["ready"] else wait).append(e["id"])
        skipped += [{**who, "reason": k, "errata": v} for k, v in groups.items()]
        if wait:
            blocked.append({**who, "contentView": h.get("contentView"), "environment": h.get("environment"), "errata": wait})
        win = cal.status(h["id"])
        if go and open_now and not win["open"]:
            skipped.append({**who, "reason": win["reason"], "opensAt": win["opensAt"], "errata": go})
            continue
        if go:
            er = sorted((s["errata"][i] for i in go), key=lambda e: (e["tier"], -e["score"], e["id"]))
            waves.setdefault(h["wave"], []).append({"id": h["id"], "name": h["name"], "ip": h.get("ip"), "os": h.get("os"), "critical": h["critical"], "priority": f"P{er[0]['tier']}",
                                                    "due": min((e["due"] for e in er if e["due"]), default=None), "rebootSuggested": any(e["reboot"] for e in er),
                                                    "errata": [e["id"] for e in er], "cves": sorted({c for e in er for c in e["cves"]}), "window": {k: win[k] for k in ("open", "reason", "opensAt", "closesAt")}, "lastResult": last.get(h["id"])})
    order = names + sorted(set(waves) - set(names))  # politika son taramadan sonra değişmiş olabilir
    out = [{"order": i, "name": n, "hosts": waves[n]} for i, n in enumerate((n for n in order if n in waves), 1)]
    sig = json.dumps([[w["name"], [[h["id"], sorted(h["errata"])] for h in sorted(w["hosts"], key=lambda h: h["id"])]] for w in out])
    return {"planId": hashlib.sha256(sig.encode()).hexdigest()[:16], "waves": out, "needsContentView": blocked, "excluded": skipped}

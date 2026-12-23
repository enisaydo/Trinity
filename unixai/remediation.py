"""Bir zafiyet her sunucuda nasıl giderilir? Yalnızca analiz; yamayı başka uygulama geçer."""
from __future__ import annotations

from . import plan, scan

HELD = {"risk_accepted": ("wait", "Risk kabulü var; süresi dolunca yeniden plana girer."), "awaiting_verification": ("wait", "Yama uygulandı, sonraki tarama doğrulayacak."),
        "host_stale": ("fix_connection", "Sunucu Satellite'a bilgi göndermiyor; önce bağlantısı düzeltilmeli."), "host_unreadable": ("fix_connection", "Son taramada okunamadı; yeniden tarayın.")}


def options(s: dict, cve: str) -> list:
    c = s["cves"].get(cve)
    if not c:
        return []
    p, affected = plan.build(s, cve=cve), set(c["hosts"])
    go = {h["id"]: h for w in p["waves"] for h in w["hosts"]}
    held = {x["id"]: x["reason"] for x in p["excluded"]}
    out = []
    for h in sorted((h for h in s["hosts"] if h["id"] in affected), key=scan.host_order):
        ids = [e["id"] for e in h["errata"] if e["id"] in c["errata"]]
        row = {"host": h["name"], "hostId": h["id"], "wave": h["wave"], "errata": ids, "rebootSuggested": any(s["errata"][i]["reboot"] for i in ids), "command": None, "note": None}
        if h["id"] in held:
            row["method"], row["reason"] = HELD[held[h["id"]]]
        elif h["id"] in go:
            row.update(method="patch", reason="Yama hazır; doğrudan uygulanabilir.", command="dnf -y update " + " ".join(f"--advisory={e}" for e in go[h["id"]]["errata"]))
        else:
            row.update(method="content_view", reason=f"Yama yayınlandı ama {h.get('contentView') or 'content view'} içinde yok; önce content view yayınlanıp {h.get('environment') or 'ortama'} taşınmalı.")
        if h["minor"]["decision"] in ("upgrade", "major"):
            row["note"] = h["minor"]["reason"]
        out.append(row)
    return out

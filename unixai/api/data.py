"""API yanıtlarının ortak biçimleri (alan adları İngilizce, açıklama metinleri Türkçe)"""
from __future__ import annotations

from .. import scan
from ..errors import ApiError

PRIORITY = ("P1", "P2", "P3", "P4")


def snapshot() -> dict:
    s = scan.raw()
    if not s:
        raise ApiError("Henüz tarama yapılmadı", 409)
    return s


def prio(t):
    return f"P{t}" if t else None


def meta(s: dict) -> dict:
    """demo: true ise sunucular uydurmadır; orkestrasyon işlem yapmamalı"""
    return {"scannedAt": s["at"], "demo": bool(s.get("demo"))}


def vulnerability(c: dict, ready: int) -> dict:
    return {"cve": c["id"], "title": c.get("title"), "priority": prio(c["tier"]), "reasons": c["why"], "severity": c.get("rated"), "cvss": c.get("cvss"), "epss": c.get("epss"),
            "knownExploited": bool(c.get("kev")), "due": c.get("due"), "overdueDays": c.get("lateDays"), "errata": c["errata"], "hostsAffected": len(c["hosts"]), "hostsInstallable": ready}


def erratum(e: dict) -> dict:
    return {"id": e["id"], "title": e.get("title"), "priority": prio(e["tier"]), "severity": e.get("severity"), "issued": e.get("issued"), "due": e.get("due"),
            "overdueDays": e.get("lateDays"), "rebootSuggested": bool(e.get("reboot")), "knownExploited": bool(e.get("kev")), "cves": e["cves"], "hostsAffected": e.get("hosts")}


def host(h: dict) -> dict:
    m = h["minor"]
    return {"id": h["id"], "name": h["name"], "ip": h.get("ip"), "os": h.get("os"), "environment": h.get("environment"), "contentView": h.get("contentView"), "wave": h["wave"],
            "critical": h["critical"], "priority": prio(h["tier"]), "lastCheckin": h.get("lastCheckin"), "stale": h["stale"], "readError": h.get("error"),
            "errataApplicable": len(h["errata"]), "errataInstallable": sum(1 for e in h["errata"] if e["ready"]),
            "minorUpgrade": {"decision": m["decision"], "current": m.get("current"), "target": m.get("target"), "reason": m.get("reason")}}


def find_host(s: dict, key: str) -> dict:
    k = key.lower()
    hits = [h for h in s["hosts"] if str(h["id"]) == k or h["name"].lower() == k] or [h for h in s["hosts"] if h["name"].split(".")[0].lower() == k]
    if len(hits) != 1:
        raise ApiError(f"Birden fazla sunucu eşleşiyor, tam adını yazın: {key}" if hits else f"Sunucu son taramada yok: {key}", 409 if hits else 404)
    return hits[0]


def applicable(s: dict, ids) -> list:
    """Verilen errata'ların uygulanabileceği sunucular. installable: false → yama henüz content view'de değil"""
    ids = set(ids)
    return [{**host(h), "fixes": [{"errata": e["id"], "installable": e["ready"]} for e in h["errata"] if e["id"] in ids]}
            for h in sorted(s["hosts"], key=scan.host_order) if any(e["id"] in ids for e in h["errata"])]

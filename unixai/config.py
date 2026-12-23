"""Patch politikası ayarları (data/policy.json). Satellite bağlantısı kendi modülündedir."""
from __future__ import annotations

import re
from datetime import date

from .errors import ApiError
from .lifecycle import EXTENDED
from .store import iso_now, read_json, write_json

FILE = "policy.json"
DEFAULTS = {
    # Yayın tarihinden itibaren kapatma süresi (gün); kev: sahada istismar edilen CVE içeren errata
    "sla": {"kev": 7, "Critical": 15, "Important": 30, "Moderate": 90, "Low": 180},
    # Yama sırası: host'un lifecycle ortamı (yoksa adı) bu sözcüklerden birini içeriyorsa o dalgaya girer
    "waves": [{"name": "1. Test / Geliştirme", "match": ["dev", "test", "sandbox", "gelistirme"]},
              {"name": "2. Ön üretim", "match": ["uat", "preprod", "pre-prod", "staging", "qa"]},
              {"name": "3. Üretim", "match": ["*"]}],
    "criticalHosts": [],        # iş açısından kritik / internete açık sunucular: ad kalıbı (web*, *dmz*)
    "extendedSupport": "none",  # none | eus | elcp
    "extraReleases": {},        # {"9.10": "2027-05-18"}
    "schedule": {"enabled": True, "time": "06:30"},
    "intel": {"feeds": True, "redhat": True, "proxy": ""},
    # requiredServices: [{"match": "web*", "services": ["httpd"]}]   ignore: "port_opened:9100" gibi bulgu kalıpları   watchHours: 0 = kapalı
    "checks": {"requiredServices": [], "ignore": [], "watchHours": 0},
}


def get() -> dict:
    s = read_json(FILE, {}) or {}
    out = {**DEFAULTS, **{k: v for k, v in s.items() if k in DEFAULTS or k.startswith("updated")}}
    for k in ("sla", "schedule", "intel", "checks"):
        out[k] = {**DEFAULTS[k], **(s.get(k) or {})}
    return out


def _words(v) -> list:
    v = v if isinstance(v, list) else str(v or "").split(",")
    return [str(x).strip()[:80] for x in v if str(x).strip()][:200]


def save(d: dict, user=None) -> dict:
    cur = get()
    sla = {}
    for k in DEFAULTS["sla"]:
        try:
            sla[k] = int((d.get("sla") or {}).get(k, cur["sla"][k]))
        except (TypeError, ValueError):
            raise ApiError("SLA süreleri gün olarak tam sayı olmalı")
        if not 1 <= sla[k] <= 730:
            raise ApiError("SLA süreleri 1-730 gün arasında olmalı")
    waves = []
    for w in d.get("waves", cur["waves"]) or []:
        name, match = str(w.get("name") or "").strip()[:60], _words(w.get("match"))
        if name and match:
            waves.append({"name": name, "match": match})
    if not waves:
        raise ApiError("En az bir yama dalgası tanımlayın")
    if len({w["name"] for w in waves}) != len(waves):
        raise ApiError("Dalga adları birbirinden farklı olmalı")
    if "*" not in waves[-1]["match"]:
        raise ApiError("Son dalga '*' içermeli; yoksa bazı sunucular plansız kalır")
    ext = d.get("extendedSupport", cur["extendedSupport"])
    if ext not in EXTENDED:
        raise ApiError("Geçersiz genişletilmiş destek seçimi")
    extra = {}
    for k, v in (d.get("extraReleases", cur["extraReleases"]) or {}).items():
        try:
            if not re.match(r"^\d{1,2}\.\d{1,2}$", str(k)):
                raise ValueError
            extra[str(k)] = date.fromisoformat(str(v)).isoformat()
        except ValueError:
            raise ApiError(f"Geçersiz sürüm satırı: {k}={v} (ör. 9.10=2027-05-18)")
    sch = {**cur["schedule"], **(d.get("schedule") or {})}
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", str(sch["time"])):
        raise ApiError("Tarama saati SS:DD biçiminde olmalı (ör. 06:30)")
    intel = {**cur["intel"], **(d.get("intel") or {})}
    proxy = str(intel["proxy"] or "").strip()
    if proxy and not re.match(r"^http://[^\s/@]+(:\d+)?/?$", proxy):
        raise ApiError("Proxy http://sunucu:port biçiminde olmalı (kullanıcı/parola içermeden)")
    chk = {**cur["checks"], **(d.get("checks") or {})}
    req = []
    for r in chk["requiredServices"] or []:
        match, names = str(r.get("match") or "").strip()[:120], _words(r.get("services"))
        if not match or not names or not all(re.match(r"^[A-Za-z0-9@_.:-]+$", n) for n in names):
            raise ApiError("Zorunlu servis satırı 'web* = httpd, nginx' biçiminde olmalı")
        req.append({"match": match, "services": names})
    try:
        hours = int(chk["watchHours"])
    except (TypeError, ValueError):
        hours = -1
    if not 0 <= hours <= 168:
        raise ApiError("İzleme aralığı 0-168 saat arasında olmalı")
    write_json(FILE, {"checks": {"requiredServices": req, "ignore": _words(chk["ignore"]), "watchHours": hours}, "sla": sla, "waves": waves, "criticalHosts": _words(d.get("criticalHosts", cur["criticalHosts"])), "extendedSupport": ext,
                      "extraReleases": extra, "schedule": {"enabled": bool(sch["enabled"]), "time": sch["time"]},
                      "intel": {"feeds": bool(intel["feeds"]), "redhat": bool(intel["redhat"]), "proxy": proxy},
                      "updatedAt": iso_now(), "updatedBy": user})
    return get()

"""CVE istihbaratı: bu açık gerçekten istismar ediliyor mu, ne kadar tehlikeli?

  CISA KEV   sahada istismar edildiği bilinen CVE listesi   (listenin tamamı indirilir)
  EPSS       30 gün içinde istismar olasılığı, 0-1          (listenin tamamı indirilir)
  Red Hat    CVE açıklaması, CVSS, geçici önlem             (CVE numarası access.redhat.com'a sorulur)

KEV ve EPSS'te liste bütün olarak indiği için hangi CVE'lerin bizde açık olduğu dışarı sızmaz. Red Hat sorgusunda CVE
numarası gider, sunucu bilgisi hiçbir zaman gitmez. Ayarlar → "Dış kaynaklar" ile ikisi de ayrı ayrı kapatılabilir.
Kaynağa erişilemezse uygulama Satellite önem derecesiyle çalışmaya devam eder ve ekranda bunu söyler.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import threading
from datetime import datetime, timezone

from . import config
from .http_client import request
from .store import iso_now, parse_iso, read_json, write_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/{}.json"
FEEDS, CVES = "intel_feeds.json", "intel_cves.json"
_lock = threading.RLock()
_feeds = None


def _age_hours(iso) -> float:
    try:
        return (datetime.now(timezone.utc) - parse_iso(iso)).total_seconds() / 3600
    except (TypeError, ValueError, AttributeError):
        return 1e9


def _get(kind, url, raw=False):
    r = request("istihbarat", kind, url, timeout_ms=60000, proxy=config.get()["intel"]["proxy"] or None, raw=raw)
    if r["status"] != 200:
        raise RuntimeError(f"HTTP {r['status']}")
    return r


def feeds() -> dict:
    global _feeds
    with _lock:
        if _feeds is None:
            _feeds = read_json(FEEDS, {}) or {}
        return _feeds


def refresh(force=False) -> dict:
    """KEV ve EPSS'i günde bir yeniler; hata olursa eldeki eski veri korunur"""
    global _feeds
    if not config.get()["intel"]["feeds"]:
        return status()
    f = dict(feeds())
    for key, load in (("kev", _load_kev), ("epss", _load_epss)):
        cur = f.get(key) or {}
        if not force and cur.get("data") and _age_hours(cur.get("at")) < 20:
            continue
        try:
            f[key] = {"at": iso_now(), "data": load(), "error": None}
        except Exception as e:
            f[key] = {**cur, "error": str(e)[:200]}
    with _lock:
        _feeds = f
        write_json(FEEDS, f)
    return status()


def _load_kev() -> dict:
    rows = _get("kev", KEV_URL)["json"]["vulnerabilities"]
    return {v["cveID"]: {"added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse") == "Known"} for v in rows}


def _load_epss() -> dict:
    text = gzip.decompress(_get("epss", EPSS_URL, raw=True)["raw"]).decode("utf-8")
    lines = [ln for ln in io.StringIO(text) if not ln.startswith("#")]
    return {r["cve"]: round(float(r["epss"]), 4) for r in csv.DictReader(lines)}


def status() -> dict:
    f, c = feeds(), config.get()["intel"]
    return {"enabled": c["feeds"], "redhat": c["redhat"],
            **{k: {"ok": bool((f.get(k) or {}).get("data")), "at": (f.get(k) or {}).get("at"), "error": (f.get(k) or {}).get("error")} for k in ("kev", "epss")}}


def lookup(cve: str) -> dict:
    f = feeds() if config.get()["intel"]["feeds"] else {}
    k = ((f.get("kev") or {}).get("data") or {}).get(cve)
    return {"kev": k, "epss": ((f.get("epss") or {}).get("data") or {}).get(cve)}


# ------------------------------------------------------------------
#  Red Hat CVE ayrıntısı
# ------------------------------------------------------------------
def _slim(cve: str, d: dict) -> dict:
    cv = d.get("cvss3") or {}
    mit = d.get("mitigation")
    details = d.get("details") or []
    try:
        score = float(cv.get("cvss3_base_score"))
    except (TypeError, ValueError):
        score = None
    rhel = lambda n: re.match(r"^Red Hat Enterprise Linux (\d+)(\.\d+)?\b", str(n or ""))
    return {"cve": cve, "at": iso_now(), "severity": d.get("threat_severity"), "published": (d.get("public_date") or "")[:10] or None,
            "title": re.sub(r"\s+", " ", ((d.get("bugzilla") or {}).get("description") or "")).strip(), "cvss": score, "vector": cv.get("cvss3_scoring_vector"), "cwe": d.get("cwe"),
            "details": (max(details, key=len) if details else "")[:4000], "statement": str(d.get("statement") or "")[:3000],
            "mitigation": str(mit.get("value") if isinstance(mit, dict) else mit or "")[:3000],
            "fixes": [{"product": r.get("product_name"), "advisory": r.get("advisory"), "package": r.get("package")}
                      for r in d.get("affected_release") or [] if rhel(r.get("product_name"))][:40],
            "state": [{"product": p.get("product_name"), "package": p.get("package_name"), "state": p.get("fix_state")}
                      for p in d.get("package_state") or [] if rhel(p.get("product_name"))][:40]}


def redhat(cve: str, fetch=True):
    """Önbellekten, yoksa (fetch) Red Hat'ten. Dönen: kayıt | {'error': …} | None"""
    with _lock:
        hit = (read_json(CVES, {}) or {}).get(cve)
    if hit and _age_hours(hit.get("at")) < 24 * 7:
        return hit
    if not fetch or not config.get()["intel"]["redhat"]:
        return hit
    try:
        d = _get("redhat-cve", REDHAT_URL.format(cve))["json"]
        rec = _slim(cve, d if isinstance(d, dict) else {})
    except Exception as e:
        return hit or {"error": str(e)[:200]}
    with _lock:
        cache = read_json(CVES, {}) or {}
        cache[cve] = rec
        if len(cache) > 5000:
            cache = dict(sorted(cache.items(), key=lambda kv: kv[1].get("at") or "")[-4000:])
        write_json(CVES, cache)
    return rec


def redhat_many(cves, limit=150) -> dict:
    """Tarama sırasında en önemli CVE'lerin ayrıntısını toplar. Üst üste 3 hata olursa kaynak kapalı sayılıp bırakılır."""
    with _lock:
        cache = read_json(CVES, {}) or {}
    out, fresh, errors = {}, 0, 0
    enabled = config.get()["intel"]["redhat"]
    for c in cves:
        hit = cache.get(c)
        if hit and _age_hours(hit.get("at")) < 24 * 7:
            out[c] = hit
            continue
        if not enabled or fresh >= limit or errors >= 3:
            if hit:
                out[c] = hit
            continue
        r = redhat(c)
        fresh += 1
        if r and not r.get("error"):
            out[c], errors = r, 0
        else:
            errors += 1
    return out


VECTOR = {
    "AV": {"N": "ağ üzerinden uzaktan", "A": "aynı ağ segmentinden", "L": "sunucuda yerel erişimle", "P": "fiziksel erişimle"},
    "PR": {"N": "giriş yapmadan", "L": "sıradan bir kullanıcı hesabıyla", "H": "yüksek yetkili bir hesapla"},
    "UI": {"N": "kullanıcı etkileşimi olmadan", "R": "bir kullanıcının işlem yapmasıyla"},
}


def vector(v) -> dict:
    return dict(p.split(":", 1) for p in str(v or "").split("/") if ":" in p and not p.startswith("CVSS"))


def explain_vector(v):
    """CVSS vektörünü Türkçe cümleye çevirir"""
    p = vector(v)
    if not p.get("AV"):
        return None
    how = ", ".join(VECTOR[k].get(p.get(k), "") for k in ("AV", "PR", "UI") if VECTOR[k].get(p.get(k)))
    hit = [n for k, n in (("C", "veri gizliliği"), ("I", "veri bütünlüğü"), ("A", "hizmet sürekliliği")) if p.get(k) == "H"]
    return (f"Saldırgan {how} kullanabilir." + (f" Yüksek etki: {', '.join(hit)}." if hit else "")
            + (" İstismarı zor (saldırı karmaşıklığı yüksek)." if p.get("AC") == "H" else ""))

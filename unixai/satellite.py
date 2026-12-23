"""Red Hat Satellite istemcisi (yalnızca okuma: tüm çağrılar GET)

  Ayarlar → Satellite  (data/integrations.json → "satellite", 0600)
    url, user, password (veya Personal Access Token), organization (boşsa görünen tümü), staleDays

  GET /api/hosts                                                      host'lar, sürüm, content view, ortam, son check-in
  GET /katello/api/errata?host_id=…&errata_restrict_applicable=true   host'ta eksik olan güvenlik errata'ları
  GET /katello/api/errata?host_id=…&errata_restrict_installable=true  bunlardan content view'de hazır olanlar
  GET /katello/api/errata?search=cve = …                              CVE → errata
"""
from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from urllib.parse import urlencode, urlsplit

from .env import env
from .errors import ApiError
from .http_client import request
from .store import iso_now, parse_iso, read_json, write_json

FILE = "integrations.json"
MASK = "••••••••"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
ADVISORY_RE = re.compile(r"^[A-Z]{4}-\d{4}:\d{1,6}$")
SEVERITIES = ("Critical", "Important", "Moderate", "Low")
_demo = None  # server.py --demo: fonksiyon(path, params) → JSON


def use_demo(fn) -> None:
    global _demo
    _demo = fn


def is_demo() -> bool:
    return _demo is not None


def get() -> dict:
    base = {"url": env("SATELLITE_URL"), "user": env("SATELLITE_USER"), "password": env("SATELLITE_PASSWORD"), "organization": env("SATELLITE_ORG"),
            "insecureTls": env("SATELLITE_TLS_INSECURE").lower() in ("1", "true", "yes"), "staleDays": 3, "timeoutMs": 60000}
    return {**base, **((read_json(FILE, {}) or {}).get("satellite") or {})}


def is_configured() -> bool:
    c = get()
    return is_demo() or (urlsplit(c["url"] or "").scheme == "https" and bool(c["user"]) and bool(c["password"]))


def view() -> dict:
    c = get()
    return {**c, "password": MASK if c["password"] else "", "configured": is_configured(), "mask": MASK, "demo": is_demo()}


def save(data: dict, user=None) -> dict:
    cur = get()
    url = str(data.get("url") or "").strip().rstrip("/")
    if url and (urlsplit(url).scheme != "https" or not urlsplit(url).netloc):
        raise ApiError("Satellite adresi https:// ile başlamalı (ör. https://satellite.kurum.local)")
    password = str(data.get("password") or "")
    if password == MASK:
        # kayıtlı parola başka bir adrese gönderilmesin
        if cur["password"] and url != cur["url"]:
            raise ApiError("Satellite adresi değişti; parolayı/token'ı yeniden girin")
        password = cur["password"]
    try:
        stale = max(1, min(30, int(data.get("staleDays") or 3)))
    except (TypeError, ValueError):
        raise ApiError("Check-in eskime süresi gün olarak bir sayı olmalı")
    all_ = read_json(FILE, {}) or {}
    all_["satellite"] = {"url": url, "user": str(data.get("user") or "").strip()[:120], "password": password,
                         "organization": str(data.get("organization") or "").strip()[:120], "insecureTls": bool(data.get("insecureTls")),
                         "staleDays": stale, "timeoutMs": cur.get("timeoutMs", 60000), "updatedAt": iso_now(), "updatedBy": user}
    write_json(FILE, all_)
    return view()


# ------------------------------------------------------------------
#  API
# ------------------------------------------------------------------
def _call(path: str, params=None):
    if _demo:
        return _demo(path, {k: str(v) for k, v in (params or {}).items()})
    c = get()
    if not is_configured():
        raise ApiError("Satellite bağlantısı tanımlı değil (Ayarlar → Satellite)", 400)
    auth = base64.b64encode(f"{c['user']}:{c['password']}".encode()).decode()
    try:
        res = request("satellite", path.split("?")[0], c["url"] + path + ("?" + urlencode(params) if params else ""),
                      headers={"accept": "application/json", "authorization": f"Basic {auth}"}, insecure_tls=c["insecureTls"], timeout_ms=c["timeoutMs"],
                      tls_hint=f"Satellite CA'sını sisteme ekleyin ({c['url']}/pub/katello-server-ca.crt → update-ca-trust).")
    except RuntimeError as e:
        raise ApiError(str(e), 502)
    if res["status"] == 401:
        raise ApiError("Satellite 401: kullanıcı adı veya parola/token hatalı", 502)
    if res["status"] == 403:
        raise ApiError("Satellite 403: kullanıcının bu kaydı görme yetkisi yok (Viewer rolü yeterlidir)", 502)
    if res["status"] >= 400:
        raise ApiError(f"Satellite HTTP {res['status']} ({path})", 502)
    if not isinstance(res["json"], (dict, list)):
        raise ApiError("Satellite JSON yerine başka bir yanıt döndü (adres doğru mu?)", 502)
    return res["json"]


def _all(path: str, params: dict) -> list:
    out, page = [], 1
    while True:
        r = _call(path, {**params, "page": page, "per_page": 250})
        rows = r.get("results") or []
        out += rows
        total = r.get("subtotal") if r.get("subtotal") is not None else r.get("total")
        # Satellite per_page'i kendi üst sınırına indirebilir: sayfa boyutuna değil toplam sayıya bak
        if not rows or len(out) >= int(total or 0):
            return out
        page += 1


def scope() -> dict:
    org = get()["organization"]
    if not org or is_demo():
        return {}
    if org.isdigit():
        return {"organization_id": int(org)}
    for o in _all("/katello/api/organizations", {}):
        if org.lower() in (str(o.get("name", "")).lower(), str(o.get("label", "")).lower()):
            return {"organization_id": o["id"]}
    raise ApiError(f"Satellite'ta '{org}' organizasyonu bulunamadı")


def test() -> dict:
    st = _call("/api/status")
    orgs = _all("/katello/api/organizations", {})
    hosts = _call("/api/hosts", {**scope(), "per_page": 1})
    return {"ok": True, "version": st.get("satellite_version") or st.get("version"), "organizations": [o.get("name") for o in orgs],
            "hosts": hosts.get("subtotal", hosts.get("total"))}


def severity(s):
    s = str(s or "").split("/")[0].strip().capitalize()
    return s if s in SEVERITIES else None


def _host(h: dict) -> dict:
    cf, sf = h.get("content_facet_attributes") or {}, h.get("subscription_facet_attributes") or {}
    ce = (cf.get("content_view_environments") or [{}])[0] or {}
    name = lambda key: ((ce.get(key) or {}).get("name") or cf.get(f"{key}_name") or (cf.get(key) or {}).get("name"))
    return {"id": h.get("id"), "name": h.get("name"), "ip": h.get("ip"), "os": h.get("operatingsystem_name"), "contentView": name("content_view"),
            "environment": name("lifecycle_environment"), "lastCheckin": sf.get("last_checkin"), "releaseLock": sf.get("release_version") or None,
            "registered": bool(sf or cf)}


def hosts() -> list:
    return [_host(h) for h in _all("/api/hosts", scope()) if h.get("id") and h.get("name")]


def is_stale(last_checkin, days: int) -> bool:
    try:
        d = parse_iso(str(last_checkin).replace(" UTC", "+00:00").replace(" ", "T", 1))
    except (TypeError, ValueError):
        return True
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - d).total_seconds() > days * 86400


def _cves(e) -> list:
    return sorted({c.get("cve_id") for c in (e.get("cves") or []) if isinstance(c, dict) and CVE_RE.match(str(c.get("cve_id") or ""))})


def host_errata(host_id) -> list:
    base = {"host_id": host_id, "search": "type = security"}
    rows = _all("/katello/api/errata", {**base, "errata_restrict_applicable": "true"})
    ready = {e.get("errata_id") for e in _all("/katello/api/errata", {**base, "errata_restrict_installable": "true"})} if rows else set()
    return [{"id": e["errata_id"], "title": e.get("title") or e.get("name"), "severity": severity(e.get("severity")), "issued": str(e.get("issued") or "")[:10] or None,
             "reboot": bool(e.get("reboot_suggested")), "ready": e["errata_id"] in ready, "cves": _cves(e)}
            for e in rows if ADVISORY_RE.match(str(e.get("errata_id") or ""))]


def errata_for_cve(cve: str) -> list:
    return [{"id": e["errata_id"], "title": e.get("title"), "severity": severity(e.get("severity")), "issued": str(e.get("issued") or "")[:10] or None}
            for e in _all("/katello/api/errata", {**scope(), "search": f"cve = {cve}"}) if ADVISORY_RE.match(str(e.get("errata_id") or ""))]


_packages: dict = {}


def errata_packages(adv: str) -> list:
    """Errata'nın düzeltilmiş paketleri (yayınlandıktan sonra değişmez, bellekte tutulur)"""
    if not _packages.get(adv):
        _packages[adv] = _erratum(adv).get("packages") or []
    return _packages[adv]


def _erratum(adv: str) -> dict:
    rows = _call("/katello/api/errata", {"search": f"errata_id = {adv}", "per_page": 5}).get("results") or []
    row = next((e for e in rows if e.get("errata_id") == adv), None)
    if not row:
        raise ApiError(f"{adv} Satellite'ta bulunamadı", 404)
    return _call(f"/katello/api/errata/{row['id']}")


def erratum(adv: str) -> dict:
    d = _erratum(adv)
    text = lambda v: re.sub(r"\n{3,}", "\n\n", str(v or "").replace("\r\n", "\n")).strip()[:8000]
    return {"id": adv, "title": d.get("title"), "severity": severity(d.get("severity")), "issued": str(d.get("issued") or "")[:10] or None,
            "reboot": bool(d.get("reboot_suggested")), "description": text(d.get("description")), "solution": text(d.get("solution")), "cves": _cves(d),
            "packages": sorted({p for p in (d.get("packages") or []) if isinstance(p, str)})[:300]}

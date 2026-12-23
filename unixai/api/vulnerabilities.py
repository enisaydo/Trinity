"""Zafiyetler, errata'lar ve uygulanabilecekleri sunucular"""
from .. import analysis, satellite
from ..errors import ApiError
from . import PAGING, choice, data, flag, page, route, text


def _installable(s):
    out = {}
    for h in s["hosts"]:
        for e in h["errata"]:
            if e["ready"]:
                out.setdefault(e["id"], set()).add(h["id"])
    return out


@route("GET", "/vulnerabilities", "Açık zafiyetler, en acil olan üstte", example="/vulnerabilities?priority=P1",
       query={"priority": choice("Yalnızca bu öncelik", *data.PRIORITY), "knownExploited": flag("Sahada istismar edilenler (CISA KEV)"), "host": text("Yalnızca bu sunucudaki açıklar (ad veya id)"), **PAGING})
def vulnerabilities(req):
    s, q = data.snapshot(), req.query
    ready, hid = _installable(s), data.find_host(s, q["host"])["id"] if q.get("host") else None
    rows = [data.vulnerability(c, len(set().union(*[ready.get(e, set()) for e in c["errata"]])))
            for c in sorted(s["cves"].values(), key=lambda c: (c["tier"], -c["score"], c["id"]))
            if (not q.get("priority") or data.prio(c["tier"]) == q["priority"]) and ("knownExploited" not in q or bool(c["kev"]) == q["knownExploited"]) and (hid is None or hid in c["hosts"])]
    return {**data.meta(s), **page(rows, req)}


@route("GET", "/vulnerabilities/{cve}", "Bir CVE'nin analizi: nedir, riski, bize etkisi, yapılacaklar", example="/vulnerabilities/CVE-2024-6387")
def vulnerability(req):
    s, d = data.snapshot(), analysis.explain(req.path["cve"])
    a, rh = d["analysis"], d.get("redhat") or {}
    return {**data.meta(s), "cve": d["id"], "title": rh.get("title"), "open": d["open"], "priority": data.prio(d.get("tier")), "reasons": d.get("why", []), "severity": d.get("rated"),
            "cvss": rh.get("cvss"), "epss": d.get("epss"), "knownExploited": bool(d.get("kev")), "due": d.get("due"), "errata": [e["id"] for e in d["errata"]],
            "hostsAffected": len(d["hosts"]), "analysis": {"what": a["nedir"], "risk": a["risk"], "impact": a["etki"], "todo": a["yapilacaklar"]}, "mitigation": rh.get("mitigation")}


@route("GET", "/vulnerabilities/{cve}/hosts", "Bu CVE'nin yamasının uygulanabileceği sunucular", example="/vulnerabilities/CVE-2024-6387/hosts",
       query={"installable": flag("true: yaması hemen kurulabilenler, false: content view'de bekleyenler")})
def vulnerability_hosts(req):
    s, cve = data.snapshot(), req.path["cve"].upper()
    if not satellite.CVE_RE.match(cve):
        raise ApiError("Geçersiz CVE numarası (ör. CVE-2024-6387)")
    c = s["cves"].get(cve)
    return {**data.meta(s), "cve": cve, "open": bool(c), "items": _filter(data.applicable(s, c["errata"] if c else []), req)}


@route("GET", "/errata", "Bekleyen güvenlik güncellemeleri", example="/errata?priority=P1", query={"priority": choice("Yalnızca bu öncelik", *data.PRIORITY), **PAGING})
def errata(req):
    s = data.snapshot()
    rows = [data.erratum(e) for e in sorted(s["errata"].values(), key=lambda e: (e["tier"], -e["score"], e["id"])) if req.query.get("priority") in (None, data.prio(e["tier"]))]
    return {**data.meta(s), **page(rows, req)}


@route("GET", "/errata/{id}/hosts", "Bu errata'nın uygulanabileceği sunucular", example="/errata/RHSA-2024:4312/hosts",
       query={"installable": flag("true: hemen kurulabilenler, false: content view'de bekleyenler")})
def errata_hosts(req):
    s, eid = data.snapshot(), req.path["id"].upper()
    if not satellite.ADVISORY_RE.match(eid):
        raise ApiError("Geçersiz errata numarası")
    e = s["errata"].get(eid)
    return {**data.meta(s), "errata": data.erratum(e) if e else None, "items": _filter(data.applicable(s, [eid]), req)}


def _filter(rows, req):
    want = req.query.get("installable")
    return rows if want is None else [r for r in rows if any(f["installable"] == want for f in r["fixes"])]

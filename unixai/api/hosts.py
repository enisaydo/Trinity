"""Sunucular ve minor upgrade kararları"""
from .. import scan
from . import PAGING, choice, data, page, route, text


@route("GET", "/hosts", "Sunucular, en acil olan üstte", example="/hosts", query={"priority": choice("Yalnızca bu öncelik", *data.PRIORITY), "wave": text("Dalga adı"), **PAGING})
def hosts(req):
    s, q = data.snapshot(), req.query
    rows = [data.host(h) for h in sorted(s["hosts"], key=scan.host_order) if q.get("priority") in (None, data.prio(h["tier"])) and q.get("wave") in (None, h["wave"])]
    return {**data.meta(s), **page(rows, req)}


@route("GET", "/hosts/{host}", "Bir sunucu ve bekleyen güncellemeleri (ad veya id ile)", example="/hosts/1")
def host(req):
    s = data.snapshot()
    h = data.find_host(s, req.path["host"])
    rows = sorted(h["errata"], key=lambda e: (s["errata"][e["id"]]["tier"], -s["errata"][e["id"]]["score"]))
    return {**data.meta(s), **data.host(h), "errata": [{**data.erratum(s["errata"][e["id"]]), "installable": e["ready"]} for e in rows]}


@route("GET", "/minor-upgrades", "Hangi sunucu hangi minor sürüme geçmeli", example="/minor-upgrades?decision=upgrade",
       query={"decision": choice("upgrade: geçilmeli, plan: planla, major: majör geçiş, stay: gerek yok, unknown: sürüm okunamadı", "upgrade", "plan", "major", "stay", "unknown"), "wave": text("Dalga adı")})
def minor(req):
    s, q = data.snapshot(), req.query
    rows = [h for h in sorted(s["hosts"], key=lambda h: (h["wave"], h["name"])) if q.get("decision") in (None, h["minor"]["decision"]) and q.get("wave") in (None, h["wave"])]
    return {**data.meta(s), "items": [{"host": h["name"], "hostId": h["id"], "wave": h["wave"], "critical": h["critical"], "stale": h["stale"], "coveredUntil": h["minor"].get("coveredUntil"),
                                       **data.host(h)["minorUpgrade"]} for h in rows]}

"""Tarama, plan, aksiyonlar ve sonuçlar"""
from .. import actions, logger, results, scan
from ..plan import build
from . import PAGING, choice, data, flag, page, route, text

STATUS = {"acik": "open", "planlandi": "planned", "uygulandi": "applied", "eksik": "incomplete", "kabul": "risk_accepted"}


@route("GET", "/status", "Servisin ve son taramanın durumu", example="/status")
def status(req):
    s, st = scan.raw(), scan.state()
    return {"scannedAt": s.get("at"), "demo": bool(s.get("demo")), "totals": scan.totals(s) if s else None,
            "scan": {"running": st["running"], "step": st["step"], "done": st["done"], "total": st["total"], "error": st["error"], "errorAt": st["errorAt"]}}


@route("POST", "/scans", "Satellite'tan zafiyetleri şimdi çek (arka planda; ilerleme /status'ta)", scope="operate", status=202)
def start_scan(req):
    scan.start(req.client)
    logger.log("tarama", "Tarama API ile başlatıldı", user=req.client)
    return {"running": True}


@route("GET", "/plan", "Yama planı: hangi sunucuya, hangi sırayla, hangi errata", example="/plan",
       query={"priority": choice("Bu öncelik ve daha aciller (P2 → P1 ve P2)", *data.PRIORITY), "wave": text("Dalga adı"), "cve": text("Yalnızca bu CVE'yi kapatan yamalar"), "openNow": flag("true: yalnızca bildirdiğiniz bakım penceresi şu an açık olan sunucular")})
def plan(req):
    s, q = data.snapshot(), req.query
    return {**data.meta(s), **build(s, int(q.get("priority", "P4")[1]), q.get("wave"), str(q.get("cve") or "").upper() or None, q.get("openNow", False))}


@route("POST", "/results", "Yamayı geçen uygulama sonucu bildirir; sonraki tarama doğrular", scope="operate", status=201, body={
    "type": "object", "required": ["results"], "properties": {
        "runId": {"type": "string", "description": "Orkestrasyondaki iş numarası. Aynı runId ve sunucu yeniden gönderilirse kayıt güncellenir."},
        "results": {"type": "array", "maxItems": results.MAX_BATCH, "items": {"type": "object", "required": ["host", "errata", "status"], "properties": {
            "host": {"type": "string", "description": "Ad veya id"}, "errata": {"type": "array", "items": {"type": "string"}}, "status": {"type": "string", "enum": ["success", "failed"]},
            "message": {"type": "string"}, "rebooted": {"type": "boolean"}}}}},
    "example": {"runId": "job-1042", "results": [{"host": "app03.ornek.local", "errata": ["RHSA-2024:4312"], "status": "success", "rebooted": False}]}})
def report(req):
    s = data.snapshot()
    return results.add(req.body, req.client, lambda key: data.find_host(s, key))


@route("GET", "/results", "Bildirilen sonuçlar ve taramayla doğrulanma durumu", example="/results",
       query={"runId": text("İş numarası"), "host": text("Sunucu adı"), "verification": choice("Doğrulama durumu", "pending", "verified", "still_open"), **PAGING})
def list_results(req):
    q = req.query
    return page([r for r in results.rows() if q.get("runId") in (None, r["runId"]) and q.get("host", r["host"]).lower() == r["host"].lower() and q.get("verification") in (None, r["verification"])], req)


def _action(a):
    return {"id": a["key"], "kind": a["kind"], "priority": data.prio(a["tier"]), "title": a["title"], "reason": a["why"], "wave": a["wave"], "status": STATUS[a["status"]], "due": a["due"],
            "overdueDays": a["lateDays"], "assignee": a.get("assignee"), "note": a.get("note"), "acceptedUntil": a.get("until"), "hosts": a["hosts"], "stillOpenHosts": a.get("left"),
            "errata": a["errata"], "steps": a["steps"]}


@route("GET", "/actions", "Aksiyon maddeleri: yama, content view, minor upgrade, majör geçiş, Satellite bağlantısı", example="/actions?kind=content",
       query={"kind": choice("Tür", "patch", "content", "minor", "major", "checkin"), "status": choice("Durum", *STATUS.values()), **PAGING})
def list_actions(req):
    q = req.query
    return page([_action(a) for a in actions.listing()["items"] if q.get("kind") in (None, a["kind"]) and q.get("status") in (None, STATUS[a["status"]])], req)


@route("POST", "/actions/{id}", "Aksiyonun durumunu, sorumlusunu veya notunu değiştir", scope="operate", body={
    "type": "object", "properties": {"status": {"type": "string", "enum": ["open", "planned", "applied", "risk_accepted"]}, "assignee": {"type": "string"}, "note": {"type": "string"},
                                     "until": {"type": "string", "format": "date", "description": "risk_accepted için bitiş tarihi"}}})
def update_action(req):
    b = {k: req.body[k] for k in ("assignee", "note", "until") if k in req.body}
    if req.body.get("status"):
        b["status"] = next((k for k, v in STATUS.items() if v == req.body["status"]), "?")
    return _action(actions.update(req.path["id"], b, req.client))

"""Yama talepleri: Trinity ne geçilmesi gerektiğini söyler, bakım penceresini orkestrasyon bildirir"""
from .. import patchrequests as pr
from ..errors import ApiError
from . import PAGING, choice, data, page, route, text


@route("GET", "/patch-requests", "Yama talepleri: hangi açık, hangi sunucular, bildirilen pencere", example="/patch-requests",
       query={"status": choice("Durum", "waiting", "scheduled", "declined", "closed"), "host": text("Sunucu adı"), **PAGING})
def listing(req):
    q = req.query
    return page([r for r in map(pr.view, pr.rows()) if q.get("status") in (None, r["status"]) and (not q.get("host") or any(q["host"].lower() in (h["name"].lower(), h["name"].split(".")[0].lower()) for h in r["hosts"]))], req)


@route("GET", "/patch-requests/{id}", "Tek yama talebi")
def one(req):
    return pr.view(pr.get(req.path["id"]))


@route("POST", "/patch-requests", "Henüz talep edilmemiş yamalar için şimdi talep oluştur ve gönder", scope="operate", status=201, body={
    "type": "object", "properties": {"cve": {"type": "string"}, "priority": {"type": "string", "enum": list(data.PRIORITY)}, "wave": {"type": "string"}}, "example": {"cve": "CVE-2024-6387"}})
def create(req):
    b = req.body
    if b.get("priority") not in (None, *data.PRIORITY):
        raise ApiError("priority P1, P2, P3 veya P4 olmalı")
    r = pr.create(data.snapshot(), req.client, int((b.get("priority") or "P4")[1]), b.get("wave"), str(b.get("cve") or "").upper() or None)
    if not r:
        raise ApiError("Bu kapsamda talep edilmemiş yama yok", 409)
    pr.send(r)
    return pr.view(pr.get(r["id"]))


@route("POST", "/patch-requests/{id}/send", "Talebi orkestrasyona yeniden gönder", scope="operate", status=202)
def send(req):
    r = pr.get(req.path["id"])
    if pr.view(r)["status"] == "closed":
        raise ApiError("Bu talep kapanmış", 409)
    pr.send(r)
    return pr.view(pr.get(r["id"]))


@route("POST", "/patch-requests/{id}/windows", "Orkestrasyon bakım penceresini bildirir veya talebi reddeder; yeniden bildirilirse sonuncusu geçerlidir", scope="operate", body={
    "type": "object", "properties": {
        "windows": {"type": "array", "items": {"type": "object", "required": ["start", "end"], "properties": {
            "start": {"type": "string", "format": "date-time", "description": "Saat dilimiyle"}, "end": {"type": "string", "format": "date-time"},
            "hosts": {"type": "array", "items": {"type": "string"}, "description": "Ad veya id; verilmezse talepteki bütün sunucular"}, "wave": {"type": "string"}}}},
        "decline": {"type": "object", "properties": {"reason": {"type": "string"}, "hosts": {"type": "array", "items": {"type": "string"}}, "wave": {"type": "string"}}}},
    "example": {"windows": [{"start": "2026-12-26T22:00:00+03:00", "end": "2026-12-27T05:00:00+03:00", "hosts": ["web01", "web02"]}]}})
def windows(req):
    return pr.respond(req.path["id"], req.body, req.client)

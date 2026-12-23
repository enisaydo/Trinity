"""Olaylar ve ölçümler"""
from .. import events, metrics, scan
from . import PAGING, choice, data, number, page, route, text


@route("GET", "/events", "Tarama ve kontrol olayları, en yeni üstte. Webhook ile gelenlerin aynısı; kaçırılan olay buradan okunur", example="/events",
       query={"type": choice("Olay türü", "scan.completed", "scan.failed", "check.completed", "patch.requested"), "after": text("Bu id'li olaydan sonrakiler"), **PAGING})
def list_events(req):
    items, q = events.rows(), req.query
    if q.get("after"):
        at = next((i for i, e in enumerate(items) if e["id"] == q["after"]), len(items))
        items = items[:at]
    return page([e for e in items if q.get("type") in (None, e["type"])], req)


@route("GET", "/report", "Süreç ölçümleri: ortalama kapanma süresi, süreye uyum, geciken açıklar", example="/report?days=90", query={"days": number("Son kaç gün", 90, 1, 730)})
def report(req):
    s = data.snapshot()
    return {**data.meta(s), **metrics.report(s, req.query["days"])}


@route("GET", "/metrics", "Aynı ölçümler Prometheus biçiminde (düz metin)", media="text/plain")
def prometheus(req):
    s = scan.raw()
    return metrics.prometheus(s, scan.totals(s) if s else {}, scan.state())

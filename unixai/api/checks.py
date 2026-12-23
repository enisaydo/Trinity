"""Sunucuya bağlanarak anomali kontrolü (yalnızca okuma) ve dalga geçiş kararı"""
from .. import checks
from ..errors import ApiError
from . import PAGING, choice, data, page, route, text


@route("POST", "/checks", "Kontrol başlat: before yama öncesi, after yama sonrası karşılaştırma, now anlık durum", scope="operate", status=202, body={
    "type": "object", "required": ["phase"], "properties": {
        "phase": {"type": "string", "enum": list(checks.PHASES)}, "runId": {"type": "string", "description": "Yama işinin numarası; before ve after aynı numarayla çağrılır"},
        "hosts": {"type": "array", "items": {"type": "string"}}, "wave": {"type": "string"}, "cve": {"type": "string"}, "priority": {"type": "string", "enum": list(data.PRIORITY)},
        "targetRelease": {"type": "string", "description": "Minor upgrade ise hedef sürüm (9.9); before çağrısında verilir, after bu sürüme gelindiğini denetler"},
        "waitMinutes": {"type": "integer", "minimum": 0, "maximum": 60, "description": "Yeniden başlayan sunucuyu bekleme süresi (after için varsayılan 10)"}},
    "example": {"phase": "before", "runId": "job-1042", "cve": "CVE-2024-6387"}})
def start(req):
    s = data.snapshot()
    return checks.start(req.body, req.client, s, lambda k: data.find_host(s, k))


@route("GET", "/checks", "Yapılan kontroller, en yeni üstte", example="/checks", query={"runId": text("Yama işinin numarası"), "phase": choice("Tür", *checks.PHASES, "watch"), **PAGING})
def listing(req):
    q = req.query
    return page([c for c in checks.rows() if q.get("runId") in (None, c["runId"]) and q.get("phase") in (None, c["phase"])], req)


@route("GET", "/checks/{id}", "Bir kontrolün sunucu sunucu bulguları")
def one(req):
    return checks.get(req.path["id"])


@route("GET", "/runs/{runId}", "Yama işinin özeti: sunucu başına öncesi, sonrası, giderilen zafiyetler ve değişiklik sayıları")
def run(req):
    return checks.summary(req.path["runId"])


@route("GET", "/runs/{runId}/packages", "İşteki bütün sunucularda değişen bütün paketler, eski ve yeni sürümüyle")
def packages(req):
    return checks.packages(req.path["runId"])


@route("GET", "/runs/{runId}/hosts/{host}", "Bir sunucunun yama öncesi ve sonrası snapshot karşılaştırması: paketler, servisler, portlar, dosyalar, zafiyet durumu, bozulan servisin olası nedeni")
def compare(req):
    return checks.compare(req.path["runId"], data.find_host(data.snapshot(), req.path["host"]))


@route("GET", "/gates/{runId}", "Sonraki dalgaya geçilsin mi: proceed, wait, stop veya done")
def gate(req):
    return checks.gate(req.path["runId"])


@route("GET", "/hosts/{host}/health", "Sunucunun son ölçümü (paket ve dosya listesi hariç)")
def health(req):
    h = data.find_host(data.snapshot(), req.path["host"])
    snap = checks.snapshots(h["id"]).get("last")
    if not snap:
        raise ApiError("Bu sunucu henüz ölçülmedi", 404)
    return {"host": h["name"], **{k: v for k, v in snap.items() if k not in ("packages", "files")}, "packageCount": len(snap["packages"])}

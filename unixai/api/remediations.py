"""Zafiyetin nasıl giderileceği"""
from .. import remediation, satellite
from ..errors import ApiError
from . import data, route


@route("GET", "/vulnerabilities/{cve}/remediation", "Bu CVE her sunucuda nasıl giderilir: yöntem, neden, komut", example="/vulnerabilities/CVE-2024-6387/remediation")
def how(req):
    s, cve = data.snapshot(), req.path["cve"].upper()
    if not satellite.CVE_RE.match(cve):
        raise ApiError("Geçersiz CVE numarası (ör. CVE-2024-6387)")
    return {**data.meta(s), "cve": cve, "open": cve in s["cves"], "items": remediation.options(s, cve)}

"""Ortak HTTP istemcisi (bağımlılıksız)

- gzip/deflate çözme, zaman aşımı, TLS doğrulamasını kapatma, isteğe bağlı proxy
- Ortam proxy değişkenleri kullanılmaz: kurum içi servislere doğrudan gidilir, dış kaynak proxy'si Ayarlar'dan verilir
- Kimlik başlığı (Authorization) yönlendirmede başka bir sunucuya taşınmaz
- Başarısız her çağrı ve Satellite dışındaki başarılı çağrılar loglanır (gövde ve başlıklar yazılmaz)
"""
from __future__ import annotations

import gzip
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
import zlib
from urllib.parse import urlsplit

from . import logger

_openers: dict = {}


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        old, nxt = urlsplit(req.full_url), urlsplit(newurl)
        if new is not None and (old.scheme, old.netloc) != (nxt.scheme, nxt.netloc):
            for k in [k for k in new.headers if k.lower() in ("authorization", "cookie")]:
                del new.headers[k]
        return new


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


def _opener(insecure: bool, proxy=None, follow=True) -> urllib.request.OpenerDirector:
    key = (insecure, proxy, follow)
    if key not in _openers:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        _openers[key] = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}),
                                                    urllib.request.HTTPSHandler(context=ctx), _SafeRedirect() if follow else _NoRedirect())
    return _openers[key]


def _decode(raw: bytes, enc: str) -> bytes:
    enc = (enc or "").lower()
    if "gzip" in enc:
        return gzip.decompress(raw)
    if "deflate" in enc:
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
    return raw


def _friendly(e: Exception, url: str, tls_hint) -> Exception:
    host = urlsplit(url).hostname or url
    reason = getattr(e, "reason", e)
    if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason):
        return RuntimeError(f"TLS sertifikası doğrulanamadı ({host}). {tls_hint or ''}".strip())
    if isinstance(reason, socket.gaierror):
        return RuntimeError(f"'{host}' adı çözülemedi (DNS)." + ("" if "." in host else " Kısa ad yerine tam adı (FQDN) deneyin."))
    if isinstance(reason, ConnectionRefusedError):
        return RuntimeError(f"{host} bağlantıyı reddetti. Adres/port doğru mu?")
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return RuntimeError(f"Zaman aşımı: {host}")
    return RuntimeError(f"{host}: {reason}")


def request(service: str, kind: str, url: str, method: str = "GET", headers=None, body=None, insecure_tls: bool = False,
            timeout_ms: int = 60000, tls_hint=None, proxy=None, raw: bool = False, follow: bool = True) -> dict:
    """Dönen: {status, headers, text, json, raw}"""
    headers = {k: v for k, v in (headers or {}).items() if k.lower() != "accept-encoding"}
    headers.setdefault("user-agent", "patch-client/1.0")  # Red Hat'in açık API'si adsız Python istemcisini reddediyor
    headers["accept-encoding"] = "identity" if raw else "gzip, deflate"
    t0 = time.monotonic()
    ms = lambda: int((time.monotonic() - t0) * 1000)
    host = urlsplit(url).netloc
    req = urllib.request.Request(url, data=body.encode("utf-8") if body is not None else None, method=method, headers=headers)
    try:
        try:
            resp = _opener(insecure_tls, proxy, follow).open(req, timeout=timeout_ms / 1000)
        except urllib.error.HTTPError as he:  # 4xx/5xx da bir yanıttır
            resp = he
        with resp:
            data = resp.read()
            res_headers = {k.lower(): v for k, v in resp.headers.items()}
            status = getattr(resp, "status", None) or resp.code
        text = "" if raw else _decode(data, res_headers.get("content-encoding", "")).decode("utf-8", errors="replace")
    except Exception as e:
        err = _friendly(e, url, tls_hint)
        logger.log("dis-cagri", f"{service}/{kind} → {host}", error=err, durationMs=ms())
        raise err from e
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if status >= 400 or service != "satellite":
        logger.log("dis-cagri", f"{service}/{kind} → {host} {status}", error=f"HTTP {status}" if status >= 400 else None, durationMs=ms())
    return {"status": status, "headers": res_headers, "text": text, "json": parsed, "raw": data if raw else None}

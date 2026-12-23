#!/usr/bin/env python3
"""Trinity - Unix patch servisi: arayüz (/api/*) ve orkestrasyon API'si (/api/v1/*) (bağımlılıksız, yalnızca Python 3.9+ standart kütüphanesi)

  python3 server.py           gerçek kullanım (ayarlar .env + data/*.json)
  python3 server.py --demo    örnek Satellite verisiyle, ayrı veri dizininde (data-demo/)
"""
from __future__ import annotations

import json
import os
import re
import signal
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from unixai.env import ROOT, env, load_env

load_env()
DEMO = "--demo" in sys.argv
if DEMO:
    os.environ.setdefault("TRINITY_DEMO_DIR", str(ROOT / "data-demo"))
    os.environ["UNIXAI_DATA_DIR"] = os.environ["TRINITY_DEMO_DIR"]

from unixai import actions, analysis, api, apikeys, auth, checks, config, events, intel, logger, patchrequests, remote, satellite, scan  # noqa: E402
from unixai.errors import ApiError  # noqa: E402

if DEMO:
    from unixai import demo

    satellite.use_demo(demo.respond)
    remote.use_demo(demo.shell)

PORT = int(env("PORT", "3000") or 3000)
HOST = env("HOST", "0.0.0.0")
PUBLIC = (ROOT / "public").resolve()
# X-Forwarded-For yalnızca bu adreslerden gelirse dikkate alınır; yoksa istemci IP'si taklit edilebilir
TRUSTED_PROXIES = {p.strip() for p in (env("TRUSTED_PROXIES", "127.0.0.1,::1") or "").split(",") if p.strip()}
HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
}
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml"}
MAX_BODY = 1_000_000


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "Trinity", "", "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def ip(self) -> str:
        peer, fwd = self.client_address[0], self.headers.get("x-forwarded-for")
        return (fwd.split(",")[-1].strip()[:64] or peer) if fwd and peer in TRUSTED_PROXIES else peer

    def reply(self, code: int, data, extra=None):
        self.send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", {"Cache-Control": "no-store", **(extra or {})})

    def send(self, code, body: bytes, ctype, extra=None):
        self.send_response(code)
        for k, v in {**HEADERS, "Content-Type": ctype, "Content-Length": str(len(body)), **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.dispatch()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    def dispatch(self):
        url = urlsplit(self.path)
        try:
            if url.path.startswith(api.PREFIX + "/"):
                self.v1(url)
            elif url.path.startswith("/api/"):
                self.api(url)
            elif self.command == "GET":
                self.static(url.path)
            else:
                self.reply(405, {"error": "Desteklenmeyen istek"})
        except ApiError as e:
            self.reply(e.status, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            traceback.print_exc()
            self.reply(500, {"error": f"Beklenmeyen hata: {e}"})

    def body(self) -> dict:
        n = int(self.headers.get("content-length") or 0)
        if n > MAX_BODY:
            self.close_connection = True
            raise ApiError("İstek çok büyük", 413)
        raw = self.rfile.read(n) if n else b""
        # CSRF: JSON zorunluluğu çapraz kaynakta CORS ön kontrolüne takılır; ayrıca tarayıcının bildirdiği kaynak denetlenir
        if "application/json" not in (self.headers.get("content-type") or "").lower():
            raise ApiError("İstek gövdesi application/json olmalı", 403)
        if (self.headers.get("sec-fetch-site") or "").lower() in ("cross-site", "same-site"):
            raise ApiError("Farklı bir siteden gelen istek reddedildi", 403)
        try:
            j = json.loads(raw) if raw else {}
        except ValueError:
            raise ApiError("Geçersiz JSON gövdesi")
        return j if isinstance(j, dict) else {}

    def v1(self, url):
        path, qs = url.path[len(api.PREFIX):], {k: v[-1] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if self.command == "GET" and path == "/openapi.json":
            return self.reply(200, api.openapi())
        body = self.body() if self.command != "GET" else {}
        header = self.headers.get("authorization")
        if header:  # anahtar gönderildiyse yalnızca ona bakılır
            key = apikeys.check(header)
            scope, client = (key["scope"], f"api:{key['name']}") if key else (None, None)
        elif satellite.is_demo() and not auth.is_enabled():
            scope, client = "operate", "örnek"
        else:
            s = auth.read_session(self.headers.get("cookie", "")) if auth.is_enabled() else None
            scope, client = ("operate" if s["isAdmin"] else "read", s["username"]) if s else (None, None)
        if not scope:
            return self.reply(401, {"error": "Geçerli bir API anahtarı gerekiyor (Authorization: Bearer …)"}, {"WWW-Authenticate": "Bearer"})
        r, params = api.find(self.command, path)
        if r["scope"] == "operate" and scope != "operate":
            raise ApiError("Bu işlem için 'operate' yetkili anahtar gerekiyor", 403)
        code, out = api.call(r, params, qs, body, client)
        if isinstance(out, str):
            return self.send(code, out.encode("utf-8"), r["media"] + "; charset=utf-8", {"Cache-Control": "no-store"})
        self.reply(code, out)

    def api(self, url):
        method, path = self.command, url.path
        route, qs = f"{method} {path}", {k: v[0] for k, v in parse_qs(url.query).items()}
        body = self.body() if method != "GET" else {}
        session = auth.read_session(self.headers.get("cookie", "")) if auth.is_enabled() else None

        if route == "GET /api/health":
            return self.reply(200, {"status": "ok"})
        if route == "POST /api/auth/login":
            if not auth.is_enabled():
                raise ApiError("Giriş etkin değil")
            try:
                user = auth.authenticate(body.get("username"), body.get("password"), self.ip())
            except ApiError as e:
                logger.log("giris", "Giriş başarısız", user=str(body.get("username") or "")[:80], error=e, ip=self.ip())
                raise
            logger.log("giris", "Giriş başarılı", user=user["username"], ip=self.ip())
            value, age = auth.create_session(user)
            return self.reply(200, {"user": user}, {"Set-Cookie": auth.cookie_header(value, age)})
        if route == "POST /api/auth/logout":
            return self.reply(200, {"ok": True}, {"Set-Cookie": auth.cookie_header("", 0)})
        if auth.is_enabled() and not session:
            return self.reply(401, {"authRequired": True, "type": auth.status()["type"], "error": "Oturum açmanız gerekiyor"})
        admin = session["isAdmin"] if session else True
        user = session["username"] if session else "anonim"

        if route == "GET /api/me":
            return self.reply(200, {"user": session, "authEnabled": auth.is_enabled(), "isAdmin": admin, "sshReady": remote.is_configured(), "demo": satellite.is_demo()})
        # ---- okuma ----
        if route == "GET /api/overview":
            return self.reply(200, scan.overview())
        if route == "GET /api/cves":
            return self.reply(200, {"items": scan.cve_list()})
        m = re.match(r"^/api/cves/([^/]+)$", path)
        if m and method == "GET":
            return self.reply(200, analysis.explain(unquote(m.group(1))))
        if route == "GET /api/hosts":
            return self.reply(200, {"items": scan.host_list()})
        m = re.match(r"^/api/hosts/(\d{1,12})$", path)
        if m and method == "GET":
            return self.reply(200, scan.host_detail(int(m.group(1))))
        m = re.match(r"^/api/errata/([^/]+)$", path)
        if m and method == "GET":
            adv = unquote(m.group(1)).upper()
            if not satellite.ADVISORY_RE.match(adv):
                raise ApiError("Geçersiz errata numarası")
            return self.reply(200, {**satellite.erratum(adv), "link": f"https://access.redhat.com/errata/{adv}"})
        if route == "GET /api/actions":
            return self.reply(200, actions.listing())
        if route == "GET /api/scan":
            return self.reply(200, scan.state())
        # ---- değişiklik: yönetici ----
        if not admin:
            raise ApiError("Bu işlem için yönetici yetkisi gerekiyor", 403)
        if route == "POST /api/scan":
            logger.log("tarama", "Tarama başlatıldı", user=user)
            return self.reply(202, scan.start(user))
        m = re.match(r"^/api/actions/([0-9a-f]{12})$", path)
        if m and method == "POST":
            return self.reply(200, actions.update(m.group(1), body, user))
        if route == "GET /api/settings":
            return self.reply(200, {"satellite": satellite.view(), "ssh": remote.view(), "policy": config.get(),
                                    "webhook": events.view(), "apiKeys": apikeys.listing(), "intel": intel.status()})
        saves = {"POST /api/settings/satellite": satellite.save, "POST /api/settings/ssh": remote.save, "POST /api/settings/policy": config.save, "POST /api/settings/webhook": events.save}
        if route in saves:
            out = saves[route](body, user)
            logger.log("ayar", path.rsplit("/", 1)[1] + " ayarları değişti", user=user)
            return self.reply(200, out)
        if route == "POST /api/settings/api-keys":
            out = apikeys.create(body, user)
            logger.log("ayar", f"API anahtarı üretildi: {body.get('name')} ({body.get('scope', 'read')})", user=user)
            return self.reply(201, out)
        m = re.match(r"^/api/settings/api-keys/([0-9a-f]{12})$", path)
        if m and method == "DELETE":
            out = apikeys.revoke(m.group(1))
            logger.log("ayar", "API anahtarı iptal edildi", user=user, key=m.group(1))
            return self.reply(200, out)
        tests = {"POST /api/settings/satellite/test": satellite.test, "POST /api/settings/webhook/test": events.test,
                 "POST /api/settings/intel/test": lambda: intel.refresh(force=True)}
        if route in tests:
            try:
                return self.reply(200, tests[route]())
            except Exception as e:
                return self.reply(200, {"ok": False, "error": str(e)[:400]})
        raise ApiError("Bilinmeyen uç nokta", 404)

    def static(self, path: str):
        target = (PUBLIC / (unquote(path).lstrip("/\\") or "index.html")).resolve()
        if PUBLIC not in target.parents or not target.is_file() or target.suffix not in MIME:
            return self.reply(404, {"error": "Bulunamadı"})
        self.send(200, target.read_bytes(), MIME[target.suffix], {"Cache-Control": "no-cache"})


def main():
    api.load()
    checks.recover()
    events.recover()
    patchrequests.recover()
    if DEMO and not scan.raw():
        scan.start("örnek veri")
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    print(f"\n  Trinity     →  http://localhost:{PORT}" + ("   (ÖRNEK VERİ)" if DEMO else ""))
    print(f"  Satellite   →  {'örnek' if DEMO else satellite.get()['url'] if satellite.is_configured() else 'tanımlı değil (Ayarlar → Satellite)'}")
    print("  Giriş       →  " + (auth.status()["type"] if auth.is_enabled() else "KAPALI: .env'de ADMIN_PASSWORD veya LDAP_SERVER tanımlayın") + "\n", flush=True)
    if not DEMO:
        scan.start_scheduler()
        checks.start_watch()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        httpd.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()

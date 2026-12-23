"""Uçtan uca test: sahte Satellite (HTTPS) + gerçek server.py (internet gerekmez):  python3 scripts/test_e2e.py"""
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="trinity-test-"))
os.environ.update(UNIXAI_DATA_DIR=str(tmp / "unit"), LOG_DIR=str(tmp / "unit-logs"))
sys.path.insert(0, str(ROOT))
from unixai import demo  # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(f"  {'OK  ' if cond else 'HATA'} {msg}", flush=True)
    fails += 0 if cond else 1


# ---- uçtan uca ----
seen = {"auth": set(), "methods": set(), "fail_host": None}


class Sat(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        seen["methods"].add(self.command)
        seen["auth"].add(self.headers.get("authorization"))
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query))
        if self.headers.get("authorization") != "Basic dHJpbml0eS1ybzpnaXpsaS1wYXQ=":  # trinity-ro:gizli-pat
            code, body = 401, {}
        elif seen["fail_host"] and q.get("host_id") == seen["fail_host"]:
            code, body = 500, {}
        else:
            q["per_page"] = str(min(5, int(q.get("per_page", 20))))  # sunucu sayfa boyutunu kısarsa da eksiksiz okunmalı
            code, body = 200, demo.respond(u.path, q)
        b = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_POST = do_PUT = do_DELETE = do_GET


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(tmp / "k.pem"), "-out", str(tmp / "c.pem")],
               check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
sat = ThreadingHTTPServer(("127.0.0.1", 0), Sat)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
sat.socket = ctx.wrap_socket(sat.socket, server_side=True)
threading.Thread(target=sat.serve_forever, daemon=True).start()
probe = ThreadingHTTPServer(("127.0.0.1", 0), Sat)
PORT = probe.server_address[1]
probe.server_close()

data, logs = tmp / "data", tmp / "logs"
data.mkdir()
(data / "policy.json").write_text(json.dumps({"intel": {"feeds": False, "redhat": False, "proxy": ""}, "criticalHosts": ["web*"]}), encoding="utf-8")
env = {**os.environ, "UNIXAI_DATA_DIR": str(data), "LOG_DIR": str(logs), "PORT": str(PORT), "HOST": "127.0.0.1", "ADMIN_USER": "admin", "ADMIN_PASSWORD": "test-parola-1",
       "LDAP_SERVER": "", "LDAP_URL": "", "SATELLITE_URL": "", "SATELLITE_USER": "", "SATELLITE_PASSWORD": ""}
out = open(tmp / "server.out", "wb")
srv = subprocess.Popen([sys.executable, str(ROOT / "server.py")], cwd=str(ROOT), env=env, stdout=out, stderr=subprocess.STDOUT)
cookie, keys = {}, []


def api(path, body=None, headers=None, method=None):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api{path}", data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"content-type": "application/json", **cookie, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.headers.get("set-cookie"):
                cookie["cookie"] = r.headers["set-cookie"].split(";")[0]
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def scan():
    st, r = api("/scan", {})
    assert st == 202, r
    for _ in range(150):
        s = api("/scan")[1]
        if not s["running"]:
            return s
        time.sleep(.1)
    raise RuntimeError("tarama bitmedi")


def v1(path, body=None, key=None, method=None):
    """Çerezsiz, yalnızca API anahtarıyla"""
    saved = dict(cookie)
    cookie.clear()
    try:
        return api("/v1" + path, body, {"authorization": f"Bearer {key}"} if key else None, method)
    finally:
        cookie.update(saved)


def acts():
    return api("/actions")[1]


try:
    for _ in range(60):
        try:
            if api("/health")[0] == 200:
                break
        except OSError:
            time.sleep(.2)

    print("Giriş ve güvenlik")
    check(api("/overview")[0] == 401 and api("/scan", {})[0] == 401 and api("/settings")[0] == 401, "girişsiz erişim yok")
    check(api("/auth/login", {"username": "admin", "password": "yanlis"})[0] == 401, "hatalı parola reddedilir")
    check(api("/auth/login", {"username": "admin", "password": "test-parola-1"})[0] == 200 and api("/me")[1]["isAdmin"], "giriş")
    check(api("/scan", {}, {"sec-fetch-site": "cross-site"})[0] == 403 and api("/scan", {}, {"content-type": "text/plain"})[0] == 403, "CSRF: başka siteden ve JSON olmayan istek reddedilir")
    for p in ("/..%2fserver.py", "/%2e%2e/.env", "/../data/policy.json"):
        try:
            code = urllib.request.urlopen(f"http://127.0.0.1:{PORT}{p}").status
        except urllib.error.HTTPError as e:
            code = e.code
        check(code == 404, f"public dışına çıkılamaz: {p}")

    print("Satellite ayarı")
    check(api("/scan", {})[0] == 400, "ayar yokken tarama anlaşılır hata verir")
    url = f"https://127.0.0.1:{sat.server_address[1]}"
    ok = {"url": url, "user": "trinity-ro", "password": "gizli-pat", "organization": "Örnek Kurum", "staleDays": 3, "insecureTls": True}
    check(api("/settings/satellite", {**ok, "url": "http://x"})[0] == 400, "http:// reddedilir")
    st, v = api("/settings/satellite", ok)
    check(st == 200 and v["password"] == v["mask"] and "gizli-pat" not in json.dumps(api("/settings")[1]), "parola arayüze dönmez")
    check(api("/settings/satellite", {**v, "url": "https://baska.ornek"})[0] == 400, "maskeli parola başka adrese taşınamaz")
    t = api("/settings/satellite/test", {})[1]
    check(t.get("ok") and t["hosts"] == 13, f"bağlantı testi {t}")
    api("/settings/satellite", {**ok, "password": "yanlis"})
    check("401" in api("/settings/satellite/test", {})[1]["error"], "yanlış parola anlaşılır hata verir")
    api("/settings/satellite", ok)

    print("Tarama")
    s = scan()
    o = api("/overview")[1]
    check(not s["error"] and o["totals"]["hosts"] == 13 and o["totals"]["errata"] == 12, f"13 sunucu, 12 errata (sayfalı okuma) {s['error'] or o['totals']}")
    check(o["totals"]["stale"] == 1 and o["totals"]["vulnerable"] == 10, "eski check-in ve açığı olan sunucular")
    check(o["minor"]["counts"]["upgrade"] >= 7 and o["minor"]["counts"]["major"] == 1, "minor / majör sayıları")
    hosts = {h["name"].split(".")[0]: h for h in api("/hosts")[1]["items"]}
    check(hosts["web01"]["wave"].startswith("3") and hosts["app02"]["wave"].startswith("2") and hosts["app03"]["wave"].startswith("1"), "dalga lifecycle ortamından")
    check(hosts["web01"]["critical"] and not hosts["db01"]["critical"], "kritik sunucu kalıbı")
    check((hosts["web01"]["ready"], hosts["web01"]["errata"]) == (3, 4), "hazır / bekleyen ayrımı")
    c = api("/cves/CVE-2024-6387")[1]
    check(c["open"] and len(c["hosts"]) == 3 and "3 sunucuda yama hazır" in c["analysis"]["yapilacaklar"][0], "CVE ayrıntısı ve analiz")
    c = api("/cves/CVE-2099-12345")[1]
    check(not c["open"] and "etkilenmediğimiz anlamına gelmez" in c["analysis"]["etki"], "Satellite'ın bilmediği CVE için 'etkilenmiyoruz' denmez")
    check(api("/cves/x;rm")[0] == 400 and api("/errata/abc")[0] == 400 and api("/errata/RHSA-2024:4312")[1]["cves"] == ["CVE-2024-6387"], "numara denetimi, errata içeriği")

    print("Aksiyonlar ve doğrulama")
    a = acts()["items"]
    kinds = {x["kind"] for x in a}
    check(kinds == {"patch", "content", "minor", "major", "checkin"}, f"beş aksiyon türü {kinds}")
    cv = next(x for x in a if x["kind"] == "content" and "rhel9" in x["title"])
    check(len(cv["hosts"]) == 3 and "hammer content-view publish" in cv["steps"][0]["commands"][0], "content view aksiyonu")
    check(not any("RHSA-2025:15661" in x["errata"] and "web01.ornek.local" in x["hosts"] for x in a if x["kind"] == "patch" and x["wave"].startswith("3")), "sunulmayan yama uygulama listesine girmez")
    p1 = next(x for x in a if x["kind"] == "patch" and x["wave"].startswith("1"))
    cmd = p1["steps"][0]["commands"][0]
    check("katello_errata_install" in cmd and "app03.ornek.local" in cmd and "RHSA-2024:4312" in cmd, "Satellite uygulama komutu")
    k = p1["key"]
    check(api(f"/actions/{k}", {"status": "kabul", "note": "", "until": "2099-01-01"})[0] == 400, "gerekçesiz risk kabulü reddedilir")
    check(api(f"/actions/{k}", {"status": "kabul", "note": "test", "until": "2020-01-01"})[0] == 400, "geçmiş tarihli risk kabulü reddedilir")
    r = api(f"/actions/{k}", {"status": "kabul", "note": "bakım penceresi", "until": (date.today() + timedelta(days=9)).isoformat()})[1]
    check(r["status"] == "kabul", "risk kabulü")
    r = api(f"/actions/{k}", {"status": "uygulandi", "assignee": "Linux ekibi", "note": ""})[1]
    check(r["status"] == "uygulandi" and r["assignee"] == "Linux ekibi", "uygulandı işareti")
    demo.fixed.add(("app03", p1["errata"][0]))
    scan()
    r = next(x for x in acts()["items"] if x["key"] == k)
    check(r["status"] == "eksik" and r["left"] == ["app03.ornek.local"], "yarım kalan yama 'eksik' olarak döner")
    demo.fixed.update(("app03", e) for e in demo.HOSTS[4][6])
    scan()
    d = acts()
    done = next((x for x in d["closed"] if x["key"] == k), None)
    check(done and not done["moved"] and k not in {x["key"] for x in d["items"]}, "tamamı kapanınca taramayla doğrulanıp kapanır")

    print("Orkestrasyon API'si")
    check(v1("/plan")[0] == 401 and v1("/plan", key="trn_yanlis")[0] == 401, "anahtarsız ve yanlış anahtarla erişim yok")
    ro, op = (api("/settings/api-keys", {"name": n, "scope": sc})[1]["key"] for n, sc in (("okuma", "read"), ("orkestrasyon", "operate")))
    keys += [ro, op]
    check(ro not in (data / "api-keys.json").read_text() and "hash" not in json.dumps(api("/settings")[1]["apiKeys"]), "anahtar düz metin saklanmaz, özeti arayüze gitmez")
    check(v1("/scans", {}, ro)[0] == 403 and v1("/results", {"results": []}, ro)[0] == 403, "okuma anahtarı işlem yapamaz")
    one = {"phase": "now", "hosts": ["web01"]}
    check(v1("/checks", one, ro)[0] == 403 and v1("/checks", one, op)[0] == 400, "okuma anahtarı kontrol başlatamaz; SSH tanımsızken anlaşılır hata")
    check(api("/settings", None, {"authorization": f"Bearer {op}", "cookie": ""})[0] == 401, "API anahtarı ayarlara erişemez")
    spec = v1("/openapi.json")[1]
    gets = [o["get"]["x-example"] for o in spec["paths"].values() if o.get("get", {}).get("x-example")]
    check(len(gets) >= 13 and all(v1(e, key=ro)[0] == 200 for e in gets), f"OpenAPI'deki {len(gets)} okuma ucunun örneği çalışıyor")
    check(v1("/plan?priorty=P1", key=ro)[0] == 400 and v1("/plan?priority=P9", key=ro)[0] == 400 and v1("/plan?wave=yok", key=ro)[0] == 400 and v1("/hosts?perPage=0", key=ro)[0] == 400, "yanlış yazılan veya geçersiz filtre reddedilir")
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/v1/metrics", headers={"authorization": f"Bearer {ro}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        check(r.headers["content-type"].startswith("text/plain") and b"trinity_open_fixes" in r.read() and v1("/metrics")[0] == 401, "Prometheus ucu düz metin ve anahtarlı")
    check(v1("/yok", key=ro)[0] == 404 and v1("/plan", {}, op)[0] == 405, "bilinmeyen uç 404, yanlış yöntem 405")
    r, f = v1("/vulnerabilities?perPage=1", key=ro)[1], v1("/vulnerabilities?priority=P2", key=ro)[1]  # istismar kaynakları kapalı: P1 yok
    check(len(r["items"]) == 1 < r["total"] and 0 < f["total"] < r["total"] and {x["priority"] for x in f["items"]} == {"P2"}, "zafiyet listesi, sayfalama")
    r = v1("/vulnerabilities/CVE-2025-38352/hosts", key=ro)[1]["items"]
    ready = v1("/vulnerabilities/CVE-2025-38352/hosts?installable=true", key=ro)[1]["items"]
    check(len(r) == 4 and [h["name"] for h in ready] == ["app02.ornek.local"], "CVE hangi sunuculara uygulanabilir, hangisine hemen")

    def plan(q=""):
        p = v1("/plan" + q, key=ro)[1]
        return p, {h["name"].split(".")[0]: h for w in p["waves"] for h in w["hosts"]}

    p, ph = plan()
    check([w["name"][0] for w in p["waves"]] == ["2", "3"] and set(ph) == {"app02", "web01", "web02", "app01", "db01", "db02", "k8s01", "legacy01"} and not p["demo"], f"plan dalga sırasında {list(ph)}")
    check({"name": "yedek01.ornek.local", "reason": "host_stale"}.items() <= p["excluded"][0].items(), "bilgi göndermeyen sunucu plana girmez, nedeni yazılır")
    check("RHSA-2025:15661" not in ph["web01"]["errata"] and any(b["name"].startswith("web01") for b in p["needsContentView"]), "content view'de olmayan yama ayrı listelenir")
    check(plan()[0]["planId"] == p["planId"] and set(plan("?cve=CVE-2024-6387")[1]) == {"web01", "web02"}, "planId sabit, CVE filtresi")
    ids = ph["web01"]["errata"]
    bad = [{"results": []}, {"results": [{"host": "yok", "errata": ids, "status": "success"}]}, {"results": [{"host": "web01", "errata": ["x"], "status": "success"}]}, {"results": [{"host": "web01", "errata": ids, "status": "belki"}]}]
    check([v1("/results", b, op)[0] for b in bad] == [400, 404, 400, 400] and v1("/results", key=ro)[1]["total"] == 0, "geçersiz sonuç bildirimi reddedilir, hiçbiri yazılmaz")
    st, r = v1("/results", {"runId": "is-1", "results": [{"host": "web01", "errata": ids, "status": "success"}, {"host": "db02.ornek.local", "errata": ph["db02"]["errata"], "status": "failed", "message": "disk dolu"}]}, op)
    p, ph2 = plan()
    check(st == 201 and r["failed"] == 1 and "web01" not in ph2 and any(x["reason"] == "awaiting_verification" for x in p["excluded"]), "bildirilen yama taramaya kadar yeniden planlanmaz")
    check(ph2["db02"]["lastResult"]["message"] == "disk dolu", "başarısız sunucu planda son hatasıyla kalır")
    demo.fixed.update(("web01", e) for e in ids[:-1])
    scan_v1 = v1("/scans", {}, op)
    while v1("/status", key=ro)[1]["scan"]["running"]:
        time.sleep(.1)
    r = v1("/results?host=web01.ornek.local", key=ro)[1]["items"][0]
    check(scan_v1[0] == 202 and r["verification"] == "still_open" and r["stillOpen"] == [ids[-1]] and plan()[1]["web01"]["errata"] == [ids[-1]], "eksik kalan yama tarama ile yakalanıp plana döner")
    demo.fixed.add(("web01", ids[-1]))
    scan()
    check(v1("/results?runId=is-1&verification=verified", key=ro)[1]["total"] == 1 and "web01" not in plan()[1], "tamamlanınca doğrulanır")
    a = next(x for x in v1("/actions?kind=patch", key=ro)[1]["items"] if "db02.ornek.local" in x["hosts"])
    r = v1("/actions/" + a["id"], {"status": "risk_accepted", "note": "bakım", "until": "2099-01-01"}, op)[1]
    p, ph2 = plan()
    check(r["status"] == "risk_accepted" and "db02" not in ph2 and any(x["reason"] == "risk_accepted" and x["name"].startswith("db02") for x in p["excluded"]), "risk kabulü plandan çıkarır")
    r = v1("/patch-requests?status=waiting", key=ro)[1]["items"]
    w = {"windows": [{"start": "2098-01-01T22:00:00+03:00", "end": "2098-01-02T05:00:00+03:00", "hosts": ["app02"]}]}
    rid = next(x["id"] for x in r if any(h["name"].startswith("app02") for h in x["hosts"]))
    check(v1(f"/patch-requests/{rid}/windows", w, ro)[0] == 403 and v1(f"/patch-requests/{rid}/windows", w, op)[0] == 200 and v1("/patch-requests/yok/windows", w, op)[0] == 404, "adres tanımsızken de talep okunur, pencereyi yalnızca işlem anahtarı bildirir")
    check(plan()[1]["app02"]["window"]["opensAt"].startswith("2098-01-01") and v1("/patch-requests", {}, op)[0] == 409, "bildirilen pencere planda, yinelenen talep reddedilir")
    kid = next(k["id"] for k in api("/settings")[1]["apiKeys"] if k["name"] == "okuma")
    check(api(f"/settings/api-keys/{kid}", {}, method="DELETE")[0] == 200 and v1("/plan", key=ro)[0] == 401, "iptal edilen anahtar hemen geçersiz")

    print("Hata dayanıklılığı")
    seen["fail_host"] = "1"
    scan()
    h = api("/hosts/1")[1]
    check(h["error"] and len(h["items"]) == 1, "okunamayan sunucunun açıkları kapanmış sayılmaz")
    seen["fail_host"] = None
    good = api("/overview")[1]["at"]
    api("/settings/satellite", {**ok, "password": "yanlis"})
    s = scan()
    check("401" in s["error"] and api("/overview")[1]["at"] == good, "tarama başarısızsa önceki sonuç korunur")
    api("/settings/satellite", ok)

    print("Politika")
    pol = api("/settings")[1]["policy"]
    check(api("/settings/policy", {**pol, "waves": [{"name": "Test", "match": ["test"]}]})[0] == 400, "'*' içermeyen dalga planı reddedilir")
    check(api("/settings/policy", {**pol, "sla": {**pol["sla"], "Critical": 0}})[0] == 400 and api("/settings/policy", {**pol, "extraReleases": {"9.x": "2027"}})[0] == 400, "geçersiz SLA ve sürüm reddedilir")
    check(api("/settings/policy", {**pol, "extendedSupport": "elcp"})[0] == 200, "ELCP seçildi")
    scan()
    hosts = {h["name"].split(".")[0]: h for h in api("/hosts")[1]["items"]}
    check(hosts["web01"]["minor"]["decision"] == "stay", "ELCP seçilince 9.4 için minor upgrade istenmez")

    print("Gizlilik")
    text = "".join(p.read_text(encoding="utf-8") for p in logs.rglob("*.jsonl")) + (tmp / "server.out").read_text(encoding="utf-8", errors="replace")
    check(all(k not in text for k in keys) and "gizli-pat" not in text and "Z2l6bGktcGF0" not in text and "test-parola-1" not in text and "dHJpbml0eS1ybzpnaXps" not in text, "parola ve token loglarda yok")
    check(seen["methods"] == {"GET"}, f"Satellite'a yalnızca GET gider {seen['methods']}")
finally:
    srv.terminate()
    srv.wait(timeout=10)
    out.close()
    if fails or sys.exc_info()[0]:
        print((tmp / "server.out").read_text(encoding="utf-8", errors="replace")[-3000:])
    sat.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'TÜMÜ GEÇTİ' if not fails else f'{fails} HATA'}")
sys.exit(1 if fails else 0)

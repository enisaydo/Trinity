"""Yama talebi, bakım penceresi, webhook ve ölçüm testleri (internet gerekmez):  python3 scripts/test_process.py"""
import base64
import hashlib
import hmac
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="trinity-test-"))
os.environ.update(UNIXAI_DATA_DIR=str(tmp / "data"), LOG_DIR=str(tmp / "logs"))
sys.path.insert(0, str(ROOT))
from unixai import checks, config, demo, events, metrics, patchrequests as pr, plan, remote, satellite, scan  # noqa: E402
from unixai.api import data  # noqa: E402
from unixai.errors import ApiError  # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(f"  {'OK  ' if cond else 'HATA'} {msg}", flush=True)
    fails += 0 if cond else 1


def refuses(fn, word=""):
    try:
        fn()
    except ApiError as e:
        return word in str(e)
    return False


got, answer = [], []


class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"])).decode()
        got.append((dict((k.lower(), v) for k, v in self.headers.items()), body))
        code = answer.pop(0) if answer else 200
        code, out = code if isinstance(code, tuple) else (code, {})
        out = json.dumps(out(json.loads(body)) if callable(out) else out).encode()
        self.send_response(code)
        if code == 302:
            self.send_header("location", "/baska")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):  # yönlendirme izlenirse buraya düşer
        got.append(({}, "YÖNLENDİRME İZLENDİ"))
        self.send_response(200)
        self.end_headers()


def until(fn, sec=8):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(.05)
    return False


try:
    satellite.use_demo(demo.respond)
    remote.use_demo(demo.shell)
    checks.RETRY, events.DELAYS = .05, [0, .1, .1, .1]
    config.save({"intel": {"feeds": False, "redhat": False}})
    W = [w["name"] for w in config.get()["waves"]]

    print("Webhook")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/hook"
    check(refuses(lambda: events.save({"url": "http://orkestrasyon.ornek/x"})) and refuses(lambda: events.save({"url": "https://a:b@ornek/x"})) and refuses(lambda: events.save({"url": url, "secret": "whsec_kisa"})), "şifresiz adres, adreste parola ve zayıf anahtar reddedilir")
    secret = events.save({"url": url, "authorization": "Bearer gizli-orkestrasyon", "requestPriority": "off"})["newSecret"]
    v = events.view()
    check(secret.startswith("whsec_") and v["secret"] == v["authorization"] == satellite.MASK and events.save(v)["newSecret"] is None and events.get()["secret"] == secret, "anahtar bir kez gösterilir, maskeyle kayıt anahtarı korur")
    check(refuses(lambda: events.save({**v, "url": "https://baska.ornek/x"})), "maskeli anahtar başka adrese taşınamaz")
    scan.start("test")
    check(until(lambda: got) and until(lambda: events.rows()[0]["delivery"]["status"] == "delivered"), "tarama bitince bildirim ulaşır")
    h, body = got[0]
    sig = base64.b64encode(hmac.new(base64.b64decode(secret[6:]), f"{h['webhook-id']}.{h['webhook-timestamp']}.{body}".encode(), hashlib.sha256).digest()).decode()
    j = json.loads(body)
    check(h["authorization"] == "Bearer gizli-orkestrasyon" and h["webhook-signature"] == "v1," + sig and abs(time.time() - int(h["webhook-timestamp"])) < 60, "imza doğrulanır")
    check(j["type"] == "scan.completed" and j["demo"] is True and j["data"]["totals"]["hosts"] == 13 and j["id"] == h["webhook-id"], "olay içeriği")
    got.clear()
    answer[:] = [500, 302, 200]
    events.emit("scan.failed", {"error": "x"})
    check(until(lambda: events.rows()[0]["delivery"]["status"] == "delivered") and len(got) == 3 and len({g[0].get("webhook-id") for g in got}) == 1, "hata ve yönlendirmede aynı id ile yeniden denenir")
    answer[:] = [500] * 4
    events.emit("scan.failed", {"error": "x"})
    check(until(lambda: events.rows()[0]["delivery"]["status"] == "failed") and events.rows()[0]["delivery"]["attempts"] == 4, "dört denemeden sonra bırakılır, kayıt kalır")
    check(all(x not in "".join(p.read_text(encoding="utf-8") for p in (tmp / "logs").rglob("*.jsonl")) for x in (secret, "gizli-orkestrasyon")), "imza anahtarı ve Authorization loglarda yok")

    print("Yama talebi")
    now = datetime.now(timezone.utc)
    t = lambda h: (now + timedelta(hours=h)).isoformat(timespec="minutes")
    W1 = {h["name"].split(".")[0]: h["id"] for h in scan.raw()["hosts"]}
    of = lambda r, n: next(h for h in r["hosts"] if h["name"].startswith(n))
    events.save({**events.view(), "requestPriority": "P4"})
    got.clear()
    answer[:] = [200, (200, lambda b: {"windows": [{"start": t(-1), "end": t(2), "hosts": ["app03"]}]})]  # scan.completed, patch.requested
    scan._scan("test")
    check(until(lambda: len(got) == 2) and until(lambda: pr.rows()[0].get("answeredAt")), "tarama bitince talep gönderilir, yanıttaki pencere işlenir")
    d = json.loads(got[1][1])
    v = next(v for v in d["data"]["vulnerabilities"] if v["cve"] == "CVE-2024-6387")
    check(d["type"] == "patch.requested" and set(v["hosts"]) == {"web01.ornek.local", "web02.ornek.local", "app03.ornek.local"} and v["errata"] == ["RHSA-2024:4312"] and v["reasons"], "istek: şu açık var, şu sunuculara geçilmeli")
    check(len(d["data"]["hosts"]) == 9 and not any(h["name"].startswith("yedek01") for h in d["data"]["hosts"]) and "RHSA-2025:15661" not in of(d["data"], "web01")["errata"], "bilgisi eski sunucu ve content view'de olmayan yama talep edilmez")
    r = pr.rows()[0]
    check(of(r, "app03")["status"] == "scheduled" and of(r, "web01")["status"] == "waiting" and pr.view(r)["status"] == "waiting" and r["delivery"]["status"] == "delivered", "yalnızca bildirilen sunucu planlandı")
    n = len(pr.rows())
    scan._scan("test")
    check(len(pr.rows()) == n, "aynı yama ikinci taramada yeniden talep edilmez")
    rid = r["id"]
    bad = [{}, {"windows": [{"start": t(1), "end": "2099-01-01T10:00:00"}]}, {"windows": [{"start": t(3), "end": t(1)}]}, {"windows": [{"start": t(-3), "end": t(-1)}]}, {"windows": [{"start": t(1), "end": t(2), "hosts": ["web01"]}, {"start": t(1), "end": t(2), "hosts": ["yok"]}]}, {"windows": "x"}, {"windows": [{"start": t(1), "end": t(24 * 40)}]}]
    check(all(refuses(lambda b=b: pr.respond(rid, b, "t")) for b in bad) and of(pr.get(rid), "web01")["status"] == "waiting", "saat dilimsiz, ters, geçmiş veya bilinmeyen sunuculu pencere reddedilir, hiçbiri yazılmaz")
    pr.respond(rid, {"windows": [{"start": t(5), "end": t(8), "wave": W[2]}], "decline": {"reason": "yıl sonu", "hosts": ["db01"]}}, "t")
    x = pr.get(rid)
    check(of(x, "web01")["window"]["start"].startswith(t(5)[:16]) and of(x, "db01")["status"] == "declined" and of(x, "app02")["status"] == "waiting", "dalgaya pencere, tek sunucuya ret")

    print("Plan ve geçiş kararı")
    p = plan.build(scan.raw())
    ph = {h["name"].split(".")[0]: h for w in p["waves"] for h in w["hosts"]}
    check(ph["app03"]["window"]["open"] is True and ph["web01"]["window"]["open"] is False and ph["web01"]["window"]["opensAt"] and ph["app02"]["window"]["open"] is None, "plan her sunucunun bildirilen penceresini verir")
    check("db01" not in ph and any(e["reason"] == "declined" and e["name"].startswith("db01") for e in p["excluded"]), "reddedilen sunucu plandan çıkar")
    q = plan.build(scan.raw(), open_now=True)
    check([h["name"] for w in q["waves"] for h in w["hosts"]] == ["app03.ornek.local"] and {"outside_window", "no_window"} <= {e["reason"] for e in q["excluded"]}, "openNow yalnızca penceresi açık olanları verir")

    def go(phase, **b):
        c = checks.start({"phase": phase, "runId": "is", "waitMinutes": 0, **b}, "test", scan.raw(), lambda k: data.find_host(scan.raw(), k))
        assert until(lambda: checks.get(c["id"])["status"] == "finished", 20)

    go("before", hosts=["app03", "web01", "k8s01"])
    g = checks.gate("is")
    check(g["decision"] == "proceed" and g["nextHosts"] == ["app03.ornek.local"], "penceresi açık dalgaya geçilir")
    go("after", hosts=["app03"])
    g = checks.gate("is")
    check(g["decision"] == "wait" and g["nextWave"] == W[2] and g["opensAt"] and "bakım penceresi kapalı" in g["reason"], f"pencere açılana kadar beklenir: {g['reason']}")
    check(until(lambda: any(e["type"] == "check.completed" and e["data"]["gate"]["decision"] == "wait" for e in events.rows())), "kontrol olayı geçiş kararını taşır")
    pr.respond(rid, {"windows": [{"start": t(-1), "end": t(2), "hosts": ["k8s01"]}]}, "t")
    g = checks.gate("is")
    check(g["decision"] == "proceed" and g["nextHosts"] == ["k8s01.ornek.local"], "pencere değişince son bildirim geçerli; dalganın yalnızca açık sunucusuna geçilir")
    go("after", hosts=["k8s01"])
    check(checks.gate("is")["decision"] == "wait", "dalganın kalanı penceresini bekler")
    time.sleep(1.1)
    real, pr.Windows.status = pr.Windows.status, lambda self, i: {"open": True, "reason": None, "openedAt": datetime.now(timezone.utc).isoformat(), "opensAt": None, "closesAt": None}
    g = checks.gate("is")
    pr.Windows.status = real
    check(g["decision"] == "proceed" and g["nextHosts"] == ["web01.ornek.local"], "penceresi sonradan açılan sunucuya sıra gelir, iş kilitlenmez")

    print("Pencere sonrası")
    late = datetime.now(timezone.utc) + timedelta(hours=9)
    check(pr.Windows(late).status(W1["web01"])["reason"] == "window_ended", "biten pencere açık sayılmaz")
    demo.fixed.update(("app03", e) for e in demo.HOSTS[4][6])
    all_ = pr.rows()
    of(all_[0], "web01")["window"] = {"start": t(-9), "end": t(-8)}
    pr.write_json(pr.FILE, all_)
    got.clear()
    answer[:] = [200, (200, {"windows": [{"start": "yarın", "end": "öbür gün"}]})]
    scan._scan("test")
    check(until(lambda: len(got) == 2 and pr.rows()[0].get("answerError")), "anlaşılmayan yanıt talebi bozmaz, nedeni görünür")
    x, new = pr.get(rid), pr.rows()[0]
    check(of(x, "app03")["status"] == "done" and of(x, "web01")["status"] == "missed" and [h["name"] for h in new["hosts"]] == ["web01.ornek.local"], "kapanan sunucu kapanır, penceresi kaçan yeniden talep edilir")
    answer[:] = [500] * 4
    pr.send(new)
    check(until(lambda: pr.get(new["id"])["delivery"]["status"] == "failed"), "ulaşmayan talep belli olur")
    got.clear()
    scan._scan("test")
    check(until(lambda: any(json.loads(b)["data"].get("requestId") == new["id"] for _, b in list(got))), "ulaşmayan talep sonraki taramada yeniden gönderilir")
    check(pr.create(scan.raw(), "t", cve="CVE-2024-6387") is None, "talep edilmişler için elle ikinci talep açılmaz")
    events.save({**events.view(), "requestPriority": "off"})
    demo.fixed.clear()

    print("Ölçümler")
    (tmp / "data" / metrics.FILE).unlink(missing_ok=True)
    scan._scan("test")
    s = scan.raw()
    check(metrics.report(s)["total"]["closed"] == 0 and metrics.report(s)["total"]["meanDays"] is None, "kapanan yokken ortalama uydurulmaz")
    for h in s["hosts"]:
        for e in h["errata"]:
            e["first"] = (datetime.now(timezone.utc) - timedelta(days=4)).isoformat().replace("+00:00", "Z")
    s["errata"]["RHSA-2025:14137"]["due"] = "2099-01-01"
    before = metrics.report(s)["total"]["open"]
    demo.fixed.update({("k8s01", "RHSA-2025:14137"), ("web01", "RHSA-2024:4312")})
    real = satellite.host_errata

    def broken(i):
        if i == 2:  # web02 okunamıyor
            raise RuntimeError("okunamadı")
        return real(i)

    satellite.host_errata = broken
    scan._scan("test")
    satellite.host_errata = real
    r = metrics.report(scan.raw())
    check(r["total"]["closed"] == 2 and r["total"]["meanDays"] == 4.0 and r["total"]["onTimePercent"] == 50 and r["total"]["open"] == before - 2, f"kapanma süresi ve zamanında oranı {r['total']}")
    check(sum(p["open"] for p in r["byPriority"]) == r["total"]["open"] == sum(w["open"] for w in r["byWave"]), "kırılımlar toplamı tutar")
    text = metrics.prometheus(scan.raw(), scan.totals(scan.raw()), scan.state())
    import re
    check(all(re.match(r'^(# (HELP|TYPE) trinity_\w+ .+|trinity_\w+(\{\w+="[^"]*"\})? -?[\d.]+)$', x) for x in text.strip().splitlines()) and 'trinity_hosts{state="total"} 13' in text, "Prometheus biçimi")
    check(metrics.prometheus({}, {}, scan.state()).startswith("# HELP trinity_scan_failed"), "tarama yokken de yanıt verir")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'TÜMÜ GEÇTİ' if not fails else f'{fails} HATA'}")
sys.exit(1 if fails else 0)

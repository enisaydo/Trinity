"""Anomali kontrolü testi: sahte Satellite + sahte SSH (hiçbir sunucuya bağlanmaz):  python3 scripts/test_checks.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="trinity-test-"))
os.environ.update(UNIXAI_DATA_DIR=str(tmp / "data"), LOG_DIR=str(tmp / "logs"))
sys.path.insert(0, str(ROOT))
from unixai import checks, config, demo, diagnose, remediation, remote, satellite, scan, verify  # noqa: E402
from unixai.api import data  # noqa: E402
from unixai.errors import ApiError  # noqa: E402

fails, argvs, broken = 0, [], {}


def check(cond, msg):
    global fails
    print(f"  {'OK  ' if cond else 'HATA'} {msg}", flush=True)
    fails += 0 if cond else 1


def refuses(fn, status):
    try:
        fn()
    except ApiError as e:
        return e.status == status
    return False


def fake(argv, script, timeout):
    argvs.append(argv)
    name = argv[argv.index("--") + 1].split(".")[0]
    if broken.get(name):
        return broken[name].pop(0) if isinstance(broken[name], list) else broken[name]
    return demo.shell(name + ".ornek.local", script)


def go(phase, **body):
    c = checks.start({"phase": phase, **body}, "test", scan.raw(), lambda k: data.find_host(scan.raw(), k))
    for _ in range(200):
        c = checks.get(c["id"])
        if c["status"] != "running":
            return {h["name"].split(".")[0]: h for h in c["hosts"]}
        time.sleep(.05)
    raise RuntimeError("kontrol bitmedi")


codes = lambda h, sev=None: {f["code"] for f in h["findings"] if sev in (None, f["severity"])}

try:
    satellite.use_demo(demo.respond)
    remote._exec, checks.RETRY = fake, .05
    config.save({"intel": {"feeds": False, "redhat": False}})
    scan._scan("test")
    W = [w["name"] for w in config.get()["waves"]]

    print("Bağlantı")
    check(refuses(lambda: go("now", hosts=["web01"]), 400) and not argvs, "SSH tanımlı değilken bağlanılmaz")
    check(refuses(lambda: remote.save({"user": "a;b"}), 400) and refuses(lambda: remote.save({"port": 0}), 400), "kullanıcı ve port denetlenir")
    key = tmp / "key"
    key.write_text("x")
    remote.save({"user": "trinity", "keyFile": str(key)})
    check(refuses(lambda: go("now"), 400) and refuses(lambda: go("after", hosts=["web01"]), 400) and refuses(lambda: go("patch", hosts=["web01"]), 400), "kapsamsız, runId'siz after ve bilinmeyen tür reddedilir")
    code = "\n".join(l.split("#")[0] for l in remote.COLLECT.splitlines())
    check(not re.search(r"\b(dnf|yum) +\w|\brm\b|reboot|restart|\bmv\b|\btee\b|>(?!/dev/null| *\{|&)", re.sub(r"awk '[^']*'", "", code).replace("2>/dev/null", "").replace("needs-restarting -s", "")), "ölçüm betiği yalnızca okur")
    sh = shutil.which("sh")
    r = subprocess.run([sh, "-n"], input=remote.COLLECT.encode(), capture_output=True)
    check(r.returncode == 0, f"betik sözdizimi {r.stderr.decode()[:200]}")

    print("Yama öncesi")
    b = go("before", runId="is-1", hosts=["app02", "app03", "db02", "web01"])
    argv = argvs[-1]
    check("StrictHostKeyChecking=yes" in argv and "BatchMode=yes" in argv and argv[-1] == "/bin/sh -s", "SSH: sıkı anahtar denetimi, sudo'suz")
    check(b["app02"]["verdict"] == "ok" and b["db02"]["verdict"] == "critical" and "var_space" in codes(b["db02"], "critical"), "/var dolu sunucu yamaya hazır sayılmaz")
    g = checks.gate("is-1")
    check(g["decision"] == "proceed" and g["nextHosts"] == ["app03.ornek.local"] and [x["name"] for x in g["notReady"]] == ["db02.ornek.local"], "ilk dalga için devam, hazır olmayan ayrı")

    print("Yama sonrası")
    a = go("after", runId="is-1", wave=W[0], waitMinutes=0)
    check(set(a) == {"app03"} and a["app03"]["verdict"] == "warning" and codes(a["app03"], "warning") == {"config_merge"} and {"rebooted", "packages_changed"} <= codes(a["app03"], "info") and a["app03"]["changes"]["package"] == 4, "sağlıklı sunucu: yeniden başlama ve paket değişimi bilgi olarak")
    check({f["status"] for f in a["app03"]["fixes"]} == {"fixed"} and len(a["app03"]["fixes"]) == 4 and b["app03"]["fixes"][0]["status"] == "not_fixed", "dört errata da paket sürümünden giderilmiş görünür")
    d = checks.compare("is-1", data.find_host(scan.raw(), "app03"))
    ssh = next(x for x in d["changes"] if x["item"] == "openssh.x86_64")
    check(ssh["change"] == "updated" and ssh["before"] == "5.1-1.el9" and ssh["after"] == "5.2024.4312-1.el9" and any(x["area"] == "file" and x["item"].endswith(".rpmnew") for x in d["changes"]) and any(x["item"] == "Çalışan kernel" for x in d["changes"]), "öncesi / sonrası farkları: paket, dosya, kernel")
    check(next(m for m in d["metrics"] if m["name"] == "Disk /var") == {"name": "Disk /var", "before": "%52", "after": "%54"}, "sağlık değerleri yan yana")
    g = checks.gate("is-1")
    check(g["decision"] == "proceed" and g["nextWave"] == W[1], "ikinci dalgaya geçilir")
    check(refuses(lambda: go("before", runId="is-1", hosts=["app03"]), 409), "öncesi ölçümün üzerine yazılamaz")
    a = go("after", runId="is-1", wave=W[1], waitMinutes=0)
    f = {x["code"]: x for x in a["app02"]["findings"]}
    check(a["app02"]["verdict"] == "critical" and {"unit_failed", "port_closed"} <= codes(a["app02"], "critical") and "service_stopped" not in f and "error_rate" in codes(a["app02"], "warning"), f"duran servis ve kapanan port yakalanır {list(f)}")
    check("systemctl status httpd.service" in f["unit_failed"]["suggestion"], "bulguda bakılacak yer yazar")
    g = checks.gate("is-1")
    check(g["decision"] == "stop" and g["problems"][0]["name"] == "app02.ornek.local" and g["nextHosts"] == [], "sorun varken üretime geçilmez")
    x = a["app02"]["diagnosis"][0]
    check(x["unit"] == "httpd.service" and x["changedPackage"]["before"] == "2.4.57-8.el9" and [d["name"] for d in x["changedDependencies"]] == ["openssl-libs.x86_64"] and "Yapılandırma" in x["causes"][0] and x["rollback"] == "dnf downgrade httpd-2.4.57-8.el9", f"bozulan servisin olası nedeni {x['causes']}")
    p = {i["name"]: i for i in checks.packages("is-1")["items"]}
    check(p["tzdata.x86_64"]["before"] == "2024a-1.el9" and p["tzdata.x86_64"]["after"] == "2025b-1.el9" and not p["tzdata.x86_64"]["security"] and p["mod_http2.x86_64"]["change"] == "added" and p["openssh.x86_64"]["security"] and p["openssh.x86_64"]["hosts"] == ["app03.ornek.local"], "zafiyetle ilgisi olmayanlar dahil bütün paketler toplanır")
    check("web01.ornek.local" in checks.packages("is-1")["notCompared"], "henüz ölçülmeyen sunucular belirtilir")
    demo.override["app02"] = {"running": ["chronyd.service", "sshd.service", "rsyslog.service", "httpd.service"], "failed": [], "port": ["0.0.0.0:22", "*:443"], "errors": ["1"]}
    go("after", runId="is-1", wave=W[1], waitMinutes=0)
    check(checks.gate("is-1")["decision"] == "proceed" and checks.gate("is-1")["nextWave"] == W[2], "düzeltilip yeniden ölçülünce devam edilir")
    a = go("after", runId="is-1", waitMinutes=0)
    check(a["db02"]["verdict"] == "ok" and any(x["existing"] for x in a["db02"]["findings"] if x["code"] == "disk_full"), "yamadan önce de var olan sorun yamaya yazılmaz")
    check(checks.gate("is-1")["decision"] == "done", "hepsi tamamlanınca done")

    print("Karşılaştırma kuralları")
    go("before", runId="is-2", hosts=["db01"])
    demo.override["db01"] = {"mount": ["/|xfs|ro", "/boot|xfs|rw", "/var|xfs|rw"], "addr": [], "gateway": ["192.0.2.254"], "selinux": ["Permissive"], "port": ["0.0.0.0:22", "*:443", "0.0.0.0:4444"], "oom": ["1"], "latest": ["9-9"], "user": ["root:0:/bin/bash", "yeni:1001:/bin/bash"], "stale": ["crond.service"]}
    a = go("after", runId="is-2", waitMinutes=0)["db01"]
    st = {f["errata"]: f["status"] for f in a["fixes"]}
    check(st == {"RHSA-2024:1607": "reboot_needed", "RHSA-2023:5455": "fixed"} and {"fix_needs_reboot", "users_changed", "service_restart_needed"} <= codes(a, "warning"), f"yeniden başlatılmamış kernel giderildi sayılmaz {st}")
    check({"mount_missing", "fs_readonly", "address_missing", "gateway_changed", "oom"} <= codes(a, "critical") and {"selinux_changed", "port_opened", "reboot_pending"} <= codes(a, "warning"), f"mount, ağ, SELinux, yeni port, bekleyen reboot {codes(a)}")
    demo.override["cache01"] = {"pkg": ["bash.x86_64|1"], "boot": ["b"]}
    go("before", runId="is-3", hosts=["cache01"])
    check("no_package_change" in codes(go("after", runId="is-3", waitMinutes=0)["cache01"], "warning"), "hiç paket değişmediyse uyarır")
    config.save({"checks": {"requiredServices": [{"match": "k8s*", "services": "kubelet"}], "ignore": ["port_opened:*"]}})
    check("required_service_down" in codes(go("now", hosts=["k8s01"])["k8s01"], "critical"), "zorunlu servis")
    check("port_opened" not in codes(go("after", runId="is-2", waitMinutes=0)["db01"]), "yok sayılan bulgu görünmez")
    check(refuses(lambda: config.save({"checks": {"requiredServices": [{"match": "x", "services": "a;b"}]}}), 400), "geçersiz servis adı reddedilir")

    print("Ulaşılamayan sunucu")
    err = (255, "", "ssh: connect to host web02 port 22: Connection refused")
    go("before", runId="is-4", hosts=["web02", "k8s02"])
    broken["web02"] = [err, err]
    check(go("after", runId="is-4", hosts=["web02"], waitMinutes=1)["web02"]["error"] is None, "yeniden başlayan sunucu beklenir")
    broken["web02"] = (255, "", "Host key verification failed.")
    a = go("after", runId="is-4", hosts=["web02"], waitMinutes=0)["web02"]
    check(a["verdict"] == "unreachable" and "known_hosts" in a["error"] and checks.gate("is-4")["decision"] == "stop", "geri gelmeyen sunucu geçişi durdurur")
    a = go("after", runId="is-4", hosts=["app01"], waitMinutes=0)["app01"]
    check(a["verdict"] == "unknown" and "öncesi ölçüm yok" in a["error"], "öncesi ölçülmemiş sunucuya sağlıklı denmez")
    broken["app01"] = (0, "boot=x\nuptime=5", "")
    check(go("now", hosts=["app01"])["app01"]["verdict"] == "unreachable", "yarım ölçüm kullanılmaz")

    print("Zafiyet doğrulama")
    go("before", runId="is-5", cve="CVE-2025-32462", wave=W[2])
    a = go("after", runId="is-5", waitMinutes=0)
    check([f["errata"] for f in a["web01"]["fixes"]] == ["RHSA-2025:9978"], "CVE kapsamlı işte yalnızca o CVE'nin errata'sı doğrulanır")
    broken.clear()
    demo._seen.pop("web02")
    go("before", runId="is-7", hosts=["web02"])
    a = go("after", runId="is-7", waitMinutes=0)["web02"]
    check("vulnerability_open" in codes(a, "critical") and checks.gate("is-7")["decision"] == "stop" and checks.summary("is-7")["fixes"]["not_fixed"] == 1 and checks.summary("is-7")["fixes"]["fixed"] == 2, "güncellenmemiş paket yakalanır, geçiş durur")
    cases = [("1.0", "1.0", 0), ("1.10", "1.9", 1), ("8.7p1", "8.7p1.1", -1), ("38.el9", "38.el9_4.1", -1), ("1.0~rc1", "1.0", -1), ("1.0^git1", "1.0", 1), ("1.0^git1", "1.0.1", -1), ("5.14.0", "5.14.00", 0), ("1a", "1.1", -1), ("427.13.1", "427.9.1", 1)]
    check(all(verify.vercmp(x, y) == r and verify.vercmp(y, x) == -r for x, y, r in cases), f"RPM sürüm sıralaması {[c for c in cases if verify.vercmp(c[0], c[1]) != c[2]]}")
    check(verify.parse("bind-libs-32:9.16.23-18.el9_4.1.x86_64") == ("bind-libs.x86_64", "9.16.23-18.el9_4.1") and verify.parse("kernel-5.14.0-427.13.1.el9_4.x86_64.rpm") == ("kernel.x86_64", "5.14.0-427.13.1.el9_4") and verify.parse("x-1-1.el9.src") is None, "paket adı ayrıştırma")
    snap = {"kernel": "5.14.0-1.el9.x86_64", "packages": {"nodejs.x86_64": ["18.1-1.module+el9"]}}
    check(verify.erratum("E", [], ["nodejs-20.1-1.module+el9.x86_64"], snap)["status"] == "unknown" and verify.erratum("E", [], ["vim-1-1.x86_64"], snap)["status"] == "not_installed" and verify.erratum("E", [], [], snap)["status"] == "unknown", "karşılaştırılamayan duruma giderildi denmez")

    print("Upgrade ve problem analizi")
    check(refuses(lambda: go("before", runId="up", hosts=["app01"], targetRelease="dokuz"), 400) and refuses(lambda: go("after", runId="up", hosts=["app01"], targetRelease="9.9"), 400), "hedef sürüm denetlenir")
    go("before", runId="up", hosts=["app01"], targetRelease="9.9")
    check("upgrade_incomplete" in codes(go("after", runId="up", waitMinutes=0)["app01"], "critical"), "hedef sürüme gelinmediyse yakalanır")
    demo.override["app01"] = {"os": ["rhel 9.9"]}
    a = go("after", runId="up", waitMinutes=0)["app01"]
    check("upgrade_incomplete" not in codes(a) and "os_changed" in codes(a, "info") and not a["diagnosis"], "hedef sürüme gelindi")
    raw = {"x.service": {"state": "failed", "result": "exit-code", "exit": "127", "package": "x.x86_64", "configs": [], "requires": ["y.x86_64"], "log": ["x: error while loading shared libraries: liby.so.1", "db password=abc123"]}}
    r = diagnose.build(raw, [{"area": "package", "item": "y.x86_64", "change": "updated", "before": "1-1", "after": "2-1"}])[0]
    check("kütüphane" in r["causes"][0] and "y.x86_64 1-1 → 2-1" in r["causes"][1] and r["rollback"] == "dnf downgrade y-1-1" and "abc123" not in str(r), "bağımlılık kaynaklı arıza; günlükteki parola maskelenir")
    r = diagnose.build({"z.service": {**raw["x.service"], "package": "", "requires": [], "log": []}}, [])[0]
    check(not r["related"] and "bulunamadı" in r["causes"][0] and r["rollback"] is None, "ilişki yoksa neden uydurulmaz")
    calls = []
    keep, remote._exec = remote._exec, lambda a, s, t: (calls.append(s), (0, "end=1", ""))[1]
    remote.inspect("h", ["a.service", "b;rm -rf.service", "$(x)"])
    remote._exec = keep
    check("'a.service'" in calls[0] and "rm -rf" not in calls[0] and "$(x)" not in calls[0], "servis adı kabuğa güvenli geçer")
    bin_ = tmp / "bin"
    bin_.mkdir()
    for n, body in {"systemctl": 'case "$3" in ActiveState) echo ActiveState=failed;; FragmentPath) echo FragmentPath=/usr/lib/systemd/system/a.service;; *) echo "$3=1";; esac',
                    "journalctl": 'echo "satir | iki"', "rpm": 'case "$1" in -qf) echo a.x86_64;; -qc) echo /etc/a.conf;; -qR) echo "liba.so >= 1"; echo "rpmlib(X)";; -q) echo liba.x86_64;; esac'}.items():
        (bin_ / n).write_bytes(f"#!/bin/sh\n{body}\n".encode())
        (bin_ / n).chmod(0o755)
    env = {**os.environ, "PATH": str(bin_) + os.pathsep + os.environ["PATH"]}
    remote._exec = lambda a, s, t: (lambda r: (r.returncode, r.stdout.decode(), r.stderr.decode()))(subprocess.run([sh, "-s"], input=s.encode(), capture_output=True, env=env, timeout=30))
    r = remote.inspect("h", ["a.service"])["a.service"]
    remote._exec = keep
    check(r == {"state": "failed", "result": "1", "exit": "1", "package": "a.x86_64", "configs": ["/etc/a.conf"], "requires": ["liba.x86_64"], "log": ["satir | iki"]}, f"inceleme betiği gerçekten çalışır {r}")

    print("Giderme analizi")
    how = {o["host"].split(".")[0]: o for o in remediation.options(scan.raw(), "CVE-2025-38352")}
    check(how["web01"]["method"] == "content_view" and not how["web01"]["command"] and how["app02"]["method"] == "patch" and "--advisory=RHSA-2025:15661" in how["app02"]["command"], "yöntem ve komut")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'TÜMÜ GEÇTİ' if not fails else f'{fails} HATA'}")
sys.exit(1 if fails else 0)

"""Örnek Satellite (server.py --demo ve testler). Sunucular uydurma; errata ve CVE numaraları gerçektir."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

# id: (başlık, önem, yayın, yeniden başlatma, CVE'ler, majör sürüm)
ERRATA = {
    "RHSA-2024:4312": ("Important: openssh security update", "Important", "2024-07-03", False, ["CVE-2024-6387"], 9),
    "RHSA-2024:2394": ("Important: kernel security update", "Important", "2024-04-30", True, ["CVE-2024-1086"], 9),
    "RHSA-2024:1607": ("Important: kernel security update", "Important", "2024-04-02", True, ["CVE-2024-1086"], 8),
    "RHSA-2023:5455": ("Important: glibc security update", "Important", "2023-10-05", True, ["CVE-2023-4911"], 8),
    "RHSA-2024:7346": ("Important: cups-filters security update", "Important", "2024-09-27", False, ["CVE-2024-47176"], 9),
    "RHSA-2025:9978": ("Important: sudo security update", "Important", "2025-06-30", False, ["CVE-2025-32462"], 9),
    "RHSA-2025:10110": ("Important: sudo security update", "Important", "2025-07-01", False, ["CVE-2025-32462"], 8),
    "RHSA-2025:10699": ("Important: libxml2 security update", "Important", "2025-07-09", False, ["CVE-2025-49794"], 9),
    "RHSA-2025:15661": ("Moderate: kernel security update", "Moderate", "2025-09-11", True, ["CVE-2025-38352"], 9),
    "RHSA-2025:14130": ("Important: libarchive security update", "Important", "2025-08-20", False, ["CVE-2025-5914"], 9),
    "RHSA-2025:14137": ("Important: libarchive security update", "Important", "2025-08-20", False, ["CVE-2025-5914"], 10),
    "RHSA-2022:0274": ("Important: polkit security update", "Important", "2022-01-25", False, ["CVE-2021-4034"], 7),
}
#  ad, sürüm, content view, ortam, check-in saat önce, sürüm kilidi, yaması hazır errata, content view'de olmayan errata
HOSTS = [
    ("web01", "9.4", "cv-rhel9", "Prod", 2, None, ["RHSA-2024:4312", "RHSA-2025:9978", "RHSA-2025:10699"], ["RHSA-2025:15661"]),
    ("web02", "9.4", "cv-rhel9", "Prod", 3, None, ["RHSA-2024:4312", "RHSA-2025:9978", "RHSA-2025:10699"], ["RHSA-2025:15661"]),
    ("app01", "9.6", "cv-rhel9", "Prod", 1, None, ["RHSA-2025:14130"], ["RHSA-2025:15661"]),
    ("app02", "9.6", "cv-rhel9", "UAT", 4, None, ["RHSA-2025:14130", "RHSA-2025:15661"], []),
    ("app03", "9.3", "cv-rhel9", "Test", 5, "9.3", ["RHSA-2024:4312", "RHSA-2024:2394", "RHSA-2024:7346", "RHSA-2025:9978"], []),
    ("db01", "8.8", "cv-rhel8", "Prod", 2, "8.8", ["RHSA-2024:1607", "RHSA-2023:5455"], ["RHSA-2025:10110"]),
    ("db02", "8.10", "cv-rhel8", "Prod", 6, None, ["RHSA-2025:10110"], []),
    ("db03", "8.10", "cv-rhel8", "Test", 6, None, [], []),
    ("k8s01", "10.0", "cv-rhel10", "Prod", 2, None, ["RHSA-2025:14137"], []),
    ("k8s02", "10.3", "cv-rhel10", "Test", 2, None, [], []),
    ("cache01", "9.9", "cv-rhel9", "Prod", 1, None, [], []),
    ("legacy01", "7.9", "cv-rhel7", "Prod", 5, None, ["RHSA-2022:0274"], []),
    ("yedek01", "9.5", "cv-rhel9", "Prod", 24 * 12, None, ["RHSA-2025:9978"], []),
]
fixed: set = set()  # (ad, errata) — testler yamayı burada "geçer"


def _erratum(i):
    t, sev, issued, reboot, cves, major = ERRATA[i]
    return {"id": "e-" + i, "errata_id": i, "title": t, "severity": sev, "issued": issued, "type": "security", "reboot_suggested": reboot, "cves": [{"cve_id": c} for c in cves],
            "description": "Örnek veri: içerik gerçek Satellite'tan gelir.", "solution": "https://access.redhat.com/articles/11258", "packages": [f"{_component(i)}-{_fixed_evr(i)}.x86_64", f"{_component(i)}-{_fixed_evr(i)}.src"]}


def _host(i, h):
    name, ver, cv, env, ago, lock, _, _ = h
    at = (datetime.now(timezone.utc) - timedelta(hours=ago)).strftime("%Y-%m-%d %H:%M:%S UTC")
    return {"id": i, "name": f"{name}.ornek.local", "ip": f"192.0.2.{i}", "operatingsystem_name": f"RedHat {ver}",
            "subscription_facet_attributes": {"last_checkin": at, "release_version": lock},
            "content_facet_attributes": {"content_view_environments": [{"content_view": {"name": cv}, "lifecycle_environment": {"name": env}}]}}


_seen: dict = {}      # ad → kaçıncı ölçüm
override: dict = {}   # ad → {"satır anahtarı": [değerler]} (testler)


def _component(i: str) -> str:
    c = ERRATA[i][0].split(": ")[1].split()[0]
    return "kernel-core" if c == "kernel" else c


def _fixed_evr(i: str) -> str:
    return f"5.{i[5:9]}.{i[10:]}-1.el{ERRATA[i][5]}"


def shell(host: str, script: str):
    """Örnek sunucu ölçümü; hiçbir yere bağlanmaz. İkinci ölçüm yama geçilmiş gibidir:
    app02'de httpd kalkmamış, db02'de /var dolu, db01 yeniden başlatılmamış, web02'de sudo güncellenmemiş."""
    name = host.split(".")[0]
    if script.startswith("# trinity:inspect"):
        rows = ["state=1|failed", "result=1|exit-code", "exit=1|1", "package=1|httpd.x86_64", "config=1|/etc/httpd/conf.d/ssl.conf", "requires=1|openssl-libs.x86_64", "requires=1|glibc.x86_64",
                "log=1|AH00526: Syntax error on line 41 of /etc/httpd/conf.d/ssl.conf:", "log=1|SSLProtocol: Illegal protocol 'SSLv3'", "log=1|httpd.service: Failed with result 'exit-code'.", "end=1"]
        return 0, "\n".join(override.get(name, {}).get("inspect", rows)), ""
    n = _seen[name] = _seen.get(name, 0) + 1
    h, new = next(h for h in HOSTS if h[0] == name), n > 1
    el, down, booted = h[1].split(".")[0], new and name == "app02", new and name != "db01"
    pk = {"bash": f"5.1.8-9.el{el}", "httpd": f"2.4.57-8.el{el}", "kernel-core": f"5.1-1.el{el}"}
    for i in h[6] + h[7]:
        pk.setdefault(_component(i), f"5.1-1.el{el}")
    pk.update({"openssl-libs": f"3.0.7-27.el{el}", "tzdata": f"2024a-1.el{el}"} if name == "app02" else {})
    old_kernel = pk["kernel-core"]
    if new:
        for i in h[6]:
            if (name, i) != ("web02", "RHSA-2025:9978"):
                pk[_component(i)] = max(pk[_component(i)], _fixed_evr(i))
    if down:
        pk.update({"httpd": f"2.4.62-1.el{el}", "openssl-libs": f"3.2.2-6.el{el}", "tzdata": f"2025b-1.el{el}", "mod_http2": f"2.0.26-2.el{el}"})
    svc = ["chronyd.service", "sshd.service", "rsyslog.service"] + ([] if down else ["httpd.service"])
    etc = ["/etc/ssh/sshd_config|3667|1700000000.0", "/etc/httpd/conf.d/ssl.conf|8720|1700000000.0", "/etc/fstab|612|1700000000.0"]
    if new and name == "app03":
        etc.append("/etc/ssh/sshd_config.rpmnew|3702|1735000000.0")
    r = {"boot": [f"boot-{2 if booted else 1}"], "uptime": ["900" if booted else "864000"], "kernel": [(pk["kernel-core"] if booted else old_kernel) + ".x86_64"], "latest": [pk["kernel-core"] + ".x86_64"], "os": [f"rhel {h[1]}"],
         "fs": ["/|41|24000", "/boot|38|600", "/var|97|480" if name == "db02" else f"/var|{54 if new else 52}|9200"], "inode": ["/|6", "/var|4"], "mount": ["/|xfs|rw", "/boot|xfs|rw", "/var|xfs|rw", "/data|nfs4|rw"],
         "running": svc, "failed": ["httpd.service"] if down else [], "enabled": ["chronyd.service", "sshd.service", "rsyslog.service", "httpd.service"],
         "port": ["0.0.0.0:22"] + ([] if down else ["*:443"]), "addr": ["eth0|192.0.2.10/24"], "gateway": ["192.0.2.1"], "memfree": ["51" if new else "46"], "load": ["0.42"], "cpus": ["4"], "timesync": ["1"], "selinux": ["Enforcing"],
         "zombie": ["0"], "busy": ["0"], "journal": ["1"], "errors": ["31" if down else "2"], "errline": ["28 httpd: Syntax error on line 41 of ssl.conf"] if down else [], "oom": ["0"], "kernerr": ["0"], "rpm": ["0"],
         "uid": ["0"], "cmdline": ["ro crashkernel=1G quiet"], "user": ["root:0:/bin/bash", "apache:48:/sbin/nologin"], "stale": [], "etc": etc,
         "pkg": [f"{k}.x86_64|{v}" for k, v in pk.items()], "end": ["1"], **override.get(name, {})}
    return 0, "\n".join(f"{k}={v}" for k, vs in r.items() if k != "inspect" for v in vs), ""


def respond(path: str, p: dict):
    rows, search = [], p.get("search", "")
    if path == "/api/status":
        return {"satellite_version": "6.17.1 (örnek)", "version": "3.14"}
    if path == "/katello/api/organizations":
        rows = [{"id": 1, "name": "Örnek Kurum", "label": "ornek"}]
    elif path == "/api/hosts":
        rows = [_host(i, h) for i, h in enumerate(HOSTS, 1)]
    elif path == "/katello/api/errata" and p.get("host_id"):
        h = HOSTS[int(p["host_id"]) - 1]
        ids = h[6] + ([] if p.get("errata_restrict_installable") == "true" else h[7])
        rows = [_erratum(i) for i in ids if (h[0], i) not in fixed]
    elif path == "/katello/api/errata":
        m = re.match(r"^(cve|errata_id) = (\S+)$", search)
        rows = [_erratum(i) for i, e in ERRATA.items() if m and (m.group(2) in e[4] if m.group(1) == "cve" else m.group(2) == i)]
    elif path.startswith("/katello/api/errata/e-"):
        return _erratum(path[len("/katello/api/errata/e-"):])
    page, per = int(p.get("page", 1)), int(p.get("per_page", 20))
    return {"total": len(rows), "subtotal": len(rows), "page": page, "per_page": per, "results": rows[(page - 1) * per: page * per]}

"""Anomali kuralları: bir ölçümü tek başına ve varsa yama öncesiyle karşılaştırarak değerlendirir (yapay zekâ yok, sabit kurallar)

  critical  hizmeti etkileyen ya da yamaya engel durum       warning  bakılması gereken       info  bilgi
Yama öncesinde de var olan sorun "existing" işaretlenir ve info'ya iner; suçu yamaya yazılmaz.
"""
from __future__ import annotations

from fnmatch import fnmatch

from .verify import evr_cmp, newest

FS_WARN, FS_CRIT, MIN_VAR, MIN_BOOT = 85, 95, 1024, 150  # yüzde, yüzde, MB, MB
ORDER = {"critical": 0, "warning": 1, "info": 2}


def _f(code, subject, severity, title, suggestion="", before=None, after=None):
    return {"code": code, "subject": str(subject), "severity": severity, "title": title, "suggestion": suggestion, "before": before, "after": after, "existing": False}


def _state(n: dict, required) -> list:
    """Karşılaştırma gerektirmeyen bulgular"""
    out = []
    for m, x in n["filesystems"].items():
        if x["usedPercent"] >= FS_WARN:
            out.append(_f("disk_full", m, "critical" if x["usedPercent"] >= FS_CRIT else "warning", f"{m} %{x['usedPercent']} dolu", f"du -xh {m} | sort -h | tail", after=f"%{x['usedPercent']}"))
    for m, u in n["inodes"].items():
        if u >= FS_WARN:
            out.append(_f("inode_full", m, "critical" if u >= FS_CRIT else "warning", f"{m} inode %{u} dolu", f"find {m} -xdev -type f | cut -d/ -f2-4 | sort | uniq -c | sort -n | tail"))
    for m, x in n["mounts"].items():
        if x["mode"] == "ro" and x["type"] in ("xfs", "ext2", "ext3", "ext4", "btrfs"):
            out.append(_f("fs_readonly", m, "critical", f"{m} salt okunur bağlı", "journalctl -k | grep -i 'remount\\|I/O error'"))
    for u in n["failed"]:
        out.append(_f("unit_failed", u, "critical", f"{u} hata durumunda", f"systemctl status {u}; journalctl -u {u} -n 50"))
    for svc in required:
        if svc not in n["running"]:
            out.append(_f("required_service_down", svc, "critical", f"Zorunlu servis çalışmıyor: {svc}", f"systemctl status {svc}; journalctl -u {svc} -n 50"))
    if n["oom"]:
        out.append(_f("oom", "kernel", "critical", "Son bir saatte bellek yetersizliğinden süreç sonlandırıldı", "journalctl -k | grep -i 'out of memory'"))
    if n["kernelErrors"]:
        out.append(_f("kernel_errors", "kernel", "warning", f"Kernel günlüğünde son bir saatte {n['kernelErrors']} ciddi kayıt", "journalctl -k -p err --since '1 hour ago'"))
    if n["memFreePercent"] is not None and n["memFreePercent"] < 5:
        out.append(_f("memory_low", "memory", "warning", f"Kullanılabilir bellek %{n['memFreePercent']}", "ps aux --sort=-rss | head"))
    if n["load5"] and n["cpus"] and n["load5"] / n["cpus"] > 2:
        out.append(_f("load_high", "cpu", "warning", f"Yük yüksek: {n['load5']} ({n['cpus']} çekirdek)", "ps aux --sort=-pcpu | head"))
    if not n["timeSynced"]:
        out.append(_f("time_unsynced", "ntp", "warning", "Saat eşitlenmiyor", "chronyc tracking"))
    if n["latestKernel"] and n["kernel"] != n["latestKernel"]:
        out.append(_f("reboot_pending", "kernel", "warning", "Kurulu yeni kernel devrede değil; yeniden başlatma bekliyor", "needs-restarting -r", n["kernel"], n["latestKernel"]))
    if n["staleServices"]:
        out.append(_f("service_restart_needed", "services", "warning", f"Eski kütüphaneyle çalışan servisler yeniden başlatılmalı: {', '.join(n['staleServices'][:8])}", "needs-restarting -s"))
    if not n["rpmOk"]:
        out.append(_f("rpm_db", "rpm", "critical", "RPM veritabanı okunamıyor", "rpm --verifydb"))
    if not n["journalReadable"]:
        out.append(_f("journal_unreadable", "journal", "info", "Sistem günlüğü okunamadı; hata kontrolleri eksik", "SSH kullanıcısını systemd-journal grubuna ekleyin"))
    return out


def _ready(n: dict) -> list:
    """Yalnızca yama öncesi: dnf'in yarıda kalmasına yol açacak engeller"""
    out, fs = [], n["filesystems"]
    var, boot = fs.get("/var") or fs.get("/") or {}, fs.get("/boot")
    if var.get("freeMb", MIN_VAR) < MIN_VAR:
        out.append(_f("var_space", "/var", "critical", f"/var için yalnızca {var['freeMb']} MB boş (en az {MIN_VAR} MB)", "dnf clean all"))
    root = fs.get("/usr") or fs.get("/") or {}
    if root is not var and root.get("freeMb", MIN_VAR) < MIN_VAR:
        out.append(_f("root_space", "/usr" if "/usr" in fs else "/", "critical", f"Sistem diskinde yalnızca {root['freeMb']} MB boş (en az {MIN_VAR} MB)", "du -xh / | sort -h | tail"))
    if boot and boot["freeMb"] < MIN_BOOT:
        out.append(_f("boot_space", "/boot", "critical", f"/boot için yalnızca {boot['freeMb']} MB boş (en az {MIN_BOOT} MB)", "dnf remove --oldinstallonly"))
    if n["packageManagerBusy"]:
        out.append(_f("package_manager_busy", "dnf", "critical", "Başka bir dnf/yum işlemi sürüyor", "ps aux | grep -E 'dnf|yum'"))
    return out


def _port(p: str):
    addr, _, port = p.rpartition(":")
    return addr, int(port) if port.isdigit() else 0


def changes(n: dict, b: dict) -> list:
    """İki snapshot arasındaki her fark: {area, item, change, before, after}"""
    out = []

    def add(area, old: dict, new: dict, show=lambda v: v):
        for k in sorted(set(old) | set(new)):
            if old.get(k) != new.get(k):
                out.append({"area": area, "item": k, "change": "added" if k not in old else "removed" if k not in new else "changed",
                            "before": show(old[k]) if k in old else None, "after": show(new[k]) if k in new else None})

    add("package", b["packages"], n["packages"], ", ".join)
    for x in out:
        if x["change"] == "changed":
            x["change"] = "updated" if evr_cmp(newest(n["packages"][x["item"]]), newest(b["packages"][x["item"]])) >= 0 else "downgraded"
    keys = lambda rows, v: {k: v for k in rows}
    label = {"os": "İşletim sistemi", "kernel": "Çalışan kernel", "selinux": "SELinux", "cmdline": "Kernel parametreleri", "bootId": "Açılış"}
    add("system", {label[k]: b[k] for k in label}, {label[k]: n[k] for k in label})
    add("service", {**keys(b["enabled"], "durmuş"), **keys(b["running"], "çalışıyor"), **keys(b["failed"], "hatalı")}, {**keys(n["enabled"], "durmuş"), **keys(n["running"], "çalışıyor"), **keys(n["failed"], "hatalı")})
    add("startup", keys(b["enabled"], "açılışta başlar"), keys(n["enabled"], "açılışta başlar"))
    add("port", keys(b["ports"], "dinleniyor"), keys(n["ports"], "dinleniyor"))
    add("mount", b["mounts"], n["mounts"], lambda v: f"{v['type']}, {v['mode']}")
    add("network", keys(b["addresses"] + b["gateways"], "var"), keys(n["addresses"] + n["gateways"], "var"))
    add("user", {u.split(":")[0]: u for u in b["users"]}, {u.split(":")[0]: u for u in n["users"]})
    add("file", b["files"], n["files"], lambda v: f"{v.split('|')[0]} bayt")
    return out


def metrics(n: dict, b) -> list:
    """Öncesi / sonrası yan yana sağlık değerleri"""
    val = lambda f: {"before": f(b) if b else None, "after": f(n)}
    pct = lambda v: None if v is None else f"%{v}"
    rows = [("İşletim sistemi", lambda x: x["os"]), ("Çalışan kernel", lambda x: x["kernel"]), ("Kurulu paket", lambda x: len(x["packages"])), ("Çalışan servis", lambda x: len(x["running"])),
            ("Hatalı birim", lambda x: len(x["failed"])), ("Dinlenen TCP port", lambda x: len(x["ports"])), ("Boş bellek", lambda x: pct(x["memFreePercent"])), ("Yük (5 dk)", lambda x: x["load5"]),
            ("Günlük hatası (15 dk)", lambda x: x["errors15m"]), ("Saat eşitli", lambda x: "evet" if x["timeSynced"] else "hayır"), ("SELinux", lambda x: x["selinux"] or "—")]
    rows += [(f"Disk {m}", lambda x, m=m: pct((x["filesystems"].get(m) or {}).get("usedPercent"))) for m in sorted(set(n["filesystems"]) | set((b or n)["filesystems"]))]
    return [{"name": k, **val(f)} for k, f in rows]


def _diff(n: dict, b: dict, phase: str, target=None) -> list:
    out = []
    ver = n["os"].split()[-1] if n["os"] else ""
    if phase == "after" and target and ver != target:
        out.append(_f("upgrade_incomplete", "os", "critical", f"Sunucu hedeflenen {target} sürümünde değil", "cat /etc/redhat-release; dnf history | head", b["os"], n["os"]))
    for u in sorted(set(b["running"]) - set(n["running"])):
        main = u in b["enabled"]  # açılışta başlayan servis; geçici olanların durması olağan
        out.append(_f("service_stopped", u, "critical" if main else "info", f"{u} önceden çalışıyordu, şimdi çalışmıyor", f"systemctl status {u}; journalctl -u {u} -n 50", "çalışıyor", "durdu"))
    old, new = {_port(p) for p in b["ports"]}, {_port(p) for p in n["ports"]}
    local = lambda a: a.startswith("127.") or a == "[::1]"
    for a, p in sorted(old - new):
        if 0 < p < 32768 and p not in {y for _, y in new}:
            out.append(_f("port_closed", p, "warning" if local(a) else "critical", f"TCP {p} artık dinlenmiyor" + (f" ({b['portOwners'][f'{a}:{p}']})" if f"{a}:{p}" in b["portOwners"] else ""), f"ss -lntp | grep ':{p} '", f"{a}:{p}"))
    for a, p in sorted(new - old):
        if 0 < p < 32768 and p not in {y for _, y in old}:
            out.append(_f("port_opened", p, "info" if local(a) else "warning", f"Yeni açılan port: TCP {p}", f"ss -lntp | grep ':{p} '", None, f"{a}:{p}"))
    for m in sorted(set(b["mounts"]) - set(n["mounts"])):
        out.append(_f("mount_missing", m, "critical", f"{m} artık bağlı değil", f"findmnt {m}; mount {m}"))
    for a in sorted(set(b["addresses"]) - set(n["addresses"])):
        out.append(_f("address_missing", a.split("|")[0], "critical", f"Ağ adresi kayboldu: {a.replace('|', ' ')}", "ip addr; nmcli con show"))
    if b["gateways"] != n["gateways"]:
        out.append(_f("gateway_changed", "route", "critical", "Varsayılan ağ geçidi değişti", "ip route", ", ".join(b["gateways"]), ", ".join(n["gateways"])))
    if b["selinux"] != n["selinux"]:
        out.append(_f("selinux_changed", "selinux", "warning", "SELinux durumu değişti", "sestatus", b["selinux"], n["selinux"]))
    if n["errors15m"] >= 20 and n["errors15m"] > 3 * b["errors15m"]:
        out.append(_f("error_rate", "journal", "warning", "Günlükteki hata sayısı belirgin arttı (15 dakika)", "journalctl -p err --since '15 minutes ago'", b["errors15m"], n["errors15m"]))
    if b["bootId"] != n["bootId"]:
        out.append(_f("rebooted", "boot", "warning" if phase == "watch" else "info", "Sunucu yeniden başlamış", "last -x reboot | head"))
    diffs = changes(n, b)
    pk = [x for x in diffs if x["area"] == "package"]
    for kind, title in (("removed", "Paket kaldırıldı"), ("downgraded", "Paket eski sürüme döndü")):
        for x in pk:
            if x["change"] == kind:
                out.append(_f(f"package_{kind}", x["item"], "warning", f"{title}: {x['item']}", "dnf history info", x["before"], x["after"]))
    merge = [x["item"] for x in diffs if x["area"] == "file" and x["change"] == "added" and x["item"].endswith((".rpmnew", ".rpmsave"))]
    for f in merge:
        out.append(_f("config_merge", f, "warning", f"Yapılandırma dosyası elle birleştirilmeli: {f}", f"diff {f.rsplit('.', 1)[0]} {f}"))
    edited = sum(1 for x in diffs if x["area"] == "file") - len(merge)
    if edited:
        out.append(_f("files_changed", "/etc", "warning" if phase == "watch" else "info", f"/etc altında {edited} dosya değişti", "Öncesi / sonrası sayfasına bakın"))
    who = [x["item"] for x in diffs if x["area"] == "user"]
    if who:
        out.append(_f("users_changed", "passwd", "warning", f"Kullanıcı hesapları değişti: {', '.join(who[:10])}", "getent passwd"))
    if b["os"] != n["os"]:
        out.append(_f("os_changed", "os", "info" if target and ver == target else "warning", "İşletim sistemi sürümü değişti", "cat /etc/redhat-release", b["os"], n["os"]))
    diff = len(pk)
    if phase == "after" and not diff:
        out.append(_f("no_package_change", "rpm", "warning", "Hiçbir paket değişmemiş; yama uygulanmamış olabilir", "dnf history | head"))
    elif diff:
        out.append(_f("packages_changed", "rpm", "info", f"{diff} paket değişti", "dnf history info"))
    return out


def _fixes(fixes) -> list:
    """Yama sonrası: hedeflenen zafiyetler sunucuda kapandı mı?"""
    out = []
    for x in fixes:
        name = f"{x['errata']} ({', '.join(x['cves'][:3])})" if x["cves"] else x["errata"]
        old = [p for p in x["packages"] if p["status"] == "not_fixed"]
        if x["status"] == "not_fixed":
            out.append(_f("vulnerability_open", x["errata"], "critical", f"Zafiyet giderilmedi: {name}", f"rpm -q {' '.join(p['name'].rsplit('.', 1)[0] for p in old[:5])}",
                          f"kurulu {old[0]['installed']}", f"gereken {old[0]['required']}"))
        elif x["status"] == "reboot_needed":
            out.append(_f("fix_needs_reboot", x["errata"], "warning", f"Yama kuruldu ama yeniden başlatılana kadar açık sürüyor: {name}", "systemctl reboot"))
        elif x["status"] == "unknown":
            out.append(_f("fix_unverified", x["errata"], "warning", f"Giderildiği doğrulanamadı: {name}", "dnf updateinfo list"))
    return out


def evaluate(n: dict, base, phase: str, required=(), ignore=(), fixes=(), target=None) -> list:
    had = {(f["code"], f["subject"]) for f in _state(base, required)} if base else set()
    out = _state(n, required)
    for f in out:
        if (f["code"], f["subject"]) in had:
            f.update(existing=True, severity="info")
    if phase == "before":
        for f in out:  # çoğu sunucuda eskiden kalma hatalı birim olur; tek başına yamaya engel değildir
            if f["code"] in ("unit_failed", "oom"):
                f["severity"] = "warning"
        out += _ready(n)
    if phase == "after":
        out += _fixes(fixes)
    if base:
        out += _diff(n, base, phase, target)
    down = {f["subject"] for f in out if f["code"] in ("required_service_down", "unit_failed")}
    out = [f for f in out if not (f["code"] == "service_stopped" and f["subject"] in down)]  # aynı arıza iki kez yazılmasın
    out = [f for f in out if not any(fnmatch(f"{f['code']}:{f['subject']}", p) for p in ignore)]
    return sorted(out, key=lambda f: (ORDER[f["severity"]], f["code"], f["subject"]))


def verdict(findings: list) -> str:
    worst = min((ORDER[f["severity"]] for f in findings), default=2)
    return ("critical", "warning", "ok")[worst]

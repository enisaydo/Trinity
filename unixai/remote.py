"""Sunucu bağlantısı (SSH, yalnızca okuma). Dışarıdan komut almaz; sabit bir ölçüm betiği ve servis bozulduysa
sabit bir inceleme betiği çalışır; ikisi de sunucuda hiçbir şeyi değiştirmez.

  Ayarlar → Sunucu bağlantısı (data/integrations.json → "ssh"): user, port, keyFile, acceptNew, sudo, parallel
  Yetkisiz bir kullanıcı yeterlidir; günlükleri okuyabilmesi için systemd-journal grubunda olmalı (veya sudo açılmalı).
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from . import satellite
from .errors import ApiError
from .store import file, iso_now, read_json, write_json

FILE = satellite.FILE
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_demo = None  # server.py --demo: fonksiyon(host, script) → (rc, out, err)


class RemoteError(RuntimeError):
    pass


def use_demo(fn) -> None:
    global _demo
    _demo = fn


def is_demo() -> bool:
    return _demo is not None


def get() -> dict:
    base = {"user": "", "port": 22, "keyFile": str(file("ssh", "id_ed25519")), "acceptNew": False, "sudo": False, "parallel": 10}
    return {**base, **((read_json(FILE, {}) or {}).get("ssh") or {})}


def is_configured() -> bool:
    c = get()
    return is_demo() or (bool(c["user"]) and Path(c["keyFile"]).is_file())


def view() -> dict:
    c = get()
    return {**c, "configured": is_configured(), "keyFound": Path(c["keyFile"]).is_file(), "demo": is_demo()}


def save(d: dict, user=None) -> dict:
    cur = get()
    name = str(d.get("user", cur["user"]) or "").strip()
    if name and not re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", name):
        raise ApiError("Geçersiz SSH kullanıcı adı")
    try:
        port, par = int(d.get("port", cur["port"])), int(d.get("parallel", cur["parallel"]))
    except (TypeError, ValueError):
        raise ApiError("Port ve eşzamanlı sunucu sayısı tam sayı olmalı")
    if not 1 <= port <= 65535 or not 1 <= par <= 50:
        raise ApiError("Port 1-65535, eşzamanlı sunucu sayısı 1-50 arasında olmalı")
    key = str(d.get("keyFile", cur["keyFile"]) or "").strip()
    if '"' in key or "\n" in key:
        raise ApiError("Geçersiz anahtar dosyası yolu")
    all_ = read_json(FILE, {}) or {}
    all_["ssh"] = {"user": name, "port": port, "keyFile": key, "acceptNew": bool(d.get("acceptNew", cur["acceptNew"])), "sudo": bool(d.get("sudo", cur["sudo"])), "parallel": par, "updatedAt": iso_now(), "updatedBy": user}
    write_json(FILE, all_)
    return view()


# ------------------------------------------------------------------
#  Taşıma
# ------------------------------------------------------------------
def _exec(argv, script, timeout):
    r = subprocess.run(argv, input=script.encode(), capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def _argv(host: str) -> list:
    c = get()
    known = file("ssh", "known_hosts")
    known.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    opts = {"BatchMode": "yes", "IdentitiesOnly": "yes", "ConnectTimeout": "15", "ServerAliveInterval": "15", "ServerAliveCountMax": "4", "ForwardAgent": "no", "LogLevel": "ERROR",
            "StrictHostKeyChecking": "accept-new" if c["acceptNew"] else "yes", "UserKnownHostsFile": f'"{known.as_posix()}"'}
    return ["ssh", "-T", "-i", c["keyFile"], "-p", str(c["port"]), "-l", c["user"], *[x for k, v in opts.items() for x in ("-o", f"{k}={v}")],
            "--", host, "sudo -n /bin/sh -s" if c["sudo"] and c["user"] != "root" else "/bin/sh -s"]


def _run(host: str, script: str, timeout=120) -> dict:
    """Betiği çalıştırır; 'ad=değer' satırlarını {ad: [değer, …]} olarak döner"""
    if not _HOST.match(host or ""):
        raise RemoteError("Geçersiz sunucu adı")
    if not is_configured():
        raise RemoteError("Sunucu bağlantısı tanımlı değil (Ayarlar → Sunucu bağlantısı)")
    try:
        rc, out, err = _demo(host, script) if _demo else _exec(_argv(host), script, timeout)
    except subprocess.TimeoutExpired:
        raise RemoteError("Sunucu zamanında yanıt vermedi")
    except OSError as e:
        raise RemoteError(f"ssh çalıştırılamadı: {e}")
    if rc:
        msg = " ".join(err.split())[-300:]
        if "Host key verification failed" in err:
            msg = "Sunucunun SSH anahtarı known_hosts'ta yok veya değişmiş"
        elif "Permission denied" in err:
            msg = "SSH anahtarı bu sunucuda kabul edilmedi"
        elif "sudo:" in err:
            msg = "Parolasız sudo yetkisi yok"
        raise RemoteError(msg or f"Komut {rc} koduyla bitti")
    res: dict = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            res.setdefault(k, []).append(v)
    return res


# ------------------------------------------------------------------
#  Ölçüm
# ------------------------------------------------------------------
COLLECT = r"""# trinity:collect
export LC_ALL=C
PATH=$PATH:/usr/sbin:/sbin
p() { sed "s/^/$1=/"; }
cat /proc/sys/kernel/random/boot_id | p boot
cut -d. -f1 /proc/uptime | p uptime
uname -r | p kernel
rpm -q --last kernel-core kernel 2>/dev/null | grep -v "not installed" | head -n 1 | awk '{print $1}' | sed -E 's/^kernel(-core)?-//' | p latest
(. /etc/os-release; echo "$ID $VERSION_ID") | p os
timeout 20 df -PTl -x tmpfs -x devtmpfs -x squashfs -x iso9660 -x overlay 2>/dev/null | awk 'NR>1 {print $7 "|" $6+0 "|" int($5/1024)}' | p fs
timeout 20 df -PTil -x tmpfs -x devtmpfs -x squashfs -x iso9660 -x overlay 2>/dev/null | awk 'NR>1 {print $7 "|" $6+0}' | p inode
awk '$3 ~ /^(xfs|ext[234]|btrfs|vfat|nfs4?|cifs|gfs2)$/ {split($4, o, ","); print $2 "|" $3 "|" o[1]}' /proc/mounts | p mount
systemctl list-units --type=service --state=running --no-legend --no-pager --full | sed 's/^[^A-Za-z0-9]*//' | awk '{print $1}' | p running
systemctl list-units --state=failed --no-legend --no-pager --full | sed 's/^[^A-Za-z0-9]*//' | awk '{print $1}' | p failed
systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager --full | awk '{print $1}' | p enabled
ss -lnt | awk 'NR>1 {print $4}' | p port
ss -lntp 2>/dev/null | sed -nE 's/^[^ ]+ +[^ ]+ +[^ ]+ +([^ ]+) .*users:\(\("([^"]+)".*/\1|\2/p' | p portproc
ip -o -4 addr show scope global | awk '{print $2 "|" $4}' | p addr
ip route show default | awk '{print $3}' | p gateway
awk '/^MemTotal/ {t=$2} /^MemAvailable/ {a=$2} END {print int(a*100/t)}' /proc/meminfo | p memfree
awk '{print $2}' /proc/loadavg | p load
getconf _NPROCESSORS_ONLN | p cpus
timedatectl status 2>/dev/null | grep -ci 'synchronized: yes' | p timesync
getenforce 2>/dev/null | p selinux
ps -eo stat= | grep -c '^Z' | p zombie
pgrep -x 'dnf|yum' | wc -l | p busy
journalctl -q -n 1 --no-pager -o cat 2>/dev/null | wc -l | p journal
journalctl -q -p err --since "15 minutes ago" --no-pager -o cat 2>/dev/null | wc -l | p errors
journalctl -q -p err --since "15 minutes ago" --no-pager -o cat 2>/dev/null | cut -c1-160 | sort | uniq -c | sort -rn | head -n 5 | sed 's/^ *//' | p errline
journalctl -q -k --since "60 minutes ago" --no-pager -o cat 2>/dev/null | grep -ciE 'out of memory|oom-kill' | p oom
journalctl -q -k --since "60 minutes ago" --no-pager -o cat 2>/dev/null | grep -ciE 'I/O error|call trace|segfault|corrupt' | p kernerr
id -u | p uid
cat /proc/cmdline | p cmdline
cut -d: -f1,3,7 /etc/passwd | p user
needs-restarting -s 2>/dev/null | grep '\.service$' | p stale
find /etc -xdev -type f -printf '%p|%s|%T@\n' 2>/dev/null | grep -vE '^/etc/(mtab|adjtime|ld\.so\.cache|resolv\.conf|.*\.lock)[|]' | sort | head -n 8000 | p etc
PKGS=$(rpm -qa --qf '%{NAME}.%{ARCH}|%{VERSION}-%{RELEASE}\n' 2>/dev/null)
echo "rpm=$?"
printf '%s\n' "$PKGS" | sort | p pkg
echo "end=1"
"""


def collect(host: str) -> dict:
    r = _run(host, COLLECT, 180)
    if not r.get("end"):
        raise RemoteError("Ölçüm yarıda kesildi")
    rows = lambda k: [x.strip() for x in r.get(k, []) if x.strip()]
    one = lambda k: (rows(k) or [""])[0]

    def num(k):
        try:
            return float(one(k)) if "." in one(k) else int(one(k))
        except ValueError:
            return None

    pkgs: dict = {}
    for x in rows("pkg"):
        n, _, v = x.partition("|")
        pkgs.setdefault(n, []).append(v)
    split = lambda k: [x.split("|") for x in rows(k)]
    return {"at": iso_now(), "bootId": one("boot"), "uptime": num("uptime"), "kernel": one("kernel"), "latestKernel": one("latest"), "os": one("os"),
            "filesystems": {m: {"usedPercent": int(u), "freeMb": int(f)} for m, u, f in split("fs")}, "inodes": {m: int(u) for m, u in split("inode")},
            "mounts": {m: {"type": t, "mode": o} for m, t, o in split("mount")}, "running": sorted(set(rows("running"))), "failed": sorted(set(rows("failed"))), "enabled": sorted(set(rows("enabled"))),
            "ports": sorted(set(rows("port"))), "portOwners": {x[0]: x[1] for x in split("portproc")}, "addresses": sorted(rows("addr")), "gateways": sorted(rows("gateway")), "memFreePercent": num("memfree"), "load5": num("load"), "cpus": num("cpus"),
            "timeSynced": one("timesync") not in ("", "0"), "selinux": one("selinux"), "zombies": num("zombie"), "packageManagerBusy": bool(num("busy")), "journalReadable": bool(num("journal")),
            "errors15m": num("errors") or 0, "errorSamples": rows("errline"), "oom": num("oom") or 0, "kernelErrors": num("kernerr") or 0, "rpmOk": one("rpm") == "0", "root": one("uid") == "0", "cmdline": one("cmdline"),
            "users": sorted(rows("user")), "staleServices": sorted(rows("stale")), "files": {x[0]: "|".join(x[1:]) for x in split("etc")}, "packages": pkgs}


INSPECT = r"""
export LC_ALL=C
q() { systemctl show -p "$1" "$u" 2>/dev/null | sed 's/^[^=]*=//'; }
i=0
for u in "$@"; do
  i=$((i+1))
  echo "state=$i|$(q ActiveState)"
  echo "result=$i|$(q Result)"
  echo "exit=$i|$(q ExecMainStatus)"
  journalctl -q -u "$u" -n 10 --no-pager -o cat 2>/dev/null | cut -c1-240 | sed "s/^/log=$i|/"
  f=$(q FragmentPath)
  k=$([ -n "$f" ] && rpm -qf --qf '%{NAME}.%{ARCH}\n' "$f" 2>/dev/null | head -n 1)
  case "$k" in ""|*" "*) continue ;; esac
  echo "package=$i|$k"
  rpm -qc "$k" 2>/dev/null | grep '^/' | sed "s/^/config=$i|/"
  rpm -qR "$k" 2>/dev/null | awk '{print $1}' | grep -v '^rpmlib' | sort -u | xargs -r rpm -q --whatprovides --qf '%{NAME}.%{ARCH}\n' 2>/dev/null | grep -v ' ' | sort -u | sed "s/^/requires=$i|/"
done
echo "end=1"
"""


def inspect(host: str, units: list) -> dict:
    """Bozulan servislerin durumu, son günlük satırları, paketi, yapılandırma dosyaları ve bağımlılıkları"""
    units = [u for u in units if re.match(r"^[A-Za-z0-9][A-Za-z0-9@_.:\\-]{0,200}$", u)]
    if not units:
        return {}
    r = _run(host, "# trinity:inspect\nset -- " + " ".join(f"'{u}'" for u in units) + INSPECT, 120)
    if not r.get("end"):
        raise RemoteError("İnceleme yarıda kesildi")
    out = {}
    for i, u in enumerate(units, 1):
        mine = lambda k: [x.split("|", 1)[1].strip() for x in r.get(k, []) if x.startswith(f"{i}|") and x.split("|", 1)[1].strip()]
        one = lambda k: (mine(k) or [""])[0]
        out[u] = {"state": one("state"), "result": one("result"), "exit": one("exit"), "package": one("package"), "configs": mine("config"), "requires": mine("requires"), "log": mine("log")}
    return out

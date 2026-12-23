"""Zafiyet sunucuda giderildi mi? Kurulu paket sürümü, errata'daki düzeltilmiş sürümle karşılaştırılır.

Düzeltilmiş paket listesi Satellite'tan, kurulu sürüm sunucunun kendi RPM veritabanından gelir; sunucuda ek yetki gerekmez.
  fixed          düzeltilmiş veya daha yeni sürüm kurulu ve devrede
  reboot_needed  kernel kuruldu ama sunucu hâlâ eskisiyle çalışıyor: açık sürüyor
  not_fixed      en az bir paket hâlâ eski
  not_installed  errata'daki paketlerin hiçbiri kurulu değil
  unknown        karşılaştırılamadı
"""
from __future__ import annotations

import re
from functools import cmp_to_key

RUNNING = {"kernel", "kernel-core", "kernel-rt", "kernel-rt-core", "kernel-64k-core"}


def vercmp(a: str, b: str) -> int:
    """rpmvercmp: RPM'in kendi sürüm sıralaması"""
    if a == b:
        return 0
    pa, pb = (re.findall(r"\d+|[a-zA-Z]+|~|\^", x) for x in (a, b))
    for i in range(max(len(pa), len(pb))):
        x, y = (pa[i] if i < len(pa) else None), (pb[i] if i < len(pb) else None)
        if x == y:
            continue
        if x == "~" or y == "~":
            return -1 if x == "~" else 1
        if x is None or y is None:  # kalan parça olan taraf yenidir ('^' dahil)
            return -1 if x is None else 1
        if x == "^" or y == "^":
            return -1 if x == "^" else 1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        if x.isdigit():
            x, y = int(x), int(y)
            if x == y:
                continue
        return 1 if x > y else -1
    return 0


def evr_cmp(a: str, b: str) -> int:
    (va, _, ra), (vb, _, rb) = a.partition("-"), b.partition("-")
    return vercmp(va, vb) or vercmp(ra, rb)


def newest(items):
    return max(items, key=cmp_to_key(evr_cmp))


def parse(nvra: str):
    """openssh-8.7p1-38.el9_4.1.x86_64 → ("openssh.x86_64", "8.7p1-38.el9_4.1");  epoch atılır"""
    m = re.match(r"^(?:\d+:)?(.+)-(?:\d+:)?([^-]+)-([^-]+)\.([A-Za-z0-9_]+)$", re.sub(r"\.rpm$", "", str(nvra).strip()))
    return (f"{m.group(1)}.{m.group(4)}", f"{m.group(2)}-{m.group(3)}") if m and m.group(4) != "src" else None


def erratum(eid: str, cves, packages, snap: dict, before=None) -> dict:
    out = {"errata": eid, "cves": list(cves), "status": "unknown", "packages": []}
    want: dict = {}
    for p in filter(None, map(parse, packages or [])):
        want.setdefault(p[0], []).append(p[1])
    if not want:
        return {**out, "reason": "Satellite düzeltilmiş paket listesini vermedi."}
    running, skipped, state = re.sub(r"\.[a-z0-9_]+$", "", snap["kernel"]), 0, []
    for name, versions in sorted(want.items()):
        have = snap["packages"].get(name)
        if not have:
            continue
        need, now = newest(versions), newest(have)
        if ".module" in need and need.split(".")[0] != now.split(".")[0]:  # başka modül akışı: sürümler kıyaslanamaz
            skipped += 1
            continue
        ok = evr_cmp(now, need) >= 0
        st = "not_fixed" if not ok else "reboot_needed" if name.rsplit(".", 1)[0] in RUNNING and evr_cmp(running, need) < 0 else "fixed"
        state.append(st)
        old = (before or {}).get("packages", {}).get(name)
        out["packages"].append({"name": name, "before": newest(old) if old else None, "installed": now, "required": need, "status": st})
    if state:
        out["status"] = next(s for s in ("not_fixed", "reboot_needed", "fixed") if s in state)
    elif not skipped:
        out["status"] = "not_installed"
    else:
        out["reason"] = "Sunucuda farklı bir modül akışı kurulu."
    return out

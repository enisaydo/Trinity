"""RHEL sürüm yaşam döngüsü ve "minor upgrade geçmeli miyiz?" kararı

Kaynaklar (22-23 Aralık 2026'da kontrol edildi):
  GA tarihleri    https://access.redhat.com/articles/red-hat-enterprise-linux-release-dates
  Destek kuralı   https://access.redhat.com/support/policy/updates/errata
    - Standart abonelikte güvenlik errata'ları yalnızca majör sürümün EN GÜNCEL minor'u için yayınlanır.
    - ELCP: 9.2+ ve 10.2+ çift minor'lar GA'dan itibaren 6 yıl; 8.10 ve x.10 için 9 yıl.
    - EUS (eski model): uygun minor'lar GA'dan itibaren 24 ay.

Yeni minor çıktığında Ayarlar → "Yeni minor sürümler" alanından eklenir (ör. 9.10=2027-05-18), kod değişmez.
"""
from __future__ import annotations

import re
from datetime import date

GA = {
    "8.4": "2021-05-18", "8.5": "2021-11-09", "8.6": "2022-05-10", "8.7": "2022-11-09", "8.8": "2023-05-16", "8.9": "2023-11-14", "8.10": "2024-05-22",
    "9.0": "2022-05-17", "9.1": "2022-11-15", "9.2": "2023-05-10", "9.3": "2023-11-07", "9.4": "2024-04-30", "9.5": "2024-11-12",
    "9.6": "2025-05-20", "9.7": "2025-11-11", "9.8": "2026-05-19", "9.9": "2026-11-10",
    "10.0": "2025-05-20", "10.1": "2025-11-11", "10.2": "2026-05-19", "10.3": "2026-11-10",
}
MAJOR_EOL = {6: "2020-11-30", 7: "2024-06-30", 8: "2029-05-31", 9: "2032-05-31", 10: "2035-05-31"}
EXTENDED = ("none", "eus", "elcp")
RELEASE_RE = re.compile(r"(?<!\d)(\d{1,2})\.(\d{1,2})(?!\d)")


def parse(os_name):
    """'RedHat 9.4' / 'RHEL 8.10' → (9, 4); yalnızca majör biliniyorsa (7, None)"""
    s = str(os_name or "")
    if re.search(r"centos|rocky|alma|oracle|ubuntu|debian|suse|fedora", s, re.I):
        return None
    m = RELEASE_RE.search(s)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.search(r"(?<!\d)(\d{1,2})(?!\d)", s)
    return (int(m.group(1)), None) if m else None


def _table(extra) -> dict:
    return {**GA, **{k: v for k, v in (extra or {}).items() if re.match(r"^\d{1,2}\.\d{1,2}$", str(k))}}


def latest(major: int, extra=None, today=None):
    today = today or date.today()
    minors = [int(k.split(".")[1]) for k, v in _table(extra).items() if int(k.split(".")[0]) == major and date.fromisoformat(v) <= today]
    return max(minors, default=None)


def _add_years(d: date, years: int) -> date:
    try:
        return d.replace(year=d.year + years)
    except ValueError:
        return d.replace(year=d.year + years, day=28)


def covered_until(major: int, minor: int, extended: str, extra=None):
    """Genişletilmiş destek aboneliğiyle bu minor'un güvenlik yaması alacağı son gün; kapsamda değilse None"""
    ga = _table(extra).get(f"{major}.{minor}")
    if not ga or extended not in ("eus", "elcp"):
        return None
    ga = date.fromisoformat(ga)
    if minor == 10:
        return _add_years(ga, 9) if extended == "elcp" else None
    if minor % 2:
        return None
    if extended == "eus":
        return _add_years(ga, 2)
    return _add_years(ga, 6) if (major == 9 and minor >= 2) or (major == 10 and minor >= 2) else None


def decide(os_name, extended="none", release_lock=None, extra=None, today=None) -> dict:
    """Bir sunucu için karar.
    decision: stay (gerek yok) | plan (şart değil, planla) | upgrade (geçilmeli) | major (majör geçiş) | unknown"""
    today = today or date.today()
    v = parse(os_name)
    if not v:
        return {"decision": "unknown", "current": None, "target": None, "reason": "İşletim sistemi sürümü Satellite'tan okunamadı veya RHEL değil."}
    major, minor = v
    eol = MAJOR_EOL.get(major)
    if eol and date.fromisoformat(eol) < today:
        nxt = 8 if major == 7 else 7 if major < 7 else major + 1
        return {"decision": "major", "current": f"{major}.{minor}" if minor is not None else str(major), "target": f"RHEL {nxt}",
                "reason": f"RHEL {major} standart desteği {eol} tarihinde bitti; ELS aboneliği yoksa yeni güvenlik yaması gelmez. Leapp ile majör geçiş planlanmalı."}
    top = latest(major, extra, today)
    if minor is None or top is None:
        return {"decision": "unknown", "current": str(major), "target": None, "reason": "Minor sürüm bilinmiyor; Satellite'ta host bilgisini güncelleyin."}
    cur, last = f"{major}.{minor}", f"{major}.{top}"
    lock = str(release_lock or "").strip()
    pinned = bool(lock) and parse(lock) != (major, None) and lock != last
    lock_note = f" Host {lock} sürümüne kilitli (subscription-manager release); geçişte kilit değiştirilmeli." if pinned else ""
    if minor >= top:
        return {"decision": "stay", "current": cur, "target": None, "coveredUntil": None, "pinned": pinned,
                "reason": f"{cur} RHEL {major}'un en güncel minor sürümü; yamalar bu sürüme geliyor.{lock_note}"}
    until = covered_until(major, minor, extended, extra)
    name = extended.upper()
    if until and until >= today:
        left = (until - today).days
        if left > 180:
            return {"decision": "stay", "current": cur, "target": None, "coveredUntil": until.isoformat(), "pinned": pinned,
                    "reason": f"{cur} {name} kapsamında {until.isoformat()} tarihine kadar yama alıyor; minor upgrade şart değil."}
        return {"decision": "plan", "current": cur, "target": _target(major, minor, top, extended, extra, today), "coveredUntil": until.isoformat(), "pinned": pinned,
                "reason": f"{cur} için {name} desteği {left} gün sonra ({until.isoformat()}) bitiyor; geçiş şimdiden planlanmalı.{lock_note}"}
    why = f"{name} kapsamında değil" if extended != "none" else "genişletilmiş destek (EUS/ELCP) tanımlı değil"
    if until:
        why = f"{name} desteği {until.isoformat()} tarihinde bitti"
    return {"decision": "upgrade", "current": cur, "target": _target(major, minor, top, extended, extra, today), "coveredUntil": until.isoformat() if until else None,
            "pinned": pinned, "reason": f"{cur} güncel minor değil ({last}) ve {why}. Yeni güvenlik yamaları {cur} için ayrıca yayınlanmıyor.{lock_note}"}


def _target(major, minor, top, extended, extra, today) -> str:
    """Genişletilmiş destek varsa en yeni kapsamlı minor (uzun süre yerinde kalabilsin), yoksa en güncel minor"""
    for m in range(top, minor, -1):
        until = covered_until(major, m, extended, extra)
        if until and (until - today).days > 365:
            return f"{major}.{m}"
    return f"{major}.{top}"

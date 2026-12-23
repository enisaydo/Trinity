"""Hangi zafiyet önce? Açıklanabilir önceliklendirme (yapay zekâ kullanılmaz; aynı veri her zaman aynı sonucu verir)

  P1 Acil     sahada istismar ediliyor (CISA KEV)
              veya Critical
              veya Important + EPSS ≥ %50
              veya Important + uzaktan ve girişsiz istismar + EPSS ≥ %10
  P2 Yüksek   Important ve (uzaktan girişsiz istismar edilebiliyor veya EPSS ≥ %10)
  P3 Planlı   kalan Important  ·  CVSS ≥ 7 olan Moderate
  P4 Rutin    kalanlar
  Kapatma süresi (SLA) aşılan P3/P4 bir kademe yükselir.

Aynı kademede sıralamayı puan belirler: önem, istismar olasılığı, erişim kolaylığı, yaygınlık, kritik sunucu.
"""
from __future__ import annotations

from datetime import date, timedelta

from .intel import vector

TIERS = {1: "Acil", 2: "Yüksek", 3: "Planlı", 4: "Rutin"}
BASE = {"Critical": 70, "Important": 50, "Moderate": 25, "Low": 10}
RANK = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3}


def _date(s):
    try:
        return date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


def assess(sev, issued, sla, kev=None, epss=None, cvss=None, vec=None, hosts=1, total=1, critical_hosts=0, today=None) -> dict:
    today = today or date.today()
    v = vector(vec)
    remote = v.get("AV") == "N" and v.get("PR") == "N"
    ep = epss or 0
    why = []
    if kev:
        why.append("Sahada istismar ediliyor (CISA KEV)" + (", fidye yazılımlarında kullanılıyor" if kev.get("ransomware") else ""))
    if sev == "Critical":
        why.append("Red Hat önem derecesi Critical")
    if ep >= 0.1:
        why.append(f"30 gün içinde istismar olasılığı %{min(99, round(ep * 100))} (EPSS)")
    if remote:
        why.append("Ağ üzerinden, giriş yapmadan kullanılabiliyor")
    if sev == "Important":
        why.append("Red Hat önem derecesi Important")
    if kev or sev == "Critical" or (sev == "Important" and (ep >= 0.5 or (remote and ep >= 0.1))):
        tier = 1
    elif sev == "Important" and (remote or ep >= 0.1):
        tier = 2
    elif sev == "Important" or (sev == "Moderate" and (cvss or 0) >= 7):
        tier = 3
    else:
        tier = 4
    start = _date(issued)
    due = start + timedelta(days=sla.get(sev) or sla["Low"]) if start else None
    if kev:
        listed = _date(kev.get("added"))
        base = max([d for d in (start, listed) if d], default=None)  # yama veya KEV kaydı, hangisi sonraysa
        if base:
            due = min(due, base + timedelta(days=sla["kev"])) if due else base + timedelta(days=sla["kev"])
    late = (today - due).days if due and due < today else 0
    if late:
        why.append(f"Kapatma süresi {late} gün aşıldı")
        if tier > 2:
            tier -= 1
    if critical_hosts:
        why.append(f"{critical_hosts} kritik sunucuyu etkiliyor")
    score = BASE.get(sev, 5) + (100 if kev else 0) + (20 if (kev or {}).get("ransomware") else 0) + ep * 40 + (10 if remote else 0) \
        + (10 if critical_hosts else 0) + min(10, 10 * hosts / max(1, total)) + (5 if late else 0) + (cvss or 0)
    return {"tier": tier, "score": round(score, 1), "why": why or ["Belirgin bir aciliyet göstergesi yok"], "due": due.isoformat() if due else None, "lateDays": late}

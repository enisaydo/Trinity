"""Minor upgrade ve öncelik kuralları (ağ gerekmez):  python3 scripts/test_rules.py"""
import os
import shutil
import sys
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="trinity-test-"))
os.environ.update(UNIXAI_DATA_DIR=str(tmp / "unit"), LOG_DIR=str(tmp / "unit-logs"))
sys.path.insert(0, str(ROOT))
from unixai import config, demo, lifecycle, priority  # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(f"  {'OK  ' if cond else 'HATA'} {msg}", flush=True)
    fails += 0 if cond else 1


print("Minor upgrade kararı (tarih sabit: 2026-12-23)")
D = date(2026, 12, 23)
dec = lambda os_, ext="none", lock=None, extra=None, day=D: lifecycle.decide(os_, ext, lock, extra, day)
check(dec("RedHat 9.9")["decision"] == "stay", "en güncel minor → gerek yok")
check((dec("RedHat 9.4")["decision"], dec("RedHat 9.4")["target"]) == ("upgrade", "9.9"), "9.4, genişletilmiş destek yok → 9.9")
check(dec("RedHat 9.4", "elcp")["decision"] == "stay", "9.4 + ELCP → 6 yıl kapsamda")
check((dec("RedHat 9.4", "eus")["decision"], dec("RedHat 9.4", "eus")["target"]) == ("upgrade", "9.8"), "9.4 + EUS → 24 ay doldu, hedef 9.8")
check(dec("RedHat 9.6", "eus")["decision"] == "plan", "9.6 + EUS → bitişe 6 aydan az, planla")
check(dec("RedHat 9.5", "elcp")["target"] == "9.8", "tek sayılı minor ELCP kapsamında değil → 9.8")
check(dec("RedHat 8.10")["decision"] == "stay" and dec("RHEL 8.8")["target"] == "8.10", "8.10 en güncel; 8.8 → 8.10 (10 > 9 sayısal karşılaştırma)")
check((dec("RedHat 7.9")["decision"], dec("RedHat 7.9")["target"]) == ("major", "RHEL 8"), "RHEL 7 → majör geçiş")
check(dec("Ubuntu 22.04")["decision"] == "unknown" and dec(None)["decision"] == "unknown", "RHEL olmayan / bilinmeyen → bilinmiyor")
check("kilitli" in dec("RedHat 9.4", lock="9.4")["reason"] and "kilitli" not in dec("RedHat 9.4", lock="9")["reason"], "minor sürüm kilidi gerekçede; majör kilit sayılmaz")
check(dec("RedHat 9.9", extra={"9.10": "2027-05-18"})["decision"] == "stay" and dec("RedHat 9.9", extra={"9.10": "2027-05-18"}, day=date(2027, 6, 1))["target"] == "9.10",
      "elle eklenen sürüm ancak çıkış tarihinden sonra geçerli")

print("Önceliklendirme")
sla = config.DEFAULTS["sla"]
pr = lambda sev, issued="2026-12-20", **k: priority.assess(sev, issued, sla, today=D, **k)
NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
check(pr("Moderate", kev={"added": "2026-12-21"})["tier"] == 1, "KEV'deki Moderate bile Acil")
check(pr("Moderate", kev={"added": "2026-12-21"})["due"] == "2026-12-28", "KEV son tarihi: listeye giriş + 7 gün")
check(pr("Critical")["tier"] == 1 and pr("Important")["tier"] == 3, "Critical → Acil, belirtisiz Important → Planlı")
check(pr("Important", epss=.6)["tier"] == 1 and pr("Important", vec=NET)["tier"] == 2 and pr("Important", vec=NET, epss=.2)["tier"] == 1, "EPSS ve uzaktan erişim yükseltir")
check(pr("Important", "2026-01-01")["tier"] == 2 and pr("Important", "2026-01-01")["lateDays"] > 0, "SLA aşımı bir kademe yükseltir")
check(pr("Moderate", cvss=7.5)["tier"] == 3 and pr("Moderate", cvss=5)["tier"] == 4 and pr(None, None)["tier"] == 4, "Moderate CVSS sınırı; önem bilinmiyorsa çökmez")

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'TÜMÜ GEÇTİ' if not fails else f'{fails} HATA'}")
sys.exit(1 if fails else 0)

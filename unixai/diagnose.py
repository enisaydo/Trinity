"""Upgrade sonrası bir servis bozulduysa olası neden: servisin paketi, bağımlılıkları, yapılandırması ve günlüğü
upgrade'de değişenlerle eşleştirilir. Sabit kurallardır; kesin teşhis değil, ilk bakılacak yerdir.
"""
from __future__ import annotations

import re

LOGS = [(r"error while loading shared libraries|cannot open shared object|undefined symbol|symbol lookup error", "Servis bir kütüphaneyi yükleyemiyor; güncellenen bağımlılıkla uyumsuzluk olabilir."),
        (r"address already in use", "Servisin portunu başka bir süreç kullanıyor."),
        (r"syntax error|invalid (command|directive|option)|unknown (directive|option)|bad configuration|unrecognized|deprecated.*removed", "Yapılandırma dosyasında yeni sürümün kabul etmediği bir satır var."),
        (r"avc: +denied|selinux", "SELinux erişimi engelliyor."), (r"permission denied", "Dosya veya dizin izni engelliyor."),
        (r"no space left", "Diskte yer kalmamış."), (r"no such file or directory", "Servisin aradığı bir dosya yok."), (r"out of memory|cannot allocate", "Bellek yetersiz."),
        (r"certificate|ssl|tls", "Günlükte sertifika veya TLS ile ilgili bir hata var."), (r"timed? ?out", "Servis zamanında açılamamış.")]
PROBLEMS = ("unit_failed", "required_service_down", "service_stopped")


def units(findings: list) -> list:
    """Yeni bozulan servisler (yamadan önce de bozuk olanlar hariç)"""
    return list(dict.fromkeys(f["subject"] for f in findings if f["code"] in PROBLEMS and f["severity"] == "critical"))[:10]


def _mask(line: str) -> str:
    return re.sub(r"(?i)\b(pass(?:word|wd)?|secret|token|api[-_]?key)(\s*[=:]\s*)\S+", r"\1\2***", line)


def build(raw: dict, changes: list) -> list:
    """raw: remote.diagnose çıktısı {unit: {...}};  changes: anomaly.changes"""
    pk = {c["item"]: {"name": c["item"], "before": c["before"], "after": c["after"]} for c in changes if c["area"] == "package"}
    files = [c["item"] for c in changes if c["area"] == "file"]
    out = []
    for unit, r in raw.items():
        own = pk.get(r["package"])
        deps = [pk[d] for d in r["requires"] if d in pk and d != r["package"]]
        conf = [f for f in files if f in r["configs"] or re.sub(r"\.rpm(new|save)$", "", f) in r["configs"]]
        logs = [_mask(x) for x in r["log"]]
        text, causes = "\n".join(logs).lower(), []
        causes += [msg for rx, msg in LOGS if re.search(rx, text)][:2]
        if own:
            causes.append(f"Servisin kendi paketi değişti: {own['name']} {own['before'] or 'yok'} → {own['after'] or 'yok'}")
        if conf:
            causes.append(f"Yapılandırma dosyaları değişti: {', '.join(conf[:5])}")
        if deps:
            causes.append("Bağlı olduğu paketler değişti: " + ", ".join(f"{d['name']} {d['before'] or 'yok'} → {d['after'] or 'yok'}" for d in deps[:5]))
        undo = [f"{d['name'].rsplit('.', 1)[0]}-{d['before'].split(', ')[-1]}" for d in ([own] if own else deps[:5]) if d["before"] and d["after"]]
        out.append({"unit": unit, "state": r["state"], "result": r["result"], "exitCode": r["exit"], "package": r["package"] or None, "related": bool(own or conf or deps),
                    "causes": causes or ["Bu upgrade'de değişen bir paket veya dosyayla ilişkisi bulunamadı; günlüğe bakın."], "changedPackage": own, "changedDependencies": deps, "changedConfigs": conf,
                    "log": logs, "rollback": f"dnf downgrade {' '.join(undo)}" if undo else None})
    return out

"""CVE'nin Türkçe açıklaması: nedir, riski, bize etkisi, yapılacaklar. Sabit kurallarla üretilir."""
from __future__ import annotations

import re

from . import scan

CWE = {
    "416": "serbest bırakılmış belleğin kullanılması", "787": "bellek sınırı dışına yazma", "125": "bellek sınırı dışını okuma", "190": "tamsayı taşması", "120": "tampon taşması",
    "119": "bellek sınırı hatası", "121": "yığın (stack) taşması", "122": "heap taşması", "362": "yarış durumu", "364": "sinyal işleyicide yarış durumu", "476": "boş işaretçi hatası",
    "415": "belleğin iki kez serbest bırakılması", "825": "geçersiz bellek adresinin kullanılması", "22": "dizin dışına çıkma", "78": "komut çalıştırma", "94": "kod çalıştırma", "20": "yetersiz girdi denetimi",
    "287": "kimlik doğrulama hatası", "863": "hatalı yetkilendirme", "269": "yetki yönetimi hatası", "400": "kaynak tüketimi (hizmet kesintisi)", "908": "ilklendirilmemiş belleğin kullanılması",
    "924": "mesaj bütünlüğünün doğrulanmaması", "1327": "gereğinden geniş ağ dinlemesi", "200": "bilgi sızması", "79": "siteler arası betik çalıştırma", "89": "SQL enjeksiyonu",
}


def rules(d: dict) -> dict:
    rh = d.get("redhat") or {}
    title = rh.get("title") or (d["errata"][0].get("title") if d["errata"] else None) or d["id"]
    comp = title.split(":")[0].strip() if ":" in title and not re.match(r"^(Critical|Important|Moderate|Low):", title) else None
    kind = next((CWE[n] for n in re.findall(r"CWE-(\d+)", str(rh.get("cwe") or "")) if n in CWE), None)
    what = (f"{comp} bileşeninde " if comp else "") + (f"{kind} açığı." if kind else "güvenlik açığı.")
    risk = [d["vectorText"]] if d.get("vectorText") else []
    if d.get("kev"):
        risk.append("Saldırganlar bu açığı sahada kullanıyor (CISA KEV).")
    if d.get("epss") is not None:
        risk.append(f"Önümüzdeki 30 günde istismar edilme olasılığı %{d['epss'] * 100:.1f} (EPSS).")
    todo = []
    if d["open"]:
        ready = [h for h in d["hosts"] if any(f["ready"] for f in h["fix"])]
        wait = len(d["hosts"]) - len(ready)
        adv = ", ".join(e["id"] for e in d["errata"][:5])
        if ready:
            todo.append(f"{len(ready)} sunucuda yama hazır: {adv} uygulanmalı.")
        if wait:
            todo.append(f"{wait} sunucuda yama content view'de yok; önce content view yayınlanıp ortama taşınmalı.")
        if any(e.get("reboot") for e in d["errata"]):
            todo.append("Yamadan sonra yeniden başlatma gerekiyor; kesinti penceresi ayarlanmalı.")
        if rh.get("mitigation") and (wait or d.get("tier") == 1):
            todo.append("Yama geçilene kadar Red Hat'in geçici önlemi değerlendirilebilir (aşağıda).")
        impact = f"{len(d['hosts'])} sunucumuz etkileniyor."
    elif d.get("satelliteError"):
        impact = f"Satellite'a sorulamadı: {d['satelliteError']}"
    elif not d.get("scannedAt"):
        impact = "Henüz tarama yapılmadı; etkilenen sunucu bilinmiyor."
    elif d["errata"]:
        impact = "Son taramaya göre bu CVE'nin yamasını bekleyen sunucumuz yok."
    else:
        impact = "Satellite'ta bu CVE'yi kapatan bir errata yok. Bu, etkilenmediğimiz anlamına gelmez; Red Hat ürün durumuna bakın."
    return {"nedir": what, "risk": " ".join(risk) or "İstismar bilgisi alınamadı; Red Hat önem derecesi esas alındı.", "etki": impact, "yapilacaklar": todo}


def explain(cve: str) -> dict:
    d = scan.cve_detail(cve)
    return {**d, "analysis": rules(d)}

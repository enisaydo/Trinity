# Trinity

Red Hat Satellite verisiyle uçtan uca patch yönetimi. Dört soruyu cevaplar:

1. **Neden yama geçiyoruz?** Kaç sunucuda açık var, kaçı sahada saldırılarda kullanılıyor.
2. **Önce hangi zafiyet?** CVE'ler gerekçesiyle sıralanır.
3. **Minor upgrade geçmeli miyiz?** Her sunucu için karar, hedef sürüm ve neden.
4. **Hangi sunuculara, hangi sırayla?** Test, ön üretim ve üretim dalgaları.

Zero touch yapısında Unix tarafının backend servisidir: zafiyeti bulur, nasıl giderileceğini çıkarır, yama öncesi ve sonrası sunucularda anomali arar ve sonucu taramayla doğrular.
Yamayı başka uygulama geçer. Trinity Satellite'tan ve sunuculardan yalnızca okur.

## Hemen denemek

```
python server.py --demo
```

`http://localhost:3000` adresinde örnek sunucularla açılır. Veri `data-demo/` klasöründe durur, gerçek ayarlara dokunmaz.

## Kurulum (RHEL 8 / 9)

```
sudo bash deploy/install.sh
```

Python 3.9+ dışında bağımlılık yoktur. Podman için `deploy/podman-up.sh`, yedek için `deploy/backup.sh`.

Sonra arayüzde **Ayarlar**:

- **Satellite:** adres, salt okunur (Viewer) kullanıcı, parola veya Personal Access Token.
- **Genişletilmiş destek:** yok, EUS veya ELCP. Minor upgrade kararını doğrudan değiştirir.
- **Dalgalar:** Satellite lifecycle ortamlarınızın adları.
- **Kritik sunucular:** internete açık veya iş açısından kritik olanların ad kalıbı.

## Orkestrasyon API'si

Adres `/api/v1`, kimlik `Authorization: Bearer <anahtar>`. Anahtar Ayarlar → *API anahtarları* bölümünde üretilir (giriş açık olmalı).
Anahtar açık ağda gitmesin diye servisi HTTPS sonlandıran bir proxy arkasına koyun. Tüm uçlar arayüzdeki **API** ekranında ve `/api/v1/openapi.json` içindedir.

| Adım | Çağrı |
|---|---|
| Zafiyetleri Satellite'tan çek | `POST /scans`, ilerleme `GET /status` |
| Zafiyetler | `GET /vulnerabilities?priority=P1` |
| Hangi sunuculara uygulanabilir | `GET /vulnerabilities/{cve}/hosts?installable=true` |
| Dalga sırasıyla yama planı | `GET /plan?priority=P2&wave=…` |
| Nasıl giderilir | `GET /vulnerabilities/{cve}/remediation` |
| Yama öncesi ölç | `POST /checks` `{"phase":"before","runId":"job-1042","cve":"…"}` |
| Yama geçilince bildir | `POST /results` |
| Yama sonrası karşılaştır | `POST /checks` `{"phase":"after","runId":"job-1042"}` |
| Sonraki dalgaya geçilsin mi | `GET /gates/job-1042` |
| Doğrulandı mı | tarama sonrası `GET /results?verification=still_open` |
| Minor upgrade | `GET /minor-upgrades?decision=upgrade` |

```
curl -H "Authorization: Bearer $KEY" https://trinity.kurum.local/api/v1/plan?priority=P1
curl -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" https://trinity.kurum.local/api/v1/checks \
  -d '{"phase":"before","runId":"job-1042","cve":"CVE-2024-6387"}'
```

Planın kuralları:

- `demo: true` ise sunucular uydurmadır, işlem yapılmamalıdır.
- `needsContentView`: yama var ama content view'de yok; önce yayınlanmalı.
- `excluded`: risk kabulü olan, doğrulama bekleyen, Satellite'a bilgi göndermeyen veya okunamayan sunucular.
- `planId` yalnızca planın içeriği değişince değişir.
- Başarılı bildirilen yama, sonraki taramaya kadar plana girmez. Tarama açığı hâlâ görürse plana geri döner. Başarısız olan sunucu planda kalır ve `lastResult` ile işaretlenir; kaç kez deneneceğine orkestrasyon karar verir.

## Anomali kontrolü

Trinity sunuculara SSH ile yalnızca okumak için bağlanır; yalnızca sabit betikler çalışır (`unixai/remote.py`), sunucuda hiçbir şeyi değiştirmez ve dışarıdan komut kabul etmez.

| Ne zaman | Ne yapar |
|---|---|
| `before` | Snapshot alır, sunucunun yamaya hazır olup olmadığını söyler |
| `after` | Yeni snapshot alır, aynı `runId`'nin öncesiyle karşılaştırır, zafiyetin giderildiğini doğrular. Yeniden başlayan sunucuyu bekler |
| `now` | Tek seferlik durum kontrolü |
| `watch` | Ayarlanan aralıkta, yama dışındaki beklenmedik değişiklikler |

Snapshot sanal makine snapshot'ı değildir; geri dönüş sağlamaz. Sunucunun o anki durum kaydıdır: paketler ve sürümleri, servisler, portlar, diskler, ağ, kernel, kullanıcılar, `/etc` dosyalarının boyut ve tarihi, günlük hataları. Dosya içerikleri okunmaz. `data/snapshots/` altında sunucu başına son 5 yama işi saklanır.

**Yamaya hazır mı?** Şunlardan biri varsa sunucu hazır sayılmaz: `/var` veya sistem diskinde 1024 MB'den, `/boot`'ta 150 MB'den az yer, %95 dolu disk veya inode, salt okunur disk, çalışan başka dnf/yum, okunamayan RPM veritabanı, çalışmayan zorunlu servis.
Uyarı verenler: hatalı birim, bellek yetersizliği kaydı, %85 dolu disk, az bellek, yüksek yük, eşitlenmeyen saat, bekleyen yeniden başlatma, kernel hataları.

**Zafiyet giderildi mi?** Kurulu paket sürümü, errata'daki düzeltilmiş sürümle karşılaştırılır (`unixai/verify.py`). Kernel yamasında çalışan kernel'e de bakılır: `fixed`, `reboot_needed`, `not_fixed`, `not_installed`, `unknown`. Giderilmeyen zafiyet sonraki dalgayı durdurur.
Eski kütüphaneyle çalışmaya devam eden servisleri görmek için sudo ile okuma ve sunucuda `needs-restarting` gerekir.

**Neler değişti?** `GET /runs/{runId}/packages` işteki bütün sunucularda değişen bütün paketleri eski ve yeni sürümüyle verir. `GET /runs/{runId}/hosts/{host}` tek sunucunun öncesi ve sonrası bütün farklarını verir.

**Bir şey bozulduysa** servisin paketi, bağımlılıkları, yapılandırma dosyaları ve son günlük satırları upgrade'de değişenlerle eşleştirilir; olası neden ve eski sürüme dönme komutu yazılır (`unixai/diagnose.py`). Kesin teşhis değil, ilk bakılacak yerdir. Trinity geri alma komutunu çalıştırmaz.

**Minor upgrade** için `before` çağrısına `"targetRelease":"9.9"` ekleyin; `after` sunucunun o sürüme geldiğini de denetler.

Bakılanlar: duran servis, hata durumundaki birim, kapanan veya yeni açılan port, kaybolan mount veya IP, değişen ağ geçidi, disk ve inode, bellek, yük, OOM, kernel ve günlük hataları, saat eşitleme, SELinux, bekleyen yeniden başlatma, değişen paketler.
Yamadan önce de var olan sorun ayrıca işaretlenir ve yamaya yazılmaz. Kurallar `unixai/anomaly.py` içindedir.

`GET /gates/{runId}` sonraki dalga için `proceed`, `wait`, `stop` veya `done` döner; herhangi bir sunucuda sorun varsa `stop`.

Ayarlar → *Sunucu bağlantısı*: yetkisiz bir SSH kullanıcısı ve bu makinedeki özel anahtar dosyası (varsayılan `data/ssh/id_ed25519`). Günlükleri okuyabilmesi için kullanıcıyı `systemd-journal` grubuna ekleyin.
Sunucuların SSH anahtarları `data/ssh/known_hosts` içinde aranır; `ssh-keyscan` ile doldurun veya ilk bağlantıda kabul seçeneğini açın.

### Yama talebi ve bakım penceresi

Bakım penceresini Trinity değil orkestrasyon belirler. Her taramadan sonra, yaması hazır olup daha önce talep edilmemiş açıklar için Ayarlar → *Orkestrasyon* adresine `patch.requested` isteği gider:

```json
{"id": "msg_…", "type": "patch.requested", "at": "…", "demo": false, "data": {
  "requestId": "pr-1a2b3c4d5e6f", "priority": "P1",
  "vulnerabilities": [{"cve": "CVE-2024-6387", "priority": "P1", "reasons": ["…"], "errata": ["RHSA-2024:4312"], "hosts": ["web01.kurum.local"]}],
  "hosts": [{"id": 1, "name": "web01.kurum.local", "wave": "3. Üretim", "errata": ["RHSA-2024:4312"], "rebootSuggested": false, "due": "2024-08-02"}]}}
```

Orkestrasyon pencereyi bu isteğin yanıtında ya da sonradan `POST /patch-requests/{id}/windows` ile bildirir (aynı biçim; saat dilimi zorunlu, `hosts` verilmezse talepteki bütün sunucular):

```json
{"windows": [{"start": "2026-12-26T22:00:00+03:00", "end": "2026-12-27T05:00:00+03:00", "hosts": ["web01"]}]}
{"decline": {"reason": "yıl sonu dondurması", "hosts": ["db01"]}}
```

- `GET /plan` her sunucuda `window` verir; `openNow=true` yalnızca penceresi şu an açık olanları listeler.
- `GET /gates/{runId}` pencere kapalıyken `wait` ve `opensAt` döner. Pencere bildirilmemişse geçişi durdurmaz.
- Pencere geçtiği hâlde açık duruyorsa sonraki tarama yeni talep açar. Reddedilen yama plana girmez; pencere bildirilirse geri gelir.
- Adres tanımlı değilse talepler `GET /patch-requests?status=waiting` ile okunabilir.

Orkestrasyonun biçimi farklıysa yalnızca `unixai/patchrequests.py` içindeki `payload()` ve `answer()` uyarlanır.

### Diğer olaylar

Aynı adrese `scan.completed`, `scan.failed` ve `check.completed` de gönderilir; ulaşmazsa üç kez daha denenir (5 sn, 30 sn, 2 dk). Kaçırılan olay `GET /events?after={id}` ile okunur.
İmza [Standard Webhooks](https://www.standardwebhooks.com) biçimindedir: `webhook-signature`, `webhook-id.webhook-timestamp.gövde` metninin HMAC-SHA256 özetidir. Alıcı imzayı ve zamanı denetlemeli, aynı `webhook-id`'yi iki kez işlememelidir.

### Ölçümler

`GET /report?days=90` ortalama kapanma süresini ve süreye uyumu, `GET /metrics` aynı bilgiyi Prometheus biçiminde verir (okuma yetkili anahtar ister).

### Yeni API eklemek

`unixai/api/` klasörüne bir dosya koyup servisi yeniden başlatmak yeterlidir. Yetki, parametre doğrulama, OpenAPI tanımı ve arayüzdeki liste kendiliğinden gelir:

```python
from . import route, text

@route("GET", "/ornek/{ad}", "Ne işe yarar", query={"dil": text("Yanıt dili")})
def ornek(req):
    return {"ad": req.path["ad"], "dil": req.query.get("dil")}
```

## Öncelik nasıl belirlenir

| Öncelik | Koşul |
|---|---|
| Acil | CISA KEV'de (sahada istismar ediliyor), Critical, EPSS'i %50 ve üstü Important, ya da uzaktan girişsiz kullanılabilen ve EPSS'i %10 ve üstü Important |
| Yüksek | Uzaktan girişsiz kullanılabilen veya EPSS'i %10 ve üstü Important |
| Planlı | Kalan Important, CVSS'i 7 ve üstü Moderate |
| Rutin | Kalanlar |

Kapatma süresi aşılan Planlı ve Rutin maddeler bir kademe yükselir. Süreler Ayarlar'dan değişir. Kural sabittir, yapay zekâ önceliğe karışmaz.

## Minor upgrade kararı

Standart abonelikte Red Hat güvenlik yamalarını yalnızca majör sürümün en güncel minor'u için yayınlar
([destek politikası](https://access.redhat.com/support/policy/updates/errata)). Bu yüzden:

- En güncel minor'da: gerek yok.
- Geride ve EUS/ELCP kapsamında: şart değil; destek bitişine 180 gün kala planlanır.
- Geride ve kapsam dışında: geçilmeli.
- RHEL 7 ve öncesi: majör geçiş.

Sürüm tarihleri `unixai/lifecycle.py` içindedir. Yeni minor çıkınca Ayarlar → *Yeni minor sürümler* alanına eklenir.

## Dışarıya giden bilgi

| Hedef | Giden |
|---|---|
| cisa.gov, epss.empiricalsecurity.com | Hiçbir şey; listelerin tamamı indirilir |
| access.redhat.com | Yalnızca CVE numarası |
| Tanımladığınız webhook adresi | Olaylar; sunucu adı ve CVE numarası içerir. Adres girilmedikçe kapalıdır |

Sunucu adı ve IP ilk iki satırdakilere gitmez. İkisi de Ayarlar'dan kapatılabilir; erişilemezse uygulama çalışır ve bunu ekranda söyler.

## Dosyalar

```
server.py               HTTP sunucusu ve API
unixai/satellite.py     Satellite istemcisi (yalnızca GET)
unixai/remote.py        sunucu bağlantısı (SSH, yalnızca okuma)
unixai/plan.py          yama planı
unixai/remediation.py   zafiyetin nasıl giderileceği
unixai/checks.py        yama öncesi / sonrası kontroller ve dalga kararı
unixai/anomaly.py       anomali kuralları ve snapshot farkları
unixai/verify.py        zafiyet giderildi mi (paket sürümü karşılaştırması)
unixai/patchrequests.py yama talepleri ve orkestrasyonun bildirdiği bakım pencereleri
unixai/events.py        olaylar ve webhook
unixai/metrics.py       süreç ölçümleri
unixai/scan.py          tarama ve ekran verileri
unixai/intel.py         CISA KEV, EPSS, Red Hat CVE bilgisi
unixai/priority.py      öncelik kuralları
unixai/lifecycle.py     minor upgrade kararı
unixai/actions.py       aksiyon maddeleri ve doğrulama
unixai/analysis.py      CVE'nin Türkçe açıklaması
unixai/api/             orkestrasyon API'si; yeni API buraya eklenir
unixai/apikeys.py       API anahtarları
unixai/results.py       bildirilen sonuçlar ve doğrulama
unixai/config.py        patch politikası
scripts/                testler (internet gerekmez)
```

Loglar `logs/trinity-YYYY-MM-DD.jsonl`; parola ve token yazılmaz.

Önceki sürümdeki sağlık taraması, ajan, MCP, MorpheusAI köprüsü ve eBPF Kalkan bu sürümde yoktur; `main`, `kerberos` ve `ebpf-kalkan` dallarında durur.

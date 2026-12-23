"""Aksiyon maddeleri: her taramadan sonra kendiliğinden üretilir ve kendiliğinden doğrulanır   (data/actions.json)

  content   yama var ama sunucunun content view'inde yok  → publish / promote
  patch     yaması hazır errata'lar                       → öncelik + dalga bazında uygulama
  minor     minor upgrade                                  → sürüm + dalga bazında
  major     desteği biten majör sürüm
  checkin   Satellite'a bilgi göndermeyen sunucular (kör nokta)

Durum:  acik → planlandi → uygulandi → (sonraki tarama) kapandı  |  eksik: uygulandı dendi ama açık hâlâ duruyor
        kabul: gerekçe ve bitiş tarihiyle risk kabulü; süre dolunca yeniden açılır
Yamayı Trinity geçmez; orkestrasyon veya ekip uygular, bir sonraki tarama doğrular.
"""
from __future__ import annotations

import hashlib
import re
import threading
from datetime import date

from . import logger, satellite
from .errors import ApiError
from .priority import TIERS
from .store import iso_now, read_json, write_json

FILE = "actions.json"
STATUSES = ("acik", "planlandi", "uygulandi", "kabul")
_lock = threading.RLock()
_SAFE = re.compile(r"^[A-Za-z0-9._-]{1,255}$")


def _key(*parts) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:12]


def _q(s) -> str:
    """Kabuk komutuna çift tırnak içinde girecek ad"""
    return '"' + re.sub(r'[\\"$`\r\n]', "", str(s or "")) + '"'


def _chunks(names, n=40):
    names = [x for x in names if _SAFE.match(x)]
    return [names[i:i + n] for i in range(0, len(names), n)]


def _search(names) -> str:
    return f'--search-query "name ^ ({",".join(names)})"'


def _run_cmd(cmd, names) -> list:
    return [f'hammer job-invocation create --job-template "Run Command - Script Default" --inputs \'command={cmd}\' {_search(c)}' for c in _chunks(names)]


def _build(s: dict) -> list:
    errata, out = s["errata"], []
    org = satellite.get()["organization"]
    org = "" if not org else f" --organization-id {org}" if org.isdigit() else f" --organization {_q(org)}"
    patch, content, minor, major, silent = {}, {}, {}, {}, []
    for h in s["hosts"]:
        for e in h["errata"]:
            x = errata[e["id"]]
            if e["ready"]:
                patch.setdefault((x["tier"], h["wave"]), []).append((h, x))
            else:
                content.setdefault((h["contentView"], h["environment"]), []).append((h, x))
        m = h["minor"]
        if m["decision"] in ("upgrade", "plan"):
            minor.setdefault((m["current"], m["target"], h["wave"]), []).append(h)
        elif m["decision"] == "major":
            major.setdefault((m["current"], m["target"]), []).append(h)
        if h["stale"]:
            silent.append(h)

    def add(kind, key, tier, title, why, hosts, pairs, steps, due=None, wave=None, ids=()):
        names = sorted({h["name"] for h in hosts})
        out.append({"key": _key(kind, *key), "kind": kind, "tier": tier, "title": title, "why": why, "hosts": names, "errata": list(ids), "due": due, "wave": wave,
                    "steps": steps, "pairs": sorted(pairs)})

    def from_pairs(rows):
        hosts = {h["id"]: h for h, _ in rows}.values()
        er = sorted({x["id"]: x for _, x in rows}.values(), key=lambda x: (x["tier"], -x["score"]))
        return list(hosts), er, [f"{h['id']}|{x['id']}" for h, x in rows], min((x["due"] for x in er if x["due"]), default=None)

    for (tier, wave), rows in patch.items():
        hosts, er, pairs, due = from_pairs(rows)
        ids, names, reboot = [x["id"] for x in er], sorted(h["name"] for h in hosts), any(x["reboot"] for x in er)
        adv = " ".join(f"--advisory={i}" for i in ids)
        steps = [{"title": "Satellite üzerinden uygula (Remote Execution)", "commands": [
                     f'hammer job-invocation create --feature katello_errata_install --inputs errata={",".join(ids)} {_search(c)}' for c in _chunks(names)]},
                 {"title": "Veya sunucuda elle", "commands": [f"dnf -y update {adv}"]}]
        if reboot:
            steps.append({"title": "Yeniden başlatma (Red Hat bu güncellemeler için öneriyor)", "commands": ["needs-restarting -r || systemctl reboot"]})
        steps.append({"title": "Doğrula", "commands": [f"dnf -q updateinfo list {adv}   # boş dönmeli"]})
        kev = [x["topCve"] for x in er if x["kev"] and x["topCve"]]
        why = (f"{len(kev)} güncelleme sahada istismar edilen açık kapatıyor ({', '.join(dict.fromkeys(kev))[:120]})." if kev else er[0]["why"][0] + ".")
        add("patch", (tier, wave), tier, f"{len(hosts)} sunucuya {len(er)} güvenlik güncellemesi uygula", why, hosts, pairs, steps, due, wave, ids)
    for (cv, env), rows in content.items():
        hosts, er, pairs, due = from_pairs(rows)
        name, cvq = cv or "bilinmeyen content view", _q(cv or "<content view>")
        steps = [{"title": "Content view'i yayınla", "commands": [f"hammer content-view publish --name {cvq}{org}"]},
                 {"title": "Yeni sürümü ortama taşı", "commands": [f'hammer content-view version promote --content-view {cvq} --version "<yeni sürüm>" --to-lifecycle-environment {_q(env or "<ortam>")}{org}']},
                 {"title": "Content view'de tarih veya errata filtresi varsa bu errata'ların filtreye takılmadığını kontrol et", "commands": [f"hammer content-view filter list --content-view {cvq}{org}"]}]
        add("content", (cv, env), er[0]["tier"], f"{name} content view'ini {env or 'ortama'} için güncelle",
            f"{len(er)} güncelleme yayınlanmış ama {len(hosts)} sunucuya sunulmuyor; bu yapılmadan yama geçilemez.", hosts, pairs, steps, due, None, [x["id"] for x in er])
    for (cur, target, wave), hosts in minor.items():
        names, must = sorted(h["name"] for h in hosts), any(h["minor"]["decision"] == "upgrade" for h in hosts)
        lock = f"subscription-manager release --set={target}"
        up = f"{lock} && dnf clean all && dnf -y upgrade"
        steps = [{"title": f"Content view'de RHEL {target} BaseOS ve AppStream depolarının olduğunu doğrula", "commands": ["subscription-manager release --list"]},
                 {"title": "Snapshot / yedek al ve uygulama ekibinden kesinti onayı al", "commands": []},
                 {"title": f"RHEL {target} sürümüne geç", "commands": _run_cmd(up, names)},
                 {"title": "Yeniden başlat", "commands": ["systemctl reboot"]},
                 {"title": "Doğrula", "commands": ["cat /etc/redhat-release", "dnf -q updateinfo list --security"]}]
        add("minor", (cur, target, wave), 2 if must else 3, f"{len(hosts)} sunucuyu RHEL {cur} → {target} yükselt", hosts[0]["minor"]["reason"], hosts,
            [f"{h['id']}|minor|{cur}" for h in hosts], steps, None if must else hosts[0]["minor"]["coveredUntil"], wave)
    for (cur, target), hosts in major.items():
        steps = [{"title": "Yükseltme ön raporu (değişiklik yapmaz; önce leapp paketleri kurulmalı)", "commands": ["leapp preupgrade", "less /var/log/leapp/leapp-report.txt"]},
                 {"title": "Uygulama uyumluluğunu kontrol et, yedek al, pencere planla", "commands": []}]
        add("major", (cur, target), 2, f"{len(hosts)} sunucu için RHEL {cur} → {target} geçişini planla", hosts[0]["minor"]["reason"], hosts,
            [f"{h['id']}|major|{cur}" for h in hosts], steps)
    if silent:
        steps = [{"title": "Sunucuda kaydı kontrol et", "commands": ["subscription-manager identity", "subscription-manager refresh", "systemctl status rhsmcertd"]},
                 {"title": "Bilgiyi hemen gönder", "commands": ["dnf uploadprofile --force-upload"]}]
        add("checkin", ("stale",), 2, f"{len(silent)} sunucunun Satellite bağlantısını düzelt",
            "Bu sunucular uzun süredir bilgi göndermiyor; açık listeleri güncel değil, görünenden fazla açık olabilir.", silent, [f"{h['id']}|checkin" for h in silent], steps)
    return out


def sync(s: dict) -> list:
    """Tarama sonrası: yeni aksiyonları üretir, 'uygulandı' denenleri doğrular, ortadan kalkanları kapatır"""
    with _lock:
        store = read_json(FILE, {}) or {}
        old, now, items = store.get("items", {}), iso_now(), {}
        current = {a["key"]: a for a in _build(s)}
        still = {p for a in current.values() for p in a["pairs"]}
        for k, a in current.items():
            p = old.get(k) or {}
            a.update({f: p.get(f) for f in ("assignee", "note", "until", "mark", "markedAt", "updatedAt", "updatedBy")}, status=p.get("status", "acik"), first=p.get("first") or now, left=None)
            if a["status"] in ("uygulandi", "eksik") and a["mark"]:
                left = sorted(set(a["mark"]) & still)
                if left:
                    ids = {x.split("|")[0] for x in left}
                    a.update(status="eksik", left=sorted(h["name"] for h in s["hosts"] if str(h["id"]) in ids))
                else:  # işaretlenen her şey kapandı; kalanlar yeni gelen açıklar
                    a.update(status="acik", mark=None, markedAt=None)
            items[k] = a
        gone = [{**{f: a.get(f) for f in ("key", "kind", "title", "tier", "wave", "assignee", "first", "markedAt")}, "hosts": len(a["hosts"]), "closedAt": now,
                 "moved": any(x in still for x in a.get("pairs", []))}  # öncelik/dalga değişti: maddeler başka aksiyona geçti, kapanmadı
                for k, a in old.items() if k not in items]
        write_json(FILE, {"items": items, "closed": (gone + store.get("closed", []))[:300]})
    return list(items.values())


def held() -> dict:
    """Otomatik plana girmeyecekler: süresi dolmamış risk kabulleri ve elle 'uygulandı' denip doğrulama bekleyenler"""
    out = {}
    for a in (read_json(FILE, {}) or {}).get("items", {}).values():
        if a["status"] == "kabul" and (a.get("until") or "") >= date.today().isoformat():
            out.update(dict.fromkeys(a["pairs"], "risk_accepted"))
        elif a["status"] == "uygulandi":
            out.update(dict.fromkeys(a.get("mark") or [], "awaiting_verification"))
    return out


def _live(a: dict) -> dict:
    if a["status"] == "kabul" and (a.get("until") or "") < date.today().isoformat():
        a = {**a, "status": "acik", "note": f"Risk kabul süresi doldu. {a.get('note') or ''}".strip()}
    late = (date.today() - date.fromisoformat(a["due"])).days if a.get("due") else 0
    return {**{k: v for k, v in a.items() if k not in ("pairs", "mark")}, "lateDays": max(0, late)}


def _order(a, waves):
    kind = {"content": 0, "patch": 1, "checkin": 2, "minor": 3, "major": 4}
    return (a["status"] == "kabul", a["tier"], kind[a["kind"]], waves.get(a["wave"], -1), a["title"])


def listing() -> dict:
    from . import config

    store = read_json(FILE, {}) or {}
    waves = {w["name"]: i for i, w in enumerate(config.get()["waves"])}
    return {"items": sorted((_live(a) for a in store.get("items", {}).values()), key=lambda a: _order(a, waves)), "closed": store.get("closed", [])[:50], "tiers": TIERS}


def summary() -> dict:
    items = listing()["items"]
    todo = [a for a in items if a["status"] in ("acik", "planlandi", "eksik")]
    return {"open": len(todo), "late": sum(1 for a in todo if a["lateDays"]), "failed": sum(1 for a in items if a["status"] == "eksik"),
            "waiting": sum(1 for a in items if a["status"] == "uygulandi"), "next": [{k: a[k] for k in ("key", "tier", "title", "why", "wave", "status", "lateDays", "due")} for a in todo[:5]]}


def update(key: str, body: dict, user=None) -> dict:
    with _lock:
        store = read_json(FILE, {}) or {}
        a = store.get("items", {}).get(key)
        if not a:
            raise ApiError("Aksiyon bulunamadı; son taramada kapanmış olabilir", 404)
        if "assignee" in body:
            a["assignee"] = str(body.get("assignee") or "").strip()[:80] or None
        if "note" in body:
            a["note"] = str(body.get("note") or "").strip()[:1000] or None
        st = body.get("status")
        if st:
            if st not in STATUSES:
                raise ApiError("Geçersiz durum")
            if st == "kabul":
                try:
                    until = date.fromisoformat(str(body.get("until") or ""))
                except ValueError:
                    raise ApiError("Risk kabulü için bitiş tarihi girin")
                if until <= date.today():
                    raise ApiError("Risk kabulünün bitiş tarihi ileri bir gün olmalı")
                if not a.get("note"):
                    raise ApiError("Risk kabulü için gerekçe yazın")
                a["until"] = until.isoformat()
            else:
                a["until"] = None
            a.update(status=st, left=None, mark=a["pairs"] if st == "uygulandi" else None, markedAt=iso_now() if st == "uygulandi" else None)
        a.update(updatedAt=iso_now(), updatedBy=user)
        write_json(FILE, store)
    logger.log("aksiyon", f"{a['title']} → {a['status']}", user=user, key=key, assignee=a.get("assignee"))
    return _live(a)

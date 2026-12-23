/* Trinity - ekranlar */
const TIER = { 1: "Acil", 2: "Yüksek", 3: "Planlı", 4: "Rutin" };
const STATUS = { acik: ["Açık", ""], planlandi: ["Planlandı", "blue"], uygulandi: ["Uygulandı, doğrulama bekliyor", "gold"], eksik: ["Eksik kaldı", "red"], kabul: ["Risk kabul edildi", ""] };
const KIND = { patch: "Yama", content: "Content view", minor: "Minor upgrade", major: "Majör geçiş", checkin: "Satellite bağlantısı" };
const DECISION = { stay: ["Gerek yok", "green"], plan: ["Planla", "gold"], upgrade: ["Geçilmeli", "red"], major: ["Majör geçiş", "red"], unknown: ["Bilinmiyor", ""] };
const view = $("#view");
let me = {}, scanning = false, routeNo = 0;

async function api(path, body, method = "POST") {
  const res = await fetch("/api" + path, body === undefined ? {} : { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && data.authRequired) showLogin(data.type);
  if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status });
  return data;
}

/* ---- küçük parçalar ---- */
const enc = encodeURIComponent;
const tier = (t) => (t ? `<span class="label t${t}">${TIER[t]}</span>` : `<span class="label green">Açık yok</span>`);
const cveLink = (id) => `<a class="t-name mono" href="#/cve/${enc(id)}">${esc(id)}</a>`;
const due = (d, late) => (d ? (late ? `<span class="status-err">${late} gün gecikti</span>` : esc(fmtDate(d))) : "—");
const epss = (v) => (v == null ? "—" : `%${(v * 100).toFixed(1)}`);
const minorTag = (m) => `<span class="label ${DECISION[m.decision][1]}">${DECISION[m.decision][0]}</span>`;
const head = (title, sub = "", right = "") => `<div class="page-head"><div><h1>${esc(title)}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${right}</div>`;
const empty = (t, p, btn = "") => `<div class="card empty"><h4>${esc(t)}</h4><p>${p}</p>${btn}</div>`;
const table = (cols, rows) => `<div class="table-wrap"><table class="table"><thead><tr>${cols.map((c) => `<th scope="col">${c}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
const noScan = () => empty("Henüz tarama yok", "Satellite bağlantısını girip ilk taramayı başlatın.", `<a class="btn primary" href="#/ayarlar">Ayarları aç</a>`);
const cmds = (list) => list.map((c) => `<div class="cmd"><pre class="code-block">${esc(c)}</pre><button class="btn sm" data-copy="${esc(c)}">Kopyala</button></div>`).join("");
const hostLink = (h) => `<a class="t-name" href="#/sunucular/${h.id}">${esc(h.name)}</a>${h.critical ? ` <span class="label gold">Kritik</span>` : ""}${h.stale ? ` <span class="label red">Bilgi eski</span>` : ""}${h.error ? ` <span class="label red" title="${esc(h.error)}">Okunamadı</span>` : ""}`;

function windowsCard(p) {
  if (!p.waiting && !p.declined && !p.windows.length) return "";
  return `<section class="card"><div class="card-head"><h3>Bakım pencereleri</h3><a href="#/talepler">Yama talepleri</a></div>${p.waiting ? `<p>${p.waiting} sunucu için orkestrasyondan pencere bekleniyor.</p>` : ""}${p.declined ? `<p>${p.declined} sunucu için talep reddedildi.</p>` : ""}
    ${p.windows.length ? `<ul class="rows">${p.windows.map((w) => `<li><div class="grow"><b>${esc(fmtTime(w.start))} – ${esc(fmtTime(w.end))}</b><span class="t-sub">${esc(w.hosts.slice(0, 6).join(", "))}${w.hosts.length > 6 ? ` ve ${w.hosts.length - 6} sunucu daha` : ""}</span></div><span class="label ${w.open ? "green" : "blue"}">${w.open ? "Şimdi açık" : "Planlandı"}</span></li>`).join("")}</ul>` : ""}</section>`;
}
function reportCard(r) {
  const v = (x, unit = "") => (x == null ? "—" : `${x}${unit}`), pct = (x) => (x == null ? "—" : `%${x}`);
  const line = (n, x) => `<tr><td>${n}</td><td>${x.open}</td><td>${x.overdue ? `<span class="status-err">${x.overdue}</span>` : 0}</td><td>${pct(x.withinSlaPercent)}</td><td>${x.closed}</td><td>${v(x.meanDays, " gün")}</td><td>${pct(x.onTimePercent)}</td></tr>`;
  return `<section class="card"><div class="card-head"><h3>Süreç ölçümleri</h3></div>${table(["", "Açık", "Geciken", "Süresi içinde", `Kapanan (${r.days} gün)`, "Ortalama kapanma", "Zamanında kapanan"], [...r.byPriority.map((p, i) => line(tier(i + 1), p)), line("<b>Toplam</b>", r.total)])}
    <p class="t-sub">Sunucu ve güncelleme çifti olarak sayılır. Kapanma süresi, Trinity'nin açığı ilk gördüğü taramadan ölçülür.</p></section>`;
}

/* ---- Özet: dört soru ---- */
async function pageHome() {
  const o = await api("/overview");
  if (!o.scanned) {
    if (o.configured) return head("Özet") + empty("Henüz tarama yok", o.state.running ? "İlk tarama sürüyor." : "Satellite bağlı. İlk taramayı başlatın.", o.state.running ? "" : `<button class="btn primary" data-scan>Şimdi tara</button>`);
    return head("Özet") + noScan();
  }
  const t = o.totals, m = o.minor, first = o.top[0], up = m.counts.upgrade + m.counts.plan, act = o.actions;
  const why = !t.vulnerable ? "Açık güvenlik güncellemesi yok."
    : t.kev ? `${t.kev} açık şu anda sahada saldırılarda kullanılıyor.` : t.tiers[1] ? `${t.tiers[1]} güncelleme acil sınıfında.` : `${t.errata} güvenlik güncellemesi bekliyor, acil olan yok.`;
  const hist = o.history, max = Math.max(1, ...hist.map((h) => h.p1));
  return head("Özet", `Son tarama ${esc(fmtTime(o.at))}. ${t.hosts} sunucu.`) + `
  <div class="answers">
    <section class="card"><h2 class="q">Neden yama geçiyoruz?</h2><p class="a">${esc(why)}</p>
      <dl class="kv"><dt>Açığı olan sunucu</dt><dd>${t.vulnerable} / ${t.hosts}</dd><dt>Bekleyen güncelleme</dt><dd>${t.errata} (${t.cves} CVE)</dd>
        <dt>Süresi geçen</dt><dd>${t.late}</dd>${t.stale ? `<dt>Bilgisi eski sunucu</dt><dd>${t.stale} (gerçek sayı daha yüksek olabilir)</dd>` : ""}${t.errors ? `<dt>Okunamayan sunucu</dt><dd>${t.errors}</dd>` : ""}</dl>
      ${hist.length > 1 ? `<div class="trend" role="img" aria-label="Acil güncelleme sayısı, son ${hist.length} tarama günü">${hist.map((h) => `<i style="height:${(100 * h.p1) / max}%" title="${esc(fmtDate(h.date))}: ${h.p1}"></i>`).join("")}</div><span class="t-sub">Acil güncelleme sayısı, son ${hist.length} tarama günü</span>` : ""}
    </section>
    <section class="card"><h2 class="q">Önce hangi zafiyet?</h2><p class="a">${first ? `${esc(first.id)}${first.title ? ": " + esc(first.title.split(":")[0]) : ""}` : "Bekleyen zafiyet yok"}</p>
      <ul class="rows">${o.top.slice(0, 5).map((c) => `<li>${tier(c.tier)}<div class="grow">${cveLink(c.id)}<span class="t-sub">${esc(c.why[0])}</span></div><span class="muted sm">${c.hosts} sunucu</span></li>`).join("")}</ul>
      ${o.top.length ? `<a class="more" href="#/cve">Tüm CVE'ler</a>` : ""}</section>
    <section class="card"><h2 class="q">Minor upgrade geçmeli miyiz?</h2><p class="a">${up ? `Evet, ${up} sunucuda` : "Hayır, şu an gerekmiyor"}${m.counts.major ? `; ${m.counts.major} sunucu majör geçiş istiyor` : ""}.</p>
      <ul class="rows">${m.groups.slice(0, 6).map((g) => `<li><div class="grow"><b>RHEL ${esc(g.from)} → ${esc(g.to.replace("RHEL ", ""))}</b><span class="t-sub">${esc(g.reason)}</span></div><span class="muted sm">${g.hosts} sunucu</span></li>`).join("")}</ul>
      ${m.counts.unknown ? `<p class="t-sub">${m.counts.unknown} sunucunun sürümü okunamadı.</p>` : ""}</section>
    <section class="card"><h2 class="q">Önce hangi sunucular?</h2><p class="a">${o.hosts[0] ? esc(o.hosts[0].name) : "Yama bekleyen sunucu yok"}</p>
      <ul class="rows">${o.hosts.slice(0, 5).map((h) => `<li>${tier(h.tier)}<div class="grow">${hostLink(h)}<span class="t-sub">${esc(h.os)}, ${esc(h.environment || "ortam yok")}</span></div><span class="muted sm">${h.ready} / ${h.errata} hazır</span></li>`).join("")}</ul>
      ${o.hosts.length ? `<a class="more" href="#/sunucular">Tüm sunucular</a>` : ""}</section>
  </div>
  ${windowsCard(o.patchRequests)}
  ${reportCard(o.report)}
  <section class="card"><div class="card-head"><h3>Sıradaki aksiyonlar</h3><a href="#/aksiyonlar">Tümü (${act.open})</a></div>
    ${act.next.length ? `<ul class="rows">${act.next.map((a) => `<li>${tier(a.tier)}<div class="grow"><a class="t-name" href="#/aksiyonlar/${a.key}">${esc(a.title)}</a><span class="t-sub">${esc([a.wave, a.why].filter(Boolean).join(" · "))}</span></div>${due(a.due, a.lateDays)}</li>`).join("")}</ul>` : `<p class="muted">Bekleyen aksiyon yok.</p>`}</section>`;
}

/* ---- CVE'ler ---- */
async function pageCves() {
  const { items } = await api("/cves");
  const draw = () => {
    const q = $("#q").value.trim().toUpperCase(), t = $("#t").value;
    const rows = items.filter((c) => (!t || (t === "kev" ? c.kev : String(c.tier) === t)) && (!q || `${c.id} ${c.title || ""} ${c.errata.join(" ")}`.toUpperCase().includes(q)));
    $("#list").innerHTML = rows.length ? table(["Öncelik", "CVE", "Neden", "CVSS", "EPSS", "Sunucu", "Son tarih"], rows.slice(0, 300).map((c) => `<tr><td>${tier(c.tier)}</td><td>${cveLink(c.id)}<div class="t-sub">${esc(c.title || c.errata.join(", "))}</div></td><td class="sm">${esc(c.why[0])}</td><td class="num">${c.cvss ?? "—"}</td><td class="num">${epss(c.epss)}</td><td class="num" title="Yaması hazır / etkilenen">${c.ready} / ${c.hosts}</td><td>${due(c.due, c.lateDays)}</td></tr>`))
      + (rows.length > 300 ? `<p class="muted">İlk 300 kayıt gösteriliyor; aramayı daraltın.</p>` : "")
      : `<div class="empty"><h4>Açık listesinde eşleşme yok</h4>${/^CVE-\d{4}-\d{4,7}$/.test(q) ? `<p>Bu CVE'yi Satellite ve Red Hat'e sorabilirsiniz.</p><a class="btn primary" href="#/cve/${enc(q)}">${esc(q)} bizi etkiliyor mu?</a>` : ""}</div>`;
  };
  return { html: head("CVE'ler", "En acil olan üstte. Listede olmayan bir CVE numarasını yazıp etkilenip etkilenmediğinizi de sorabilirsiniz.") + `
    <div class="filters"><input class="input" id="q" type="search" placeholder="CVE, errata veya bileşen" aria-label="Ara" />
      <select class="input" id="t" aria-label="Öncelik"><option value="">Tüm öncelikler</option><option value="kev">Sahada istismar edilenler</option>${Object.entries(TIER).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></div>
    <div class="card" id="list"></div>`, ready: () => { $("#q").oninput = draw; $("#t").onchange = draw; draw(); } };
}

function analysisCard(d) {
  const a = d.analysis;
  return `<div class="card-head"><h3>Analiz</h3></div>
    <dl class="kv"><dt>Nedir</dt><dd>${esc(a.nedir)}</dd><dt>Risk</dt><dd>${esc(a.risk)}</dd><dt>Bize etkisi</dt><dd>${esc(a.etki)}</dd></dl>
    ${a.yapilacaklar.length ? `<h4 class="sub-h">Yapılacaklar</h4><ol>${a.yapilacaklar.map((x) => `<li>${esc(x)}</li>`).join("")}</ol>` : ""}`;
}

const METHOD = { patch: ["Yama uygula", "green"], content_view: ["Önce content view", "gold"], fix_connection: ["Önce bağlantı", "red"], wait: ["Bekliyor", ""] };
function howCard(items) {
  const go = items.find((x) => x.command);
  return `<section class="card"><div class="card-head"><h3>Nasıl giderilir</h3></div>
    ${table(["Sunucu", "Yöntem", "Neden"], items.map((x) => `<tr><td><a class="t-name" href="#/sunucular/${x.hostId}">${esc(x.host)}</a><div class="t-sub">${esc(x.wave)}</div></td><td><span class="label ${METHOD[x.method][1]}">${METHOD[x.method][0]}</span>${x.method === "patch" && x.rebootSuggested ? `<div class="t-sub">Yeniden başlatma ister</div>` : ""}</td><td class="sm">${esc(x.reason)}${x.note ? `<div class="t-sub">${esc(x.note)}</div>` : ""}</td></tr>`))}
    ${go ? cmds([go.command]) : ""}</section>`;
}

async function pageCve(id) {
  const d = await api("/cves/" + enc(id)), rh = d.redhat || {}, how = d.open ? (await api(`/v1/vulnerabilities/${enc(id)}/remediation`)).items : [];
  const html = `<div class="crumbs"><a href="#/cve">CVE'ler</a> / ${esc(d.id)}</div>` + head(d.id, esc(rh.title || ""), `<a class="btn sm" href="${esc(d.links.redhat)}" target="_blank" rel="noopener">Red Hat sayfası</a>`) + `
  <div class="two"><div>
    <section class="card">${analysisCard(d)}</section>
    ${how.length ? howCard(how) : ""}
    ${d.open ? `<section class="card"><div class="card-head"><h3>Etkilenen sunucular (${d.hosts.length})</h3></div>${table(["Öncelik", "Sunucu", "Dalga", "Yama"], d.hosts.map((h) => `<tr><td>${tier(h.tier)}</td><td>${hostLink(h)}<div class="t-sub">${esc(h.os)}</div></td><td>${esc(h.wave)}</td><td>${h.fix.map((f) => `<button class="btn link" data-errata="${esc(f.id)}">${esc(f.id)}</button> ${f.ready ? `<span class="label green">Hazır</span>` : `<span class="label gold">Content view'de yok</span>`}`).join("<br>")}</td></tr>`))}</section>` : ""}
    ${rh.mitigation ? `<section class="card"><div class="card-head"><h3>Red Hat'in geçici önlemi</h3></div><p class="prose">${esc(rh.mitigation)}</p></section>` : ""}
    ${rh.details ? `<section class="card"><div class="card-head"><h3>Red Hat açıklaması</h3></div><p class="prose">${esc(rh.details)}</p>${rh.statement ? `<p class="prose">${esc(rh.statement)}</p>` : ""}</section>` : ""}
  </div><div>
    <section class="card"><div class="card-head"><h3>Öncelik</h3>${d.open ? tier(d.tier) : ""}</div>
      ${d.open ? `<ul>${d.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : ""}
      <dl class="kv"><dt>Red Hat önemi</dt><dd>${esc(d.rated || "—")}</dd><dt>CVSS</dt><dd>${rh.cvss ?? "—"}</dd><dt>EPSS (30 gün)</dt><dd>${epss(d.epss)}</dd><dt>CISA KEV</dt><dd>${d.kev ? `Evet, ${esc(fmtDate(d.kev.added))}` : "Listede yok"}</dd>${d.open ? `<dt>Son tarih</dt><dd>${due(d.due, d.lateDays)}</dd>` : ""}</dl>
      ${d.redhatError ? `<p class="status-warn sm">Red Hat ayrıntısı alınamadı: ${esc(d.redhatError)}</p>` : ""}</section>
    ${d.errata.length ? `<section class="card"><div class="card-head"><h3>Düzelten errata'lar</h3></div><ul class="rows">${d.errata.map((e) => `<li><div class="grow"><button class="btn link" data-errata="${esc(e.id)}">${esc(e.id)}</button><span class="t-sub">${esc(e.title || "")}</span></div><span class="muted sm">${esc(fmtDate(e.issued))}</span></li>`).join("")}</ul></section>` : ""}
    ${(rh.state || []).length ? `<section class="card"><div class="card-head"><h3>RHEL ürün durumu</h3></div>${table(["Ürün", "Paket", "Durum"], rh.state.map((s) => `<tr><td>${esc(s.product)}</td><td class="mono">${esc(s.package)}</td><td>${esc(s.state)}</td></tr>`))}</section>` : ""}
  </div></div>`;
  return html;
}

/* ---- Sunucular ---- */
async function pageHosts() {
  const { items } = await api("/hosts");
  if (!items.length) return head("Sunucular") + noScan();
  const waves = [...new Set(items.map((h) => h.wave))].sort();
  const draw = () => {
    const q = $("#q").value.trim().toLowerCase(), w = $("#w").value, m = $("#m").value;
    const rows = items.filter((h) => (!w || h.wave === w) && (!m || (m === "need" ? ["upgrade", "plan", "major"].includes(h.minor.decision) : m === "vuln" ? h.errata : h.stale || h.error)) && (!q || `${h.name} ${h.ip} ${h.os} ${h.environment}`.toLowerCase().includes(q)));
    $("#list").innerHTML = rows.length ? table(["Öncelik", "Sunucu", "Sürüm", "Minor upgrade", "Dalga", "Hazır / bekleyen"], rows.slice(0, 500).map((h) => `<tr><td>${tier(h.tier)}</td><td>${hostLink(h)}<div class="t-sub">${esc(h.ip || "")}</div></td><td>${esc(h.os || "—")}</td><td title="${esc(h.minor.reason)}">${minorTag(h.minor)}${h.minor.target ? ` <span class="sm">${esc(h.minor.target)}</span>` : ""}</td><td>${esc(h.wave)}</td><td class="num">${h.ready} / ${h.errata}</td></tr>`))
      + (rows.length > 500 ? `<p class="muted">İlk 500 kayıt gösteriliyor; aramayı daraltın.</p>` : "") : `<div class="empty"><h4>Eşleşen sunucu yok</h4></div>`;
  };
  return { html: head("Sunucular", "Yama önceliğine göre sıralı.") + `<div class="filters"><input class="input" id="q" type="search" placeholder="Ad, IP, sürüm veya ortam" aria-label="Ara" />
    <select class="input" id="w" aria-label="Dalga"><option value="">Tüm dalgalar</option>${waves.map((x) => `<option>${esc(x)}</option>`).join("")}</select>
    <select class="input" id="m" aria-label="Durum"><option value="">Tüm durumlar</option><option value="vuln">Açığı olanlar</option><option value="need">Sürüm geçişi gerekenler</option><option value="blind">Bilgisi eski veya okunamayanlar</option></select></div><div class="card" id="list"></div>`,
    ready: () => { $("#q").oninput = draw; $("#w").onchange = draw; $("#m").onchange = draw; draw(); } };
}

async function pageHost(id) {
  const h = await api("/hosts/" + enc(id));
  return `<div class="crumbs"><a href="#/sunucular">Sunucular</a> / ${esc(h.name)}</div>` + head(h.name, esc([h.os, h.ip].filter(Boolean).join(", ")), `${me.isAdmin && me.sshReady ? `<button class="btn sm" data-hostcheck="${esc(h.name)}">Şimdi kontrol et</button> ` : ""}${tier(h.tier)}`) + `
  ${h.stale ? `<div class="alert warn">Bu sunucu Satellite'a en son ${esc(h.lastCheckin || "hiç")} bilgi gönderdi; liste güncel olmayabilir.</div>` : ""}${h.error ? `<div class="alert danger">Son taramada okunamadı, önceki bilgi gösteriliyor: ${esc(h.error)}</div>` : ""}
  <div class="two"><section class="card"><div class="card-head"><h3>Bekleyen güvenlik güncellemeleri (${h.items.length})</h3></div>${h.items.length ? table(["Öncelik", "Errata", "CVE", "Yama", "Son tarih"], h.items.map((e) => `<tr><td>${tier(e.tier)}</td><td><button class="btn link" data-errata="${esc(e.id)}">${esc(e.id)}</button><div class="t-sub">${esc(e.title || "")}${e.reboot ? ", yeniden başlatma ister" : ""}</div></td><td>${e.cves.slice(0, 4).map(cveLink).join("<br>")}${e.cves.length > 4 ? `<div class="t-sub">ve ${e.cves.length - 4} CVE daha</div>` : ""}</td><td>${e.ready ? `<span class="label green">Hazır</span>` : `<span class="label gold">Content view'de yok</span>`}</td><td>${due(e.due, e.lateDays)}</td></tr>`)) : `<p class="muted">Bekleyen güvenlik güncellemesi yok.</p>`}</section>
  <div><section class="card"><div class="card-head"><h3>Minor upgrade</h3>${minorTag(h.minor)}</div><p>${esc(h.minor.reason)}</p>${h.minor.target ? `<p>Hedef: <b>${esc(h.minor.target)}</b></p>` : ""}</section>
  <section class="card"><div class="card-head"><h3>Satellite bilgisi</h3></div><dl class="kv"><dt>Ortam</dt><dd>${esc(h.environment || "—")}</dd><dt>Content view</dt><dd>${esc(h.contentView || "—")}</dd><dt>Dalga</dt><dd>${esc(h.wave)}</dd><dt>Sürüm kilidi</dt><dd>${esc(h.releaseLock || "yok")}</dd><dt>Son bilgi</dt><dd>${esc(h.lastCheckin || "—")}</dd></dl></section></div></div>`;
}

/* ---- Aksiyonlar ---- */
function actionCard(a, open) {
  const [st, cls] = STATUS[a.status];
  return `<details class="act" data-key="${a.key}" ${open ? "open" : ""}><summary>${tier(a.tier)}<div class="grow"><span class="t-name">${esc(a.title)}</span><div class="t-sub">${esc([a.wave, a.why].filter(Boolean).join(" · "))}</div></div>
    <div class="side"><span class="label">${KIND[a.kind]}</span>${a.status !== "acik" ? `<span class="label ${cls}">${st}</span>` : ""}${a.assignee ? `<span class="label">${esc(a.assignee)}</span>` : ""}${a.due ? `<span class="sm">${due(a.due, a.lateDays)}</span>` : ""}</div></summary>
  <div class="act-body">
    ${a.left ? `<div class="alert danger">Uygulandı olarak işaretlendi ama son taramada şu sunucularda hâlâ açık: ${esc(a.left.join(", "))}</div>` : ""}
    ${a.note ? `<p class="prose"><b>Not:</b> ${esc(a.note)}${a.until ? ` (${esc(fmtDate(a.until))} tarihine kadar)` : ""}</p>` : ""}
    <h4 class="sub-h">Sunucular (${a.hosts.length})</h4><div class="names">${esc(a.hosts.join(", "))}</div>
    ${a.errata.length ? `<h4 class="sub-h">Errata (${a.errata.length})</h4><div>${a.errata.map((e) => `<button class="btn link" data-errata="${esc(e)}">${esc(e)}</button>`).join("")}</div>` : ""}
    <h4 class="sub-h">Adımlar</h4>${a.steps.map((s, i) => `<div class="step"><b>${i + 1}. ${esc(s.title)}</b>${cmds(s.commands)}</div>`).join("")}
    ${me.isAdmin ? `<form class="act-form"><label>Durum<select class="input" name="status">${["acik", "planlandi", "uygulandi", "kabul"].map((s) => `<option value="${s}" ${s === (a.status === "eksik" ? "acik" : a.status) ? "selected" : ""}>${STATUS[s][0]}</option>`).join("")}</select></label>
      <label>Sorumlu<input class="input" name="assignee" value="${esc(a.assignee || "")}" /></label><label class="wide">Not veya gerekçe<input class="input" name="note" value="${esc(a.note || "")}" /></label>
      <label class="until ${a.status === "kabul" ? "" : "hidden"}">Risk kabul bitişi<input class="input" type="date" name="until" value="${esc(a.until || "")}" /></label><button class="btn primary">Kaydet</button></form>` : ""}
  </div></details>`;
}

async function pageActions(key) {
  const d = await api("/actions");
  if (!d.items.length && !d.closed.length) return head("Aksiyonlar") + noScan();
  const draw = () => {
    const k = $("#k").value, s = $("#s").value;
    const rows = d.items.filter((a) => (!k || a.kind === k) && (!s || a.status === s));
    $("#list").innerHTML = rows.map((a) => actionCard(a, a.key === key)).join("") || empty("Bu filtrede aksiyon yok", "");
  };
  const closed = d.closed.length ? `<section class="card"><div class="card-head"><h3>Kapananlar</h3></div>${table(["Aksiyon", "Sunucu", "Sorumlu", "Sonuç", "Tarih"], d.closed.map((c) => `<tr><td>${esc(c.title)}<div class="t-sub">${esc(c.wave || "")}</div></td><td class="num">${c.hosts}</td><td>${esc(c.assignee || "—")}</td><td>${c.moved ? `<span class="label">Başka aksiyona taşındı</span>` : `<span class="label green">Taramayla doğrulandı</span>`}</td><td>${esc(fmtTime(c.closedAt))}</td></tr>`))}</section>` : "";
  return { html: head("Aksiyonlar", "Her taramada yenilenir. Trinity yama geçmez. Orkestrasyon veya ekip uygular, sonraki tarama gerçekten kapandığını doğrular.") + `
    <div class="filters"><select class="input" id="k" aria-label="Tür"><option value="">Tüm türler</option>${Object.entries(KIND).map(([a, b]) => `<option value="${a}">${b}</option>`).join("")}</select>
      <select class="input" id="s" aria-label="Durum"><option value="">Tüm durumlar</option>${Object.entries(STATUS).map(([a, b]) => `<option value="${a}">${b[0]}</option>`).join("")}</select></div><div id="list"></div>${closed}`,
    ready: () => {
      $("#k").onchange = draw; $("#s").onchange = draw; draw();
      const el = key && $(`.act[data-key="${CSS.escape(key)}"]`);
      if (el) el.scrollIntoView({ block: "start" });
      $("#list").onchange = (e) => { if (e.target.name === "status") $(".until", e.target.form).classList.toggle("hidden", e.target.value !== "kabul"); };
      $("#list").onsubmit = async (e) => {
        e.preventDefault();
        const k = e.target.closest(".act").dataset.key;
        try {
          const a = await api("/actions/" + k, Object.fromEntries(new FormData(e.target)));
          d.items = d.items.map((x) => (x.key === k ? a : x)); key = k; draw(); badge(); toast("Kaydedildi");
        } catch (err) { toast(err.message, true); }
      };
    } };
}

/* ---- Kontroller ---- */
const VERDICT = { ok: ["Sağlıklı", "green"], warning: ["Uyarı var", "gold"], critical: ["Sorun var", "red"], unreachable: ["Ulaşılamadı", "red"], unknown: ["Karşılaştırılamadı", "gold"], running: ["Ölçülüyor", "blue"] };
const GATE = { proceed: ["Devam edilebilir", "green"], wait: ["Bekle", "gold"], stop: ["Dur", "red"], done: ["Tamamlandı", "green"] };
const PHASE = { before: "Yama öncesi", after: "Yama sonrası", now: "Anlık kontrol", watch: "Periyodik izleme" };
const pill = (map, k) => `<span class="label ${map[k][1]}">${map[k][0]}</span>`;
function hostFindings(h) {
  const shown = h.findings.filter((f) => f.severity !== "info"), info = h.findings.filter((f) => f.severity === "info");
  return `${h.error ? `<b>${esc(h.error)}</b>` : ""}${shown.map((f) => `<div class="step"><b>${esc(f.title)}</b>${f.before != null || f.after != null ? `<div class="t-sub">${esc(f.before ?? "yok")} → ${esc(f.after ?? "yok")}</div>` : ""}${f.suggestion ? `<div class="t-sub">Bakılacak yer: <code class="mono">${esc(f.suggestion)}</code></div>` : ""}</div>`).join("")}
    ${(h.diagnosis || []).map((x) => `<div class="step"><b>Olası neden (${esc(x.unit)})</b><div class="t-sub">${esc(x.causes[0])}</div></div>`).join("")}
    ${info.length ? `<div class="t-sub">${info.map((f) => esc(f.title) + (f.existing ? " (yamadan önce de vardı)" : "")).join(" · ")}</div>` : ""}${!h.error && !h.findings.length && h.verdict ? `<span class="t-sub">Bulgu yok</span>` : ""}`;
}
const FIX = { fixed: ["Giderildi", "green"], reboot_needed: ["Yeniden başlatma bekliyor", "gold"], not_fixed: ["Giderilmedi", "red"], not_installed: ["Paket kurulu değil", ""], unknown: ["Doğrulanamadı", "gold"] };
const AREA = { package: "Paketler", system: "Sistem", service: "Servisler", startup: "Açılışta başlayanlar", port: "Portlar", mount: "Bağlı diskler", network: "Ağ", user: "Kullanıcılar", file: "/etc dosyaları" };
const CHANGE = { added: ["Eklendi", "blue"], removed: ["Kalktı", "red"], changed: ["Değişti", "gold"], updated: ["Güncellendi", "green"], downgraded: ["Eski sürüme döndü", "red"] };
const cmpLink = (run, h) => `#/karsilastir/${enc(run + "|" + h.id)}`;
function diagnosisCard(d) {
  if (!d.diagnosis.length && !d.diagnosisError) return "";
  return `<section class="card"><div class="card-head"><h3>Problem analizi</h3></div>${d.diagnosisError ? `<div class="alert warn">Servis incelenemedi: ${esc(d.diagnosisError)}</div>` : ""}${d.diagnosis.map((x) => `<div class="step"><b>${esc(x.unit)}</b> <span class="label red">${esc(x.result || x.state || "çalışmıyor")}${x.exitCode && x.exitCode !== "0" ? `, kod ${esc(x.exitCode)}` : ""}</span>
    <h4 class="sub-h">Olası neden</h4><ol>${x.causes.map((c) => `<li>${esc(c)}</li>`).join("")}</ol>
    ${x.log.length ? `<h4 class="sub-h">Son günlük satırları</h4><pre class="code-block">${esc(x.log.join("\n"))}</pre>` : `<p class="t-sub">Günlük okunamadı veya boş.</p>`}
    ${x.rollback ? `<h4 class="sub-h">Eski sürüme dönmek için</h4>${cmds([x.rollback])}<p class="t-sub">Trinity bu komutu çalıştırmaz. Eski sürüm Satellite'ta duruyorsa çalışır.</p>` : ""}</div>`).join("")}</section>`;
}
async function pagePackages(run) {
  const d = await api(`/v1/runs/${enc(run)}/packages`);
  const draw = () => {
    const q = $("#q").value.trim().toLowerCase(), k = $("#k").value;
    const rows = d.items.filter((p) => (!k || (k === "security" ? p.security : p.change === k)) && (!q || `${p.name} ${p.hosts.join(" ")}`.toLowerCase().includes(q)));
    $("#list").innerHTML = rows.length ? table(["Paket", "Eski sürüm", "Yeni sürüm", "", "Sunucular"], rows.slice(0, 1000).map((p) => `<tr><td class="mono sm">${esc(p.name)}${p.security ? ` <span class="label blue">Zafiyet yaması</span>` : ""}</td><td class="mono sm">${esc(p.before ?? "—")}</td><td class="mono sm">${esc(p.after ?? "—")}</td><td>${pill(CHANGE, p.change)}</td><td class="sm">${p.hosts.length > 3 ? `<span title="${esc(p.hosts.join(", "))}">${p.hosts.length} sunucu</span>` : esc(p.hosts.join(", "))}</td></tr>`)) + (rows.length > 1000 ? `<p class="t-sub">İlk 1000 kayıt; tamamı API'de.</p>` : "") : `<p class="muted">Değişen paket yok.</p>`;
  };
  return { html: `<div class="crumbs"><a href="#/kontroller">Kontroller</a> / Yama işi ${esc(run)}</div>` + head("Değişen paketler", `Upgrade ile değişen bütün paketler, eski ve yeni sürümüyle.${d.notCompared.length ? ` ${d.notCompared.length} sunucunun yama sonrası snapshot'ı henüz yok.` : ""}`) + `
    <div class="filters"><input class="input" id="q" type="search" placeholder="Paket veya sunucu" aria-label="Ara" /><select class="input" id="k" aria-label="Tür"><option value="">Tüm değişiklikler</option><option value="security">Zafiyet yamaları</option>${["updated", "added", "removed", "downgraded"].map((k) => `<option value="${k}">${CHANGE[k][0]}</option>`).join("")}</select></div><div class="card" id="list"></div>`,
    ready: () => { $("#q").oninput = draw; $("#k").onchange = draw; draw(); } };
}
async function pageCompare(arg) {
  const [run, id] = [arg.slice(0, arg.lastIndexOf("|")), arg.slice(arg.lastIndexOf("|") + 1)];
  const d = await api(`/v1/runs/${enc(run)}/hosts/${enc(id)}`), after = !!d.afterAt;
  const groups = Object.keys(AREA).map((a) => [a, d.changes.filter((c) => c.area === a)]).filter(([, r]) => r.length);
  return `<div class="crumbs"><a href="#/kontroller">Kontroller</a> / Yama işi ${esc(run)}</div>` + head(d.host, after ? `Öncesi ${esc(fmtTime(d.beforeAt))}, sonrası ${esc(fmtTime(d.afterAt))}` : `Öncesi ${esc(fmtTime(d.beforeAt))}. Yama sonrası snapshot henüz alınmadı.`, d.verdict ? pill(VERDICT, d.verdict) : "") + diagnosisCard(d) + `
    <section class="card"><div class="card-head"><h3>${after ? "Zafiyetler giderildi mi?" : "Giderilecek zafiyetler"}</h3></div>${d.fixes.length ? table(["Errata", "Paket", "Öncesi", after ? "Şimdi" : "Kurulu", "Gereken", "Sonuç"], d.fixes.map((f) => `<tr><td><button class="btn link" data-errata="${esc(f.errata)}">${esc(f.errata)}</button><div>${f.cves.slice(0, 4).map(cveLink).join("<br>")}</div></td><td class="mono sm">${f.packages.slice(0, 6).map((p) => esc(p.name)).join("<br>") || "—"}</td><td class="mono sm">${f.packages.slice(0, 6).map((p) => esc(p.before || "—")).join("<br>")}</td><td class="mono sm">${f.packages.slice(0, 6).map((p) => esc(p.installed)).join("<br>")}</td><td class="mono sm">${f.packages.slice(0, 6).map((p) => esc(p.required)).join("<br>")}</td><td>${after || f.status !== "not_fixed" ? pill(FIX, f.status) : `<span class="label gold">Açık</span>`}${f.reason ? `<div class="t-sub">${esc(f.reason)}</div>` : ""}</td></tr>`)) : `<p class="muted">Bu sunucuda hedeflenen güvenlik güncellemesi yok.</p>`}</section>
    ${d.findings.length || d.error ? `<section class="card"><div class="card-head"><h3>Bulgular</h3></div>${hostFindings({ ...d, diagnosis: [] })}</section>` : ""}
    <div class="two"><section class="card"><div class="card-head"><h3>Neler değişti${after ? ` (${d.changes.length})` : ""}</h3></div>${groups.length ? groups.map(([a, r]) => `<h4 class="sub-h">${AREA[a]} (${r.length})</h4>${table(["", "Öncesi", "Sonrası", ""], r.slice(0, 1000).map((c) => `<tr><td class="mono sm">${esc(c.item)}</td><td class="mono sm">${esc(c.before ?? "—")}</td><td class="mono sm">${esc(c.after ?? "—")}</td><td>${pill(CHANGE, c.change)}</td></tr>`))}${r.length > 1000 ? `<p class="t-sub">İlk 1000 kayıt; tamamı API'de.</p>` : ""}`).join("") : `<p class="muted">${after ? "Hiçbir şey değişmemiş." : "Yama sonrası snapshot alınınca farklar burada görünür."}</p>`}</section>
    <section class="card"><div class="card-head"><h3>Sağlık</h3></div>${table(["", "Öncesi", "Sonrası"], d.metrics.map((m) => `<tr><td>${esc(m.name)}</td><td class="sm">${esc(m.before ?? "—")}</td><td class="sm">${after ? (m.before !== m.after ? `<b>${esc(m.after ?? "—")}</b>` : esc(m.after ?? "—")) : "—"}</td></tr>`))}</section></div>`;
}
async function pageChecks() {
  const [{ items }, hosts] = await Promise.all([api("/v1/checks?perPage=60"), api("/hosts")]), no = routeNo;
  const waves = [...new Set(hosts.items.map((h) => h.wave))].sort(), runs = [...new Set(items.filter((c) => c.phase === "before").map((c) => c.runId))].slice(0, 10);
  const gates = Object.fromEntries(await Promise.all(runs.map(async (r) => [r, await api("/v1/gates/" + enc(r))])));
  if (items.some((c) => c.status === "running")) setTimeout(() => { if (no === routeNo && location.hash.startsWith("#/kontroller")) route(true); }, 1500);
  const block = (c, open) => `<details class="act" ${open ? "open" : ""}><summary><div class="grow"><span class="t-name">${PHASE[c.phase]}</span><div class="t-sub">${esc(fmtTime(c.startedAt))} · ${esc(c.by)} · ${c.hosts.length} sunucu</div></div><div class="side">${c.status === "running" ? pill(VERDICT, "running") : ["critical", "unreachable", "unknown", "warning", "ok"].map((v) => [v, c.hosts.filter((h) => h.verdict === v).length]).filter(([, n]) => n).map(([v, n]) => `<span class="label ${VERDICT[v][1]}">${n} ${VERDICT[v][0].toLocaleLowerCase("tr")}</span>`).join("")}</div></summary>
    <div class="act-body">${table(["Sunucu", "Durum", "Bulgular"], [...c.hosts].sort((a, b) => ["critical", "unreachable", "unknown", "warning", "ok", null].indexOf(a.verdict) - ["critical", "unreachable", "unknown", "warning", "ok", null].indexOf(b.verdict)).map((h) => `<tr><td>${esc(h.name)}<div class="t-sub">${esc(h.wave)}</div>${c.runId && h.verdict && !h.error ? `<a class="sm" href="${cmpLink(c.runId, h)}">${c.phase === "after" ? "Öncesi / sonrası" : "Snapshot"}</a>` : ""}</td><td>${pill(VERDICT, h.verdict || "running")}${c.phase === "after" && (h.fixes || []).length ? `<div class="t-sub">${h.fixes.filter((f) => f.status === "fixed").length} / ${h.fixes.length} errata giderildi</div>` : ""}</td><td class="sm">${hostFindings(h)}</td></tr>`))}</div></details>`;
  const html = head("Kontroller", "Sunuculara yalnızca okumak için bağlanılır. Yama öncesi ve sonrası snapshot alınır, ikisi karşılaştırılır ve zafiyetin giderildiği paket sürümünden doğrulanır.") + `
    ${me.sshReady ? "" : `<div class="alert warn">Sunucu bağlantısı tanımlı değil. Ayarlar ekranından SSH kullanıcısı ve anahtar dosyasını girin.</div>`}
    ${me.isAdmin && me.sshReady && waves.length ? `<div class="filters"><select class="input" id="cw" aria-label="Dalga">${waves.map((w) => `<option>${esc(w)}</option>`).join("")}</select><button class="btn primary" data-check="before">Yama öncesi ölç</button><button class="btn" data-check="now">Anlık kontrol</button></div>` : ""}
    ${runs.map((r, i) => { const g = gates[r]; return `<section class="card"><div class="card-head"><h3>Yama işi ${esc(r)}</h3>${pill(GATE, g.decision)}</div><p>${esc(g.reason)}</p>
      ${g.problems.length ? `<ul>${g.problems.map((p) => `<li><b>${esc(p.name)}</b>: ${esc(p.reasons.join(", "))}</li>`).join("")}</ul>` : ""}
      ${g.notReady.length ? `<p class="t-sub">Yamaya hazır değil: ${g.notReady.map((p) => `${esc(p.name)} (${esc(p.reasons.join(", "))})`).join("; ")}</p>` : ""}
      ${items.filter((c) => c.runId === r).map((c, k) => block(c, i === 0 && k === 0)).join("")}
      ${me.isAdmin && me.sshReady ? `<div class="toolbar"><button class="btn" data-check="after" data-run="${esc(r)}">Yama sonrası karşılaştır</button>${items.some((c) => c.runId === r && c.phase === "after") ? `<a class="btn" href="#/paketler/${enc(r)}">Değişen paketler</a>` : ""}</div>` : ""}</section>`; }).join("")}
    ${items.filter((c) => !runs.includes(c.runId)).map((c, i) => block(c, !runs.length && !i)).join("")}
    ${items.length ? "" : empty("Henüz kontrol yok", "Bir dalga seçip yama öncesi ölçümü başlatın ya da orkestrasyondan API ile çağırın.")}`;
  return { html, ready: () => $$("[data-check]").forEach((b) => (b.onclick = async () => {
    b.disabled = true;
    const phase = b.dataset.check;
    try { await api("/v1/checks", phase === "after" ? { phase, runId: b.dataset.run } : { phase, wave: $("#cw").value }); route(true); } catch (e) { toast(e.message, true); b.disabled = false; }
  })) };
}
async function checkHost(b) {
  try { await api("/v1/checks", { phase: "now", hosts: [b.dataset.hostcheck] }); location.hash = "#/kontroller"; } catch (e) { toast(e.message, true); }
}

/* ---- Yama talepleri ---- */
const REQ = { waiting: ["Pencere bekleniyor", "gold"], scheduled: ["Pencere bildirildi", "blue"], declined: ["Reddedildi", "red"], done: ["Kapandı", "green"], missed: ["Pencere geçti, açık duruyor", "red"], removed: ["Sunucu kaldırılmış", ""], closed: ["Kapandı", "green"] };
const SENT = { delivered: "Orkestrasyona iletildi", retrying: "Gönderiliyor", failed: "Orkestrasyona ulaşmadı" };
async function pageRequests() {
  const { items } = await api("/v1/patch-requests?perPage=50");
  const span = (w) => (w ? `${esc(fmtTime(w.start))}<br>${esc(fmtTime(w.end))}` : "—");
  return { html: head("Yama talepleri", "Trinity orkestrasyona hangi açığın hangi sunucularda kapatılması gerektiğini bildirir. Bakım penceresini orkestrasyon belirler.", me.isAdmin ? `<button class="btn" data-newreq>Yeni yamaları talep et</button>` : "") + (items.map((r, i) => `<details class="act" ${i ? "" : "open"}><summary><div class="grow"><span class="t-name">${r.vulnerabilities.length} CVE, ${r.hosts.length} sunucu</span><div class="t-sub">${esc(fmtTime(r.createdAt))} · ${esc(r.id)} · ${r.delivery ? SENT[r.delivery.status] : "Orkestrasyon adresi tanımlı değil; API'den okunabilir"}${r.delivery && r.delivery.error ? ` (${esc(r.delivery.error)})` : ""}</div></div><div class="side">${tier(+r.priority[1])}${pill(REQ, r.status)}</div></summary>
    <div class="act-body">${r.answerError ? `<div class="alert warn">Orkestrasyonun yanıtı işlenemedi: ${esc(r.answerError)}</div>` : ""}
      ${table(["Zafiyet", "Öncelik", "Neden", "Sunucular"], r.vulnerabilities.map((v) => `<tr><td>${cveLink(v.cve)}</td><td>${tier(+v.priority[1])}</td><td class="sm">${esc(v.reasons[0])}</td><td class="sm">${esc(v.hosts.slice(0, 5).join(", "))}${v.hosts.length > 5 ? ` ve ${v.hosts.length - 5} sunucu daha` : ""}</td></tr>`))}
      ${table(["Sunucu", "Yamalar", "Bakım penceresi", "Durum"], r.hosts.map((h) => `<tr><td>${esc(h.name)}<div class="t-sub">${esc(h.wave)}</div></td><td class="sm">${esc(h.errata.join(", "))}${h.rebootSuggested ? `<div class="t-sub">Yeniden başlatma gerekir</div>` : ""}</td><td class="sm">${span(h.window)}</td><td>${pill(REQ, h.status)}${h.reason ? `<div class="t-sub">${esc(h.reason)}</div>` : ""}</td></tr>`))}
      ${me.isAdmin && r.delivery && r.status !== "closed" ? `<div class="toolbar"><button class="btn" data-resend="${esc(r.id)}">Yeniden gönder</button></div>` : ""}</div></details>`).join("") || empty("Henüz talep yok", "Tarama bitince, yaması hazır olan açıklar için kendiliğinden oluşur.")),
    ready: () => {
      const act = (b, path) => (b.onclick = async () => { b.disabled = true; try { await api(path, {}); toast("Talep gönderildi"); route(true); } catch (e) { toast(e.message, true); b.disabled = false; } });
      $$("[data-newreq]").forEach((b) => act(b, "/v1/patch-requests"));
      $$("[data-resend]").forEach((b) => act(b, `/v1/patch-requests/${enc(b.dataset.resend)}/send`));
    } };
}

/* ---- API ---- */
const VERIFY = { pending: ["Tarama bekliyor", "gold"], verified: ["Doğrulandı", "green"], still_open: ["Hâlâ açık", "red"] };
async function pageApi() {
  const [spec, res] = await Promise.all([api("/v1/openapi.json"), api("/v1/results?perPage=20")]);
  const ops = Object.entries(spec.paths).flatMap(([p, o]) => Object.entries(o).map(([m, x]) => ({ ...x, m: m.toUpperCase(), p })));
  const row = (o) => `<tr><td><span class="label ${o.m === "GET" ? "blue" : "gold"}">${o.m}</span></td><td><code class="mono">/api/v1${esc(o.p)}</code><div class="t-sub">${esc(o.summary)}</div>${o.parameters.filter((x) => x.in === "query" && !["page", "perPage"].includes(x.name)).map((x) => `<div class="t-sub"><b>${esc(x.name)}</b>: ${esc(x.description)}</div>`).join("")}</td>
    <td>${o["x-example"] ? `<button class="btn sm" data-try="${esc(o["x-example"])}">Yanıtı gör</button>` : `<span class="t-sub">${o["x-scope"] === "operate" ? "İşlem yetkisi ister" : ""}</span>`}</td></tr>`;
  return { html: head("API", "Orkestrasyonun bağlandığı uçlar. Anahtarı Ayarlar ekranından üretin.", `<a class="btn sm" href="/api/v1/openapi.json" target="_blank" rel="noopener">OpenAPI tanımı</a>`) + `
    <section class="card"><div class="card-head"><h3>Zero touch akışı</h3></div><ol><li><code>POST /scans</code> Satellite'tan güncel zafiyetleri çeker.</li><li>Trinity orkestrasyona <code>patch.requested</code> isteği gönderir: hangi açık var, hangi sunuculara yama geçilmeli.</li><li>Orkestrasyon bakım penceresini isteğin yanıtında veya <code>POST /patch-requests/{id}/windows</code> ile bildirir.</li><li><code>GET /plan</code> hangi sunucuya, hangi sırayla, hangi yamanın geçileceğini ve penceresini verir.</li><li><code>POST /checks</code> <code>phase: before</code> sunucuların yamaya hazır olup olmadığını ölçer.</li><li>Yamayı geçen uygulama ilk dalgayı uygular ve <code>POST /results</code> ile bildirir.</li><li><code>POST /checks</code> <code>phase: after</code> aynı <code>runId</code> ile yeni snapshot alır, öncesiyle karşılaştırır ve zafiyetin giderildiğini doğrular.</li><li><code>GET /runs/{runId}/hosts/{host}</code> öncesi ve sonrası tüm farkları verir.</li><li><code>GET /gates/{runId}</code> sonraki dalga için devam veya dur der.</li><li>Sonraki tarama açığın kapandığını doğrular; kapanmadıysa plana geri koyar.</li></ol></section>
    <section class="card"><div class="card-head"><h3>Uçlar (${ops.length})</h3></div>${table(["Yöntem", "Adres", ""], ops.map(row))}</section>
    ${res.items.length ? `<section class="card"><div class="card-head"><h3>Son bildirilen sonuçlar</h3></div>${table(["Sunucu", "Errata", "Sonuç", "Doğrulama", "Tarih"], res.items.map((r) => `<tr><td>${esc(r.host)}<div class="t-sub">${esc(r.runId)}</div></td><td class="sm">${esc(r.errata.join(", "))}</td><td>${r.status === "success" ? "Başarılı" : `<span class="status-err">Başarısız</span>`}${r.message ? `<div class="t-sub">${esc(r.message)}</div>` : ""}</td><td>${r.verification ? `<span class="label ${VERIFY[r.verification][1]}">${VERIFY[r.verification][0]}</span>` : "—"}</td><td>${esc(fmtTime(r.at))}</td></tr>`))}</section>` : ""}`,
    ready: () => $$("[data-try]").forEach((b) => (b.onclick = async () => {
      modal("GET /api/v1" + b.dataset.try, `<div class="loading"><div class="spinner"></div></div>`);
      const show = (x) => ($("#modalBody").innerHTML = `<pre class="code-block">${esc(x)}</pre>`);
      try { show(JSON.stringify(await api("/v1" + b.dataset.try), null, 2)); } catch (e) { show(e.message); }
    })) };
}

/* ---- Ayarlar ---- */
const SCOPE = { read: "Okuma", operate: "Okuma ve işlem" };
async function pageSettings() {
  if (!me.isAdmin) return head("Ayarlar") + empty("Yetki gerekiyor", "Ayarları yalnızca yöneticiler görebilir.");
  const s = await api("/settings"), sat = s.satellite, p = s.policy, ssh = s.ssh;
  const src = (n, x) => `<dt>${n}</dt><dd>${x.ok ? `<span class="status-ok">Güncel</span>, ${esc(fmtTime(x.at))}` : `<span class="status-warn">Yok</span>`}${x.error ? ` <span class="status-err">${esc(x.error)}</span>` : ""}</dd>`;
  const html = head("Ayarlar") + `
  <div class="grid-2"><div>
  <form class="card form" id="fSat"><div class="card-head"><h3>Satellite</h3><span class="label ${sat.configured ? "green" : "gold"}">${sat.demo ? "Örnek veri" : sat.configured ? "Tanımlı" : "Tanımlı değil"}</span></div>
    <label>Adres<input class="input" name="url" value="${esc(sat.url)}" placeholder="https://satellite.kurum.local" /></label>
    <label>Kullanıcı<input class="input" name="user" value="${esc(sat.user)}" autocomplete="off" /><small>Salt okunur (Viewer) kullanıcı yeterli.</small></label>
    <label>Parola veya Personal Access Token<input class="input" type="password" name="password" value="${esc(sat.password)}" autocomplete="new-password" /></label>
    <div class="field-row"><label>Organizasyon<input class="input" name="organization" value="${esc(sat.organization)}" placeholder="Boşsa tümü" /></label><label>Bilgi kaç günde eskir<input class="input" type="number" min="1" max="30" name="staleDays" value="${sat.staleDays}" /></label></div>
    <label class="check"><input type="checkbox" name="insecureTls" ${sat.insecureTls ? "checked" : ""} />TLS sertifikasını doğrulama (önerilmez)</label>
    <div class="toolbar"><button class="btn primary">Kaydet</button><button class="btn" type="button" data-test="satellite">Kayıtlı bağlantıyı test et</button></div></form>
  <form class="card form" id="fSsh"><div class="card-head"><h3>Sunucu bağlantısı</h3><span class="label ${ssh.configured ? "green" : "gold"}">${ssh.demo ? "Örnek veri" : ssh.configured ? "Tanımlı" : "Tanımlı değil"}</span></div>
    <p class="t-sub">Anomali kontrolü için. Yalnızca okur, sunucuda değişiklik yapmaz.</p>
    <div class="field-row"><label>SSH kullanıcısı<input class="input" name="user" value="${esc(ssh.user)}" autocomplete="off" placeholder="trinity" /></label><label>Port<input class="input" type="number" min="1" max="65535" name="port" value="${ssh.port}" /></label></div>
    <label>Özel anahtar dosyası<input class="input mono" name="keyFile" value="${esc(ssh.keyFile)}" /><small>${ssh.keyFound ? "Dosya bulundu." : "Dosya bu makinede yok."} Yetkisiz bir kullanıcı yeterli; günlükler için systemd-journal grubuna ekleyin.</small></label>
    <label>Aynı anda kaç sunucu<input class="input" type="number" min="1" max="50" name="parallel" value="${ssh.parallel}" /></label>
    <label class="check"><input type="checkbox" name="acceptNew" ${ssh.acceptNew ? "checked" : ""} />İlk bağlantıda sunucunun SSH anahtarını kabul et</label>
    <label class="check"><input type="checkbox" name="sudo" ${ssh.sudo ? "checked" : ""} />sudo ile oku (parolasız sudo gerekir)</label>
    <h4 class="sub-h">Kontrol kuralları</h4>
    <label>Zorunlu servisler<textarea class="input mono" rows="2" name="required" placeholder="web* = httpd, nginx">${esc(p.checks.requiredServices.map((r) => `${r.match} = ${r.services.join(", ")}`).join("\n"))}</textarea><small>Bu sunucularda çalışmıyorsa sorun sayılır.</small></label>
    <label>Yok sayılacak bulgular<textarea class="input mono" rows="2" name="ignore" placeholder="port_opened:9100">${esc(p.checks.ignore.join(", "))}</textarea><small>Bulgu kodu ve konusu, * kullanılabilir.</small></label>
    <label>Periyodik izleme (saat)<input class="input" type="number" min="0" max="168" name="watchHours" value="${p.checks.watchHours}" /><small>0 kapalı. Yama dışındaki beklenmedik değişiklikleri yakalar.</small></label>
    <div class="toolbar"><button class="btn primary">Kaydet</button></div></form>
  <form class="card form" id="fHook"><div class="card-head"><h3>Orkestrasyon</h3><span class="label ${s.webhook.url ? "green" : ""}">${s.webhook.url ? "Açık" : "Kapalı"}</span></div>
    <p class="t-sub">Yama talepleri, tarama ve kontrol sonuçları bu adrese gönderilir. Bakım penceresini orkestrasyon bildirir.</p>
    <label>Orkestrasyon adresi<input class="input" name="url" value="${esc(s.webhook.url)}" placeholder="https://orkestrasyon.kurum.local/hooks/trinity" /></label>
    <label>Authorization başlığı<input class="input" type="password" name="authorization" value="${esc(s.webhook.authorization)}" autocomplete="new-password" placeholder="Bearer …" /><small>Orkestrasyon kimlik istiyorsa. İstemiyorsa boş bırakın.</small></label>
    <label>Taramadan sonra talep et<select class="input" name="requestPriority">${[["P4", "Bütün öncelikler"], ["P3", "Acil, Yüksek ve Planlı"], ["P2", "Acil ve Yüksek"], ["P1", "Yalnızca Acil"], ["off", "Kendiliğinden talep etme"]].map(([k, v]) => `<option value="${k}" ${s.webhook.requestPriority === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
    <label>İmza anahtarı<input class="input" type="password" name="secret" value="${esc(s.webhook.secret)}" autocomplete="new-password" /><small>Boş bırakırsanız üretilir ve bir kez gösterilir.</small></label>
    <label class="check"><input type="checkbox" name="insecureTls" ${s.webhook.insecureTls ? "checked" : ""} />TLS sertifikasını doğrulama (önerilmez)</label>
    ${s.webhook.last ? `<p class="t-sub">Son bildirim ${esc(fmtTime(s.webhook.last.at))}: ${{ delivered: "ulaştı", retrying: "yeniden deneniyor", failed: "ulaşmadı" }[s.webhook.last.status]}${s.webhook.last.error ? ` (${esc(s.webhook.last.error)})` : ""}</p>` : ""}
    <div class="toolbar"><button class="btn primary">Kaydet</button>${s.webhook.url ? `<button class="btn" type="button" data-test="webhook">Deneme gönder</button>` : ""}</div></form>
  <section class="card form"><div class="card-head"><h3>API anahtarları</h3><a href="#/api">API listesi</a></div>
    <p class="t-sub">Orkestrasyon bu anahtarla bağlanır. Anahtar yalnızca üretildiğinde bir kez gösterilir.</p>
    ${s.apiKeys.length ? table(["Ad", "Yetki", "Son kullanım", ""], s.apiKeys.map((k) => `<tr><td>${esc(k.name)}</td><td>${SCOPE[k.scope]}</td><td>${k.lastUsedAt ? esc(fmtTime(k.lastUsedAt)) : "Kullanılmadı"}</td><td><button class="btn sm" type="button" data-revoke="${k.id}" data-name="${esc(k.name)}">İptal et</button></td></tr>`)) : ""}
    <form id="fKey" class="form"><div class="field-row"><label>Ad<input class="input" name="name" required maxlength="60" placeholder="orkestrasyon" /></label>
      <label>Yetki<select class="input" name="scope">${Object.entries(SCOPE).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></label></div>
    <div class="toolbar"><button class="btn primary">Anahtar üret</button></div></form></section>
  </div><form class="card form" id="fPol"><div class="card-head"><h3>Patch politikası</h3></div>
    <label>Genişletilmiş destek aboneliği<select class="input" name="extendedSupport">${[["none", "Yok (yalnızca en güncel minor yama alır)"], ["eus", "EUS (uygun minor'lar 24 ay)"], ["elcp", "ELCP (çift minor'lar 6 yıl)"]].map(([k, v]) => `<option value="${k}" ${p.extendedSupport === k ? "selected" : ""}>${v}</option>`).join("")}</select><small>Minor upgrade kararını doğrudan etkiler. Red Hat aboneliğinize göre seçin.</small></label>
    <h4 class="sub-h">Kapatma süresi (gün)</h4><div class="field-row">${[["kev", "Sahada istismar"], ["Critical", "Critical"], ["Important", "Important"], ["Moderate", "Moderate"], ["Low", "Low"]].map(([k, v]) => `<label>${v}<input class="input" type="number" min="1" max="730" name="sla_${k}" value="${p.sla[k]}" /></label>`).join("")}</div>
    <label>Yama dalgaları<textarea class="input mono" rows="4" name="waves">${esc(p.waves.map((w) => `${w.name} = ${w.match.join(", ")}`).join("\n"))}</textarea><small>Yama sırası yukarıdan aşağıdır. Satellite lifecycle ortamının adında geçen sözcüğe göre eşleşir; son dalga * olmalı.</small></label>
    <label>Kritik sunucular<textarea class="input mono" rows="2" name="criticalHosts">${esc(p.criticalHosts.join(", "))}</textarea><small>İnternete açık veya iş açısından kritik olanlar, ad kalıbıyla: web*, *dmz*</small></label>
    <label>Yeni minor sürümler<textarea class="input mono" rows="2" name="extraReleases" placeholder="9.10=2027-05-18">${esc(Object.entries(p.extraReleases).map(([k, v]) => `${k}=${v}`).join("\n"))}</textarea><small>RHEL 8.4 - 8.10, 9.0 - 9.9 ve 10.0 - 10.3 tanımlı. Yenisi çıkınca sürüm=tarih olarak ekleyin.</small></label>
    <div class="field-row"><label>Günlük tarama saati<input class="input" type="time" name="time" value="${esc(p.schedule.time)}" /></label></div>
    <label class="check"><input type="checkbox" name="scheduled" ${p.schedule.enabled ? "checked" : ""} />Her gün otomatik tara</label>
    <h4 class="sub-h">Dış kaynaklar</h4>
    <label class="check"><input type="checkbox" name="feeds" ${p.intel.feeds ? "checked" : ""} />CISA KEV ve EPSS listelerini indir</label>
    <label class="check"><input type="checkbox" name="redhat" ${p.intel.redhat ? "checked" : ""} />CVE ayrıntısını Red Hat'ten al (yalnızca CVE numarası gönderilir)</label>
    <label>İnternet proxy'si<input class="input" name="proxy" value="${esc(p.intel.proxy)}" placeholder="http://proxy.kurum.local:8080" /></label>
    <dl class="kv">${src("CISA KEV", s.intel.kev)}${src("EPSS", s.intel.epss)}</dl>
    <div class="toolbar"><button class="btn primary">Kaydet</button><button class="btn" type="button" data-test="intel">Kaynakları şimdi yenile</button></div>
    <small class="muted">Politika değişiklikleri bir sonraki taramada uygulanır.</small></form></div>`;
  const save = (id, path, build) => { $(id).onsubmit = async (e) => { e.preventDefault(); try { await api("/settings/" + path, build(e.target.elements)); toast("Kaydedildi"); route(); } catch (err) { toast(err.message, true); } }; };
  return { html, ready: () => {
    save("#fSat", "satellite", (f) => ({ url: f.url.value, user: f.user.value, password: f.password.value, organization: f.organization.value, staleDays: f.staleDays.value, insecureTls: f.insecureTls.checked }));
    $("#fSsh").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target.elements;
      try {
        await api("/settings/policy", { checks: { requiredServices: f.required.value.split("\n").filter((l) => l.trim()).map((l) => ({ match: l.split("=")[0].trim(), services: l.split("=")[1] || "" })), ignore: f.ignore.value, watchHours: f.watchHours.value } });
        await api("/settings/ssh", { user: f.user.value, port: f.port.value, keyFile: f.keyFile.value, parallel: f.parallel.value, acceptNew: f.acceptNew.checked, sudo: f.sudo.checked });
        me = await api("/me"); toast("Kaydedildi"); route();
      } catch (err) { toast(err.message, true); }
    };
    $("#fHook").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target.elements;
      try {
        const r = await api("/settings/webhook", { url: f.url.value, secret: f.secret.value, authorization: f.authorization.value, requestPriority: f.requestPriority.value, insecureTls: f.insecureTls.checked });
        toast("Kaydedildi"); await route();
        if (r.newSecret) modal("İmza anahtarı", `<p>Şimdi kopyalayıp orkestrasyona girin; bir daha gösterilmez.</p>${cmds([r.newSecret])}`);
      } catch (err) { toast(err.message, true); }
    };
    $("#fKey").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api("/settings/api-keys", Object.fromEntries(new FormData(e.target)));
        await route();
        modal("API anahtarı", `<p>Şimdi kopyalayın; bir daha gösterilmez.</p>${cmds([r.key])}<p class="t-sub">İsteklerde şu başlıkla gönderilir: Authorization: Bearer …</p>`);
      } catch (err) { toast(err.message, true); }
    };
    $$("[data-revoke]").forEach((b) => (b.onclick = async () => {
      if (!confirm(`"${b.dataset.name}" anahtarı iptal edilsin mi? Bu anahtarı kullanan sistem erişimini hemen kaybeder.`)) return;
      try { await api("/settings/api-keys/" + b.dataset.revoke, {}, "DELETE"); toast("Anahtar iptal edildi"); route(); } catch (err) { toast(err.message, true); }
    }));
    save("#fPol", "policy", (f) => ({ extendedSupport: f.extendedSupport.value, sla: Object.fromEntries(Object.keys(p.sla).map((k) => [k, f["sla_" + k].value])),
      waves: f.waves.value.split("\n").filter((l) => l.includes("=")).map((l) => ({ name: l.slice(0, l.lastIndexOf("=")).trim(), match: l.slice(l.lastIndexOf("=") + 1).split(",") })),
      criticalHosts: f.criticalHosts.value, extraReleases: Object.fromEntries(f.extraReleases.value.split("\n").filter((l) => l.trim()).map((l) => l.split("=").map((x) => x.trim()))),
      schedule: { enabled: f.scheduled.checked, time: f.time.value }, intel: { feeds: f.feeds.checked, redhat: f.redhat.checked, proxy: f.proxy.value } }));
    $$("[data-test]").forEach((b) => (b.onclick = async () => {
      b.disabled = true;
      try {
        const r = await api(`/settings/${b.dataset.test}/test`, {});
        if (r.ok === false) toast(r.error, true);
        else if (b.dataset.test === "satellite") toast(`Bağlandı: Satellite ${r.version}, ${r.hosts} sunucu`);
        else if (b.dataset.test === "webhook") toast("Deneme bildirimi ulaştı");
        else if (b.dataset.test === "intel") { const bad = [r.kev, r.epss].find((x) => x.error); toast(bad ? bad.error : "Kaynaklar güncel", !!bad); if (!bad) route(); }
      } catch (e) { toast(e.message, true); }
      b.disabled = false;
    }));
  } };
}

async function showErrata(id) {
  modal(id, `<div class="loading"><div class="spinner"></div></div>`);
  try {
    const e = await api("/errata/" + enc(id));
    $("#modalBody").innerHTML = `<p><b>${esc(e.title || "")}</b></p><dl class="kv"><dt>Önem</dt><dd>${esc(e.severity || "—")}</dd><dt>Yayın</dt><dd>${esc(fmtDate(e.issued))}</dd><dt>Yeniden başlatma</dt><dd>${e.reboot ? "Öneriliyor" : "Belirtilmemiş"}</dd><dt>CVE</dt><dd>${e.cves.map(cveLink).join(", ") || "—"}</dd></dl>
      ${e.description ? `<h4 class="sub-h">Açıklama</h4><p class="prose">${esc(e.description)}</p>` : ""}${e.solution ? `<h4 class="sub-h">Çözüm</h4><p class="prose">${esc(e.solution)}</p>` : ""}
      ${e.packages.length ? `<h4 class="sub-h">Paketler (${e.packages.length})</h4><pre class="code-block">${esc(e.packages.join("\n"))}</pre>` : ""}<p><a href="${esc(e.link)}" target="_blank" rel="noopener">Red Hat sayfası</a></p>`;
  } catch (err) { $("#modalBody").innerHTML = `<div class="alert danger">${esc(err.message)}</div>`; }
}

/* ---- yönlendirme, tarama, giriş ---- */
const PAGES = { "": [pageHome], aksiyonlar: [pageActions, pageActions], cve: [pageCves, pageCve], sunucular: [pageHosts, pageHost], talepler: [pageRequests], kontroller: [pageChecks], karsilastir: [pageChecks, pageCompare], paketler: [pageChecks, pagePackages], api: [pageApi], ayarlar: [pageSettings] };
async function route(keep) {
  const [name = "", arg] = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent), no = ++routeNo;
  const [list, one] = PAGES[name] || PAGES[""];
  $$("#sidebar a").forEach((a) => { const on = a.dataset.route === (["karsilastir", "paketler"].includes(name) ? "kontroller" : PAGES[name] ? name : ""); a.classList.toggle("active", on); on ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"); });
  $("#sidebar").classList.remove("open"); closeModal();
  const wait = setTimeout(() => { if (no === routeNo) view.innerHTML = `<div class="loading"><div class="spinner"></div>Yükleniyor</div>`; }, 250);
  try {
    const r = await (arg && one ? one(arg) : list());
    clearTimeout(wait);
    if (no !== routeNo) return;
    view.innerHTML = r.html ?? r;
    if (keep !== true) window.scrollTo(0, 0);
    r.ready?.();
  } catch (e) {
    clearTimeout(wait);
    if (no === routeNo && e.status !== 401) view.innerHTML = `<div class="alert danger">${esc(e.message)}</div>`;
  }
}

async function badge() {
  const o = await api("/overview").catch(() => null);
  if (!o) return;
  const n = o.actions?.open || 0, el = $("#navActions");
  el.textContent = n; el.classList.toggle("hidden", !n);
  const st = o.state, msgs = [];
  if (me.demo) msgs.push(["info", "Örnek veri gösteriliyor. Sunucular uydurmadır, CVE ve errata numaraları gerçektir."]);
  if (!me.authEnabled && !me.demo) msgs.push(["warn", "Giriş kapalı. Açık zafiyet listeniz ağdaki herkese görünür; .env dosyasında ADMIN_PASSWORD veya LDAP_SERVER tanımlayın."]);
  if (st.error) msgs.push(["danger", `Son tarama başarısız: ${st.error} Ekranda önceki tarama gösteriliyor.`]);
  if (o.scanned && o.intel.enabled && !(o.intel.kev.ok && o.intel.epss.ok)) msgs.push(["warn", "CISA KEV veya EPSS indirilemedi. Öncelikler istismar bilgisi olmadan hesaplandı, gerçekte daha acil olanlar olabilir. İnternet proxy'sini Ayarlar'dan girebilirsiniz."]);
  $("#banner").innerHTML = msgs.map(([k, t]) => `<div class="alert ${k}">${esc(t)}</div>`).join("");
  $("#scanBtn").classList.toggle("hidden", !me.isAdmin || !o.configured);
  $("#scanInfo").textContent = o.scanned ? `Son tarama ${fmtTime(o.at)}` : "";
  if (st.running && !scanning) watch();
}
async function watch() {
  scanning = true; $("#scanBtn").disabled = true;
  for (;;) {
    const s = await api("/scan").catch(() => null);
    if (!s || !s.running) { if (s?.error) toast(s.error, true); else if (s) toast("Tarama bitti"); break; }
    $("#scanInfo").textContent = s.step + (s.total ? ` (${s.done}/${s.total})` : "");
    await new Promise((r) => setTimeout(r, 1000));
  }
  scanning = false; $("#scanBtn").disabled = false;
  badge();
  // açık bir form doldurulurken ekranı altından çekme
  if (!location.hash.startsWith("#/ayarlar") && !$("#view .act[open]")) route();
}
async function startScan() { try { await api("/scan", {}); if (!scanning) watch(); } catch (e) { toast(e.message, true); } }

function showLogin(type) {
  $("#loginHint").textContent = type === "ldap" ? "Kurumsal kullanıcı adı ve parolanızı girin." : "Yönetici hesabıyla giriş yapın.";
  $("#login").classList.remove("hidden");
}
$("#loginForm").onsubmit = async (e) => {
  e.preventDefault();
  const err = $("#loginError"); err.classList.add("hidden");
  try { await api("/auth/login", Object.fromEntries(new FormData(e.target))); e.target.reset(); $("#login").classList.add("hidden"); boot(); }
  catch (x) { err.textContent = x.message; err.classList.remove("hidden"); }
};
document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-copy],[data-errata],[data-scan],[data-hostcheck]");
  if (t?.dataset.copy) copyText(t.dataset.copy);
  else if (t?.dataset.errata) showErrata(t.dataset.errata);
  else if (t?.dataset.hostcheck) checkHost(t);
  else if (t) startScan();
  if (e.target.id === "modal") closeModal();
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });
$("#modalClose").onclick = closeModal;
$("#scanBtn").onclick = startScan;
$("#menuBtn").onclick = () => $("#sidebar").classList.toggle("open");
$("#logoutBtn").onclick = async () => { await api("/auth/logout", {}).catch(() => {}); location.reload(); };
$("#themeBtn").onclick = () => {
  const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("unixai.theme", t); } catch {}
};
async function boot() {
  try { me = await api("/me"); } catch (e) { if (e.status !== 401) view.innerHTML = `<div class="alert danger">${esc(e.message)}</div>`; return; }
  $("#logoutBtn").classList.toggle("hidden", !me.user);
  route(); badge();
}
window.addEventListener("hashchange", route);
boot();

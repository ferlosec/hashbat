"use strict";

// The token, if any, arrives in the URL fragment, which browsers never send to a server.
const token = new URLSearchParams(location.hash.slice(1)).get("token") || "";
const AT_ONCE = 3;
const FLAGS = {
  signed: "signed", "revoked-cert": "revoked certificate", "bad-signature": "bad signature", byovd: "BYOVD driver",
  abusable: "legitimate but abusable",
  "bad-bootloader": "bad bootloader", contested: "contested", "live-delivery": "live delivery URL",
  "known-software": "known software", hollow: "identifies nothing", "expired-cert": "expired certificate",
  "vendor-trusted": "trusted vendor file", "c2-server": "C2 server", "tor-exit": "Tor exit", "new-domain": "new domain",
  scanner: "internet scanner", "known-service": "known service", popular: "popular site", "drop-listed": "on the DROP list",
};
const $ = (id) => document.getElementById(id);
let findings = [];
let titles = {};
const LINKS = {
  c2: "C2", delivery: "delivery", contacted: "contacted", resolves: "address", hosts: "host name", sample: "sample",
  served: "served on",
};

// All remote text goes in through textContent, so nothing from a source can become markup.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "mark" || key === "rating" || key === "ready") node.dataset[key] = value;
    else node[key] = value;
  }
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== ""));
  return node;
}

function link(href, text) {
  return /^https?:\/\//i.test(href || "")
    ? el("a", { href, target: "_blank", rel: "noreferrer noopener" }, text) : document.createTextNode(text);
}

// Indicators stay unclickable.
function defang(value) {
  const [, scheme = "", host, rest] = value.match(/^(https?:\/\/)?([^/]*)(.*)$/is);
  return scheme.replace(/http/i, "hxxp") + host.replaceAll(".", "[.]") + rest;
}

async function api(path, options = {}) {
  const reply = await fetch(path, { ...options, headers: token ? { "X-Hashbat-Token": token } : {} });
  if (!reply.ok) throw new Error((await reply.json()).error || `HTTP ${reply.status}`);
  return options.raw ? reply.blob() : reply.json();
}

function block(title, content) {
  return el("div", {}, el("h3", {}, title), content);
}

function list(items, className = "") {
  return el("ul", { className }, ...items.map((item) => (item instanceof HTMLLIElement ? item : el("li", {}, item))));
}

function trace(echoes) {
  const bars = echoes.map((e) => {
    const mark = e.state === "hit" ? e.stance : e.state;
    const title = titles[e.source] || e.source;
    const what = e.state === "miss" ? "never seen it" : e.headline;
    const bar = el("li", { mark, title: `${title}: ${what}` }, el("i"));
    if (e.state === "hit") bar.firstChild.style.setProperty("--level", `${Math.max(14, Math.round(e.confidence * 100))}%`);
    bar.setAttribute("aria-label", `${title}: ${what}`);
    return bar;
  });
  return el("ul", { className: "trace" }, ...bars);
}

// The sources behind some values of a field, such as "[otx, filescan]".
function via(f, field, values) {
  const held = f.origins[field] || {};
  const names = [...new Set(values.flatMap((v) => held[v] || []))];
  return names.length ? `[${names.join(", ")}]` : "";
}

function said(f, field, values, shown = values) {
  return values.length ? `${shown.join(", ")} ${via(f, field, values)}` : "";
}

function facts(f) {
  const rows = [
    ["File type", f.facts.file_type], ["Size", f.facts.size && `${Number(f.facts.size).toLocaleString()} bytes`],
    ["Names", said(f, "names", f.names.slice(0, 6))], ["URLs", said(f, "urls", f.urls, f.urls.map(defang))],
    ["Product", f.facts.product], ["Signer", f.facts.signer], ["Compiled", f.facts.compiled],
    ["Network", [f.facts.asn && `AS${f.facts.asn}`, f.facts.as_name, f.facts.prefix, f.facts.country].filter(Boolean).join(", ")],
    ["Registered", [f.facts.created, f.facts.registrar].filter(Boolean).join(", ")], ["Expires", f.facts.expires],
    ["Reverse DNS", f.facts.reverse_dns], ["Open ports", f.facts.ports], ["Software", f.facts.software],
    ["Page title", f.facts.page_title], ["Abuse contact", f.facts.abuse_contact],
    ["Detections", Object.entries(f.engines).slice(0, 8).map(([v, n]) => `${v}: ${n}`).join(", ")],
    ["Reported", said(f, "seen", Object.keys(f.origins.seen || {}), [[f.first_seen, f.last_seen].filter(Boolean).join(" to ")])],
    ["Tags", said(f, "tags", f.tags.slice(0, 14))],
    ["ATT&CK", said(f, "techniques", Object.keys(f.techniques).slice(0, 10),
      Object.entries(f.techniques).slice(0, 10).map(([id, name]) => `${id} ${name}`.trim()))],
    ["CVEs", f.cves.map((c) => `${c.id}${c.exploited ? ", exploited [CISA KEV]" : ""}, from ${c.origin}`).join("; ")], ["YARA", said(f, "yara", f.yara.slice(0, 10))], ["Imphash", f.facts.imphash],
    ["SHA-256", f.hashes.sha256], ["SHA-1", f.hashes.sha1], ["MD5", f.hashes.md5],
  ];
  return el("dl", {}, ...rows.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))]));
}

function card(f, open) {
  const hits = f.echoes.filter((e) => e.state === "hit");
  const links = Object.fromEntries(hits.map((e) => [e.source, e.link]));
  const failed = f.echoes.filter((e) => e.state === "error");
  const why = f.reasons.map((r) => el("li", { mark: r.stance },
    el("b", {}, r.points ? `${r.points > 0 ? "+" : "−"}${Math.abs(r.points)}` : "·"),
    el("span", {}, link(links[r.source], titles[r.source] || r.source), " ", el("small", {}, r.text))));
  const families = f.families.map((x) => el("li", {}, link(x.link, x.name), " ",
    el("small", {}, [`named by ${x.sources.map((n) => titles[n] || n).join(", ")}`,
      x.aliases.length && `also ${x.aliases.slice(0, 4).join(", ")} [malpedia]`].filter(Boolean).join("; "))));
  const actors = f.attribution.slice(0, 4).map((a) => el("li", {}, a.actor, " ",
    el("small", {}, `not observed, ${a.basis}`)));
  const reports = f.reports.map((r) => el("li", {}, el("small", {}, r.date ? `${r.date} ` : ""), link(r.link, r.title),
    " ", el("small", {}, `[${r.source}]`)));
  const network = f.network.slice(0, 12).map((n) => el("li", {},
    el("small", {}, `${LINKS[n.kind]} `), el("code", {}, n.kind === "sample" ? n.value : defang(n.value)), " ",
    el("small", {}, via(f, "network", [n.value]))));
  const related = el("div", {}, list(network));
  if (f.trails.length) {
    const button = el("button", { type: "button", className: "quiet", textContent: `Check ${f.trails.length} of these` });
    button.addEventListener("click", () => { button.disabled = true; check(f.trails); });
    related.append(button);
  }

  const columns = el("div", { className: "cols" },
    why.length ? block("Why this score", list(why, "why")) : null,
    block(f.kind === "file" ? "File" : "Host", facts(f)),
    families.length ? block("Family", list(families)) : null,
    actors.length ? block("Threat actors", list(actors)) : null,
    f.context.length ? block("Context", list(f.context)) : null,
    f.leads.length ? block("Next steps", list(f.leads)) : null,
    network.length ? block("Related", related) : null,
    f.reports.length ? block("Reports", list(reports)) : null,
    failed.length ? block("Did not answer", list(failed.map((e) => `${titles[e.source] || e.source}: ${e.headline}`))) : null,
    block("Open elsewhere", list(Object.entries(f.pivots).map(([name, href]) => link(href, name)), "inline")));

  return el("article", { className: "card", rating: f.rating },
    el("div", { className: "band" },
      el("b", {}, f.rating + (f.rating === "unknown" ? "" : ` ${f.score}`)),
      f.families[0] && el("span", {}, f.families[0].name),
      el("span", { className: "flags" }, f.flags.map((x) => FLAGS[x] || x).join(", "))),
    el("div", { className: "body" },
      el("p", { className: "hash" }, f.kind === "file" ? f.query : defang(f.query)),
      f.comment && el("p", { className: "comment" }, f.comment),
      el("p", { className: "said" }, f.summary),
      f.change && el("p", { className: "change" }, `Changed: ${f.change}`),
      f.echoes.length ? trace(f.echoes) : null,
      f.echoes.length ? el("details", { className: "more", open }, el("summary", {}, "Details"), columns) : null));
}

function waiting(target) {
  return el("article", { className: "card waiting" }, el("div", { className: "band" }, "listening"),
    el("div", { className: "body" }, el("p", { className: "hash" }, target.value.includes(".") ? defang(target.value) : target.value),
      target.comment && el("p", { className: "comment" }, target.comment)));
}

async function check(targets) {
  const shown = new Set(findings.map((f) => f.query));
  const fresh = targets.filter((t) => !shown.has(t.value));
  const slots = fresh.map(waiting);
  $("results").append(...slots);
  $("key").hidden = false;
  const results = new Array(fresh.length);
  let next = 0, done = 0, failures = 0;
  $("status").textContent = `0 of ${fresh.length} checked`;
  await Promise.all(Array.from({ length: Math.min(AT_ONCE, fresh.length) }, async () => {
    while (next < fresh.length) {
      const i = next++;
      try {
        const answer = await api(`/api/check?value=${encodeURIComponent(fresh[i].value)}`);
        results[i] = { ...answer, comment: fresh[i].comment };
        slots[i].replaceWith(card(results[i], fresh.length === 1));
      } catch (error) {
        failures++;
        slots[i].classList.remove("waiting");
        slots[i].firstChild.textContent = `lookup failed: ${error.message}`;
      }
      $("status").textContent = `${++done} of ${fresh.length} checked`;
    }
  }));
  findings.push(...results.filter(Boolean));
  $("save").hidden = !findings.length;
  if (failures) $("status").textContent += `, ${failures} failed`;
}

async function run(event) {
  event.preventDefault();
  const status = $("status");
  $("go").disabled = true;
  $("save").hidden = $("key").hidden = true;
  $("results").replaceChildren();
  findings = [];
  try {
    const { targets, dropped } = await api(`/api/extract${$("iocs").checked ? "?iocs=1" : ""}`,
      { method: "POST", body: $("text").value });
    if (!targets.length) {
      status.textContent = "Nothing to check in that text.";
      return;
    }
    await check(targets);
    if (dropped) status.textContent += `. ${dropped} more were left out; use the command line for big batches.`;
  } catch (error) {
    status.textContent = `Could not check: ${error.message}`;
  } finally {
    $("go").disabled = false;
  }
}

async function save() {
  const format = $("format").value;
  const items = findings.map((f) => ({ value: f.query, comment: f.comment }));
  try {
    const url = URL.createObjectURL(await api("/api/export",
      { method: "POST", body: JSON.stringify({ format, items }), raw: true }));
    el("a", { href: url, download: `hashbat${format}` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    $("status").textContent = `Could not export: ${error.message}`;
  }
}

async function start() {
  $("ask").addEventListener("submit", run);
  $("export").addEventListener("click", save);
  $("text").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) $("ask").requestSubmit();
  });
  try {
    const { sources, formats } = await api("/api/sources");
    titles = Object.fromEntries(sources.map((s) => [s.name, s.title]));
    const ready = new Set(sources.filter((s) => s.ready).map((s) => s.name));
    $("ready").textContent = `${ready.size} of ${Object.keys(titles).length} sources ready`;
    for (const s of sources) {
      $(s.side).append(el("li", { ready: s.ready }, el("b", {}, s.title),
        el("span", {}, s.ready ? s.about : `${s.about}. Needs a key.`)));
    }
    $("format").append(...formats.map((f) => el("option", { value: f.suffix }, `${f.suffix.slice(1)}, ${f.about}`)));
  } catch (error) {
    $("ready").textContent = `No connection: ${error.message}`;
  }
}

start();

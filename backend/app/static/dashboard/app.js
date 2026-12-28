// DepChain dashboard: a read-only view over the DepChain API (same origin).
// All text from the API is inserted with textContent, never as HTML.
"use strict";

const app = document.getElementById("app");
const HIGH = 7.0;

// ---------- small helpers ----------
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
async function api(path) {
  const r = await fetch(path, { headers: { Accept: "application/json" } });
  if (!r.ok) {
    let detail = r.statusText;
    try { detail = (await r.json()).detail || detail; } catch (_) { /* not JSON */ }
    const e = new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    e.status = r.status;
    throw e;
  }
  return r.json();
}
async function tryApi(path) { try { return await api(path); } catch (e) { return { _error: e }; } }
const fmt = (x, d = 1) => (x === null || x === undefined ? "–" : Number(x).toFixed(d));
const date = (s) => (s ? s.slice(0, 10) : "–");
function scoreBadge(s) {
  if (s === null || s === undefined) return h("span", { class: "score lo" }, "–");
  return h("span", { class: "score " + (s >= HIGH ? "hi" : s >= 4 ? "mid" : "lo") }, fmt(s));
}
function stepChip(name, status) {
  const cls = status === "succeeded" ? "ok" : status === "failed" || status === "unavailable" ? "bad"
    : status === "running" || status === "pending" || status === "stale" ? "warn" : "off";
  return h("span", { class: "chip " + cls, title: `${name}: ${status || "not run"}` }, `${name}: ${status || "–"}`);
}
const KIND_LABEL = { vulnerability: "real vulnerability", unmaintained: "unmaintained", unsound: "unsound", notice: "notice" };
function kindChip(kind) {
  const cls = kind === "vulnerability" ? "bad" : "warn";
  return h("span", { class: "chip " + cls }, KIND_LABEL[kind] || kind);
}
function stat(num, label, cls) { return h("div", { class: "stat " + (cls || "") }, h("div", { class: "num" }, num), h("div", { class: "lbl" }, label)); }
function errorBox(e) { return h("p", { class: "err" }, "Could not load: " + (e && e.message ? e.message : e)); }
function topRole(entry) {
  const roles = (entry.roles || []).slice().sort((a, b) => b.product - a.product);
  return roles.length ? roles[0] : null;
}
const ROLE_LABEL = { consensus: "consensus", p2p_networking: "p2p networking", rpc_surface: "RPC",
  storage: "storage", cryptography: "cryptography", cli_tooling: "CLI / tooling", other: "other" };

// ---------- routing ----------
window.addEventListener("hashchange", route);
route();

function route() {
  const m = location.hash.match(/^#\/scan\/(\d+)(?:\/(\w+))?/);
  if (m) showScan(Number(m[1]), m[2] || "risks");
  else showHome();
}

// ---------- home ----------
async function showHome() {
  app.replaceChildren(h("p", { class: "muted" }, "Loading scans…"));
  const scans = await tryApi("/scans");
  if (scans._error) { app.replaceChildren(errorBox(scans._error)); return; }
  const byClient = {};
  for (const s of scans) (byClient[s.client_name] = byClient[s.client_name] || []).push(s);
  const done = scans.filter((s) => s.steps.risk === "succeeded");
  app.replaceChildren(
    h("h1", {}, "Scans"),
    h("p", { class: "muted" }, "Each scan is one release of a blockchain node client. Open a scan to see its ranked risks, evidence and upgrade comparison."),
    h("div", { class: "grid" },
      stat(Object.keys(byClient).length, "clients scanned"),
      stat(scans.length, "scans"),
      stat(done.length, "scans with risk scores", "good")),
    ...Object.entries(byClient).map(([client, list]) => h("section", { class: "card" },
      h("h2", {}, client),
      h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Scan"), h("th", {}, "Release"), h("th", {}, "Released"), h("th", {}, "Steps"))),
        h("tbody", {}, list.map((s) => h("tr", {},
          h("td", {}, h("a", { href: `#/scan/${s.id}` }, `#${s.id}`)),
          h("td", {}, h("a", { href: `#/scan/${s.id}` }, s.version_tag)),
          h("td", {}, date(s.released_at)),
          h("td", {}, stepChip("fetch", s.fetch), Object.entries(s.steps).filter(([, v]) => v).map(([k, v]) => stepChip(k, v))),
        ))))))),
  );
}

// ---------- one scan ----------
const TABS = [["risks", "Top risks"], ["review", "Review & warnings"], ["libraries", "Libraries"], ["evidence", "Evidence"], ["upgrade", "Upgrade"]];

async function showScan(id, tab) {
  app.replaceChildren(h("p", { class: "muted" }, "Loading scan…"));
  const [scans, risk, findings, notes] = await Promise.all([tryApi("/scans"), tryApi(`/scans/${id}/risk?limit=2000`),
    tryApi(`/scans/${id}/findings?limit=5000`), tryApi(`/scans/${id}/explanations`)]);
  const aiNotes = {};
  for (const n of (notes._error ? [] : notes.entries || [])) if (n.status === "accepted") aiNotes[n.finding_id] = n;
  if (scans._error) { app.replaceChildren(errorBox(scans._error)); return; }
  const scan = scans.find((s) => s.id === id);
  if (!scan) { app.replaceChildren(h("p", { class: "err" }, `Scan ${id} not found.`), h("a", { href: "#/" }, "Back to scans")); return; }

  const kinds = findings._error ? {} : (findings.advisories_by_kind || {});
  const totalAdv = Object.values(kinds).reduce((a, b) => a + b, 0);
  const warnings = (kinds.unmaintained || 0) + (kinds.unsound || 0) + (kinds.notice || 0);
  const entries = risk._error ? [] : risk.entries;
  const high = entries.filter((e) => e.final_score >= HIGH).length;
  const kev = entries.filter((e) => e.is_kev).length;
  const unscored = risk._error ? [] : ((risk.state || {}).unscored || []);
  const reviewCount = unscored.filter((u) => (u.kind || "vulnerability") === "vulnerability").length;

  const header = h("div", {},
    h("div", { class: "crumbs" }, h("a", { href: "#/" }, "Scans"), " / ", scan.client_name),
    h("h1", {}, `${scan.client_name} ${scan.version_tag}`),
    h("p", { class: "muted small" }, `Scan #${scan.id} · released ${date(scan.released_at)} · `,
      stepChip("fetch", scan.fetch), Object.entries(scan.steps).filter(([, v]) => v).map(([k, v]) => stepChip(k, v))),
    h("div", { class: "grid" },
      stat(totalAdv || "–", "known advisories"),
      stat(kinds.vulnerability ?? "–", "real vulnerabilities", "bad"),
      stat(warnings, "warnings (unmaintained / unsound)", "warn"),
      stat(high, `risk score ${HIGH} or higher`, high ? "bad" : "good"),
      stat(kev, "known exploited (CISA KEV)", kev ? "bad" : "good"),
      stat(reviewCount, "real, no severity: review by hand", reviewCount ? "warn" : "good")),
  );
  const tabs = h("div", { class: "tabs", role: "tablist" }, TABS.map(([key, label]) =>
    h("button", { role: "tab", "aria-selected": key === tab ? "true" : "false",
      onclick: () => { location.hash = `#/scan/${id}/${key}`; } }, label)));
  const body = h("div", { role: "tabpanel" }, h("p", { class: "muted" }, "Loading…"));
  app.replaceChildren(header, tabs, body);

  if (tab === "risks") body.replaceChildren(risksView(risk, aiNotes));
  else if (tab === "review") body.replaceChildren(reviewView(unscored, findings));
  else if (tab === "libraries") body.replaceChildren(await librariesView(scan));
  else if (tab === "evidence") body.replaceChildren(await evidenceView(scan));
  else if (tab === "upgrade") body.replaceChildren(await upgradeView(scan, scans));
}

function risksView(risk, aiNotes) {
  if (risk._error) {
    return h("div", { class: "card" }, h("h2", {}, "Top risks"), risk._error.status === 409
      ? h("p", { class: "muted" }, "The risk step has not run for this scan yet (POST /scans/{id}/risk).") : errorBox(risk._error));
  }
  const rows = [];
  for (const e of risk.entries) {
    const role = topRole(e);
    const detail = h("tr", { class: "detail", hidden: true }, h("td", { colspan: 7 },
      e.summary ? h("div", {}, h("b", {}, "Advisory: "), e.summary) : null,
      h("div", {}, h("b", {}, "Why this score: "), e.explanation),
      aiNotes[e.finding_id] ? h("div", { class: "note info" }, h("b", {}, "AI note "),
        h("span", { class: "chip ok" }, "checked against the scan's facts"), " ", aiNotes[e.finding_id].summary,
        h("div", { class: "small muted" }, `Cites: ${aiNotes[e.finding_id].cited_fact_ids.join(", ")} · model ${aiNotes[e.finding_id].model}`)) : null,
      h("div", {}, `Severity part ${fmt(e.s_component, 2)} × role context ${fmt(e.c_component, 2)}`,
        e.context_known ? "" : " (context unknown: neutral value used)",
        e.kev_floor_applied ? " · raised to the KEV floor" : "",
        e.cvss_only_score !== null && e.cvss_only_score !== undefined ? ` · severity-only score ${fmt(e.cvss_only_score)}` : ""),
      (e.roles || []).length ? h("div", {}, "Roles: ", e.roles.map((r) =>
        h("span", { class: "chip" }, `${ROLE_LABEL[r.role] || r.role} ${fmt(r.weight, 1)}×${fmt(r.exposure, 2)}`))) : null));
    const row = h("tr", { class: "clickable", tabindex: "0", "aria-expanded": "false",
      onclick: () => toggle(), onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } } },
      h("td", { class: "num" }, scoreBadge(e.final_score)),
      h("td", {}, e.package_name, aiNotes[e.finding_id] ? [" ", h("span", { class: "chip ok", title: "AI note available" }, "AI")] : null),
      h("td", {}, e.version),
      h("td", {}, e.advisory_key, e.is_kev ? h("span", { class: "chip bad" }, "KEV") : null),
      h("td", {}, role ? ROLE_LABEL[role.role] || role.role : h("span", { class: "muted" }, "unknown")),
      h("td", { class: "num" }, fmt(e.cvss_score)),
      h("td", {}, e.severity_basis === "label_estimate" ? h("span", { class: "chip warn" }, "label estimate") : e.severity_basis));
    function toggle() { detail.hidden = !detail.hidden; row.setAttribute("aria-expanded", String(!detail.hidden)); }
    rows.push(row, detail);
  }
  return h("section", { class: "card" },
    h("h2", {}, `Top risks (${risk.entries.length} scored advisories)`),
    h("p", { class: "muted small" }, "Ranked by DepChain's score: severity weighted by how close the library sits to consensus, networking, RPC, storage or cryptography code. Click a row to see why."),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", { class: "num" }, "Risk"), h("th", {}, "Library"), h("th", {}, "Version"),
        h("th", {}, "Advisory"), h("th", {}, "Main role"), h("th", { class: "num" }, "CVSS"), h("th", {}, "Severity from"))),
      h("tbody", {}, rows))));
}

function reviewView(unscored, findings) {
  const real = unscored.filter((u) => (u.kind || "vulnerability") === "vulnerability");
  const warn = findings._error ? [] : dedupe(findings.entries.filter((e) => e.kind !== "vulnerability"));
  return h("div", {},
    h("section", { class: "card" },
      h("h2", {}, `Real vulnerabilities with no published severity (${real.length})`),
      h("p", { class: "muted small" }, "No CVSS score or severity label exists in any source, so the formula cannot rank these. They are not hidden: read each one."),
      real.length ? h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Library"), h("th", {}, "Version"), h("th", {}, "Advisory"), h("th", {}, "Summary"))),
        h("tbody", {}, real.map((u) => h("tr", {}, h("td", {}, u.package_name), h("td", {}, u.version), h("td", {}, u.osv_id), h("td", {}, u.summary || "–"))))))
        : h("p", {}, "None.")),
    h("section", { class: "card" },
      h("h2", {}, `Maintenance warnings (${warn.length})`),
      h("p", { class: "muted small" }, "RustSec marks these as informational: the library is no longer maintained, or contains unsound code that can misbehave. They are risks to plan for, not known attacks."),
      warn.length ? h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Kind"), h("th", {}, "Library"), h("th", {}, "Version"), h("th", {}, "Advisory"), h("th", {}, "Summary"))),
        h("tbody", {}, warn.map((e) => h("tr", {}, h("td", {}, kindChip(e.kind)), h("td", {}, e.package_name), h("td", {}, e.version), h("td", {}, e.advisory_key), h("td", {}, e.summary || "–"))))))
        : h("p", {}, "None.")));
}
function dedupe(list) {
  const seen = new Set();
  return list.filter((e) => { const k = `${e.dependency_version_id}|${e.advisory_key}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

async function evidenceView(scan) {
  const parts = [];
  const shift = await tryApi(`/scans/${scan.id}/validation/rank-shift`);
  if (!shift._error && shift.n) {
    const sev = shift.baselines.severity_only || {};
    const label = { severity_only: "Severity only (same input, no node context)", cvss: "CVSS score", epss: "EPSS probability" };
    parts.push(add(h("section", { class: "card" }),
      h("h2", {}, "Does node context change the order? (RQ3)"),
      h("p", { class: "muted small" }, `The same ${shift.n} scored advisories, ranked by DepChain and by what a team would use without it. A correlation of 1.00 means the same order; lower means DepChain reorders.`),
      h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Compared with"), h("th", { class: "num" }, "Advisories"), h("th", { class: "num" }, "Spearman"),
          h("th", { class: "num" }, "Kendall"), h("th", { class: "num" }, "Top-10 shared"), h("th", { class: "num" }, "Distinct values (theirs / ours)"))),
        h("tbody", {}, Object.entries(shift.baselines).map(([k, b]) => h("tr", {}, h("td", {}, label[k] || k), h("td", { class: "num" }, b.n),
          h("td", { class: "num" }, fmt(b.spearman, 2)), h("td", { class: "num" }, fmt(b.kendall_tau_b, 2)),
          h("td", { class: "num" }, b.overlap ? `${b.overlap.top_10.shared} / ${b.overlap.top_10.depchain}` : "–"),
          h("td", { class: "num" }, b.distinct_values_baseline ? `${b.distinct_values_baseline} / ${b.distinct_values_depchain}` : "–")))))),
      (sev.promoted || []).length ? h("div", {}, h("h3", {}, "Moved up by node context"), list(sev.promoted.map((m) =>
        `${m.package_name} ${m.advisory_key}: rank ${fmt(m.rank_baseline, 0)} → ${fmt(m.rank_depchain, 0)} (${ROLE_LABEL[(m.main_role || {}).role] || "context unknown"})`))) : null,
      (sev.demoted || []).length ? h("div", {}, h("h3", {}, "Moved down by node context"), list(sev.demoted.map((m) =>
        `${m.package_name} ${m.advisory_key}: rank ${fmt(m.rank_baseline, 0)} → ${fmt(m.rank_depchain, 0)} (${ROLE_LABEL[(m.main_role || {}).role] || "context unknown"})`))) : null,
      shift.note ? h("div", { class: "note" }, shift.note) : null));
  }
  const base = await tryApi(`/scans/${scan.id}/baseline`);
  const card = h("section", { class: "card" }, h("h2", {}, "Coverage check against OSV-Scanner"));
  if (base._error) add(card, errorBox(base._error));
  else if (base.status !== "succeeded") add(card, h("p", { class: "muted" }, base.status === "failed"
    ? "The OSV-Scanner run failed: " + (base.failure_reason || "") : "Not run yet (POST /scans/{id}/baseline)."));
  else {
    const c = base.comparison, o = c.overlap;
    add(card, 
      h("p", { class: "muted small" }, `Google's OSV-Scanner ${base.tool_version} scanned the same ${base.lockfile}, with call analysis off. Both use OSV data, so they should find the same advisories.`),
      h("div", { class: "grid" },
        stat(o.both, "found by both", "good"),
        stat(o.only_osv_scanner, "only OSV-Scanner (DepChain misses)", o.only_osv_scanner ? "bad" : "good"),
        stat(o.only_depchain, "only DepChain", o.only_depchain ? "warn" : "good"),
        stat(`${c.osv_scanner.no_severity} / ${c.osv_scanner.advisories}`, "OSV-Scanner: no severity"),
        stat(`${c.depchain.scored} / ${c.depchain.advisories}`, "DepChain: scored")),
      c.only_osv_scanner.length ? h("div", {}, h("h3", {}, "Only OSV-Scanner"), list(c.only_osv_scanner.map((x) => `${x.name} ${x.version}: ${x.ids.join(", ")}`))) : null,
      c.only_depchain.length ? h("div", {}, h("h3", {}, "Only DepChain"), list(c.only_depchain.map((x) => `${x.name} ${x.version}: ${x.advisory_key}`))) : null);
  }
  parts.push(card);

  if (scan.steps.reachability) {
    const pattern = "./cmd/geth";
    const [reach, val] = await Promise.all([
      tryApi(`/scans/${scan.id}/reachability?pattern=${encodeURIComponent(pattern)}&source=library&level=symbol`),
      tryApi(`/scans/${scan.id}/validation/reachability?pattern=${encodeURIComponent(pattern)}&rows=false`)]);
    const rc = h("section", { class: "card" }, h("h2", {}, "Is the vulnerable code actually called? (govulncheck)"));
    if (reach._error || reach.status !== "succeeded") {
      add(rc, h("p", { class: "muted" }, reach._error ? reach._error.message : `No finished run for ${pattern}.`));
    } else {
      const lib = (reach.by_source || {}).library || {};
      add(rc, 
        h("p", { class: "muted small" }, `Go's official reachability tool, run on ${pattern} (the main program) with no network. Go standard-library results are left out: they depend on the Go version that builds the code.`),
        h("div", { class: "grid" },
          stat(lib.symbol ?? 0, "library advisories with the vulnerable function called", "bad"),
          stat(lib.package ?? 0, "imported, function not called", "warn"),
          stat(lib.module ?? 0, "listed in go.mod, never imported", "good")),
        reach.results.length ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Advisory"), h("th", {}, "Library"), h("th", {}, "Called function"), h("th", {}, "Fixed in"))),
          h("tbody", {}, reach.results.map((r) => h("tr", {}, h("td", {}, r.osv_id), h("td", {}, r.modules.join(", ")),
            h("td", {}, h("code", {}, (r.symbols || [])[0] || "–")), h("td", {}, r.fixed_version || "–")))))) : null);
    }
    parts.push(rc);

    if (!val._error) {
      const o = val.orderings || {};
      const vr = h("section", { class: "card" }, h("h2", {}, "Ranking check against govulncheck"),
        h("p", { class: "muted small" }, `Where do the ${val.n_called} called advisories land among ${val.n} scored ones? Lower rank = nearer the top.`),
        h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "Ordering"), h("th", {}, "Ranks of called advisories"), h("th", { class: "num" }, "AUC"))),
          h("tbody", {}, [["cvss_only", "Severity only (a flat scanner)"], ["depchain", "DepChain score (v1)"], ["pkg_level", "DepChain package-level variant"]]
            .filter(([k]) => o[k]).map(([k, label]) => h("tr", {}, h("td", {}, label),
              h("td", {}, o[k].ranks_of_called.map((r) => fmt(r, 0)).join(", ") || "–"), h("td", { class: "num" }, fmt(o[k].auc, 2))))))),
        val.meaningful ? null : h("div", { class: "note" }, val.note || "Too few examples for a statistical claim."));
      parts.push(vr);
    }
  }
  return h("div", {}, parts);
}
// Element.append() would print "null" for missing parts; skip them.
function add(el, ...kids) { el.append(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false)); return el; }
function list(items) { return h("ul", { class: "small" }, items.map((t) => h("li", {}, t))); }

async function upgradeView(scan, scans) {
  const others = scans.filter((s) => s.client_slug === scan.client_slug && s.id !== scan.id && s.steps.risk === "succeeded");
  const card = h("section", { class: "card" }, h("h2", {}, "Upgrade comparison"));
  if (!others.length) { add(card, h("p", { class: "muted" }, "No other scored release of this client to compare with.")); return card; }
  const out = h("div", {});
  const select = h("select", { id: "cmp", "aria-label": "Release to compare with",
    onchange: () => run(Number(select.value)) },
    others.map((s) => h("option", { value: s.id }, `${s.version_tag} (scan #${s.id})`)));
  add(card, h("p", {}, h("label", { for: "cmp" }, "Compare with: "), select), out);
  async function run(otherId) {
    const other = scans.find((s) => s.id === otherId);
    // Older release first, by release date (else by scan id).
    const older = (a, b) => (a.released_at && b.released_at ? a.released_at < b.released_at : a.id < b.id);
    const [from, to] = older(scan, other) ? [scan, other] : [other, scan];
    out.replaceChildren(h("p", { class: "muted" }, "Comparing…"));
    const r = await tryApi(`/scans/${from.id}/compare/${to.id}`);
    if (r._error) { out.replaceChildren(errorBox(r._error)); return; }
    const c = r.counts;
    out.replaceChildren(
      h("p", { class: "muted small" }, `From ${r.from_scan.version_tag} to ${r.to_scan.version_tag}, on scored advisories (advisories with no severity are listed on the Review tab).`),
      h("div", { class: "grid" },
        stat(c.removed, `removed (${c.removed_high} high, ${c.removed_kev} KEV)`, "good"),
        stat(c.added, `added (${c.added_high} high, ${c.added_kev} KEV)`, c.added_high ? "bad" : "warn"),
        stat(c.remaining, `remain (${c.remaining_high} high)`, c.remaining_high ? "bad" : "")),
      h("p", { class: "verdict" }, r.verdict),
      changes("Added", r.added), changes("Still present", r.remaining), changes("Removed", r.removed));
  }
  run(Number(select.value));
  return card;
}
function changes(title, items) {
  if (!items.length) return null;
  return h("div", {}, h("h3", {}, `${title} (${items.length})`), h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Library"), h("th", {}, "Advisory"), h("th", {}, "Versions"), h("th", { class: "num" }, "Score before → after"))),
    h("tbody", {}, items.map((i) => h("tr", {}, h("td", {}, i.package_name), h("td", {}, i.advisory_key, i.is_kev ? h("span", { class: "chip bad" }, "KEV") : null),
      h("td", {}, `${i.from_version || "–"} → ${i.to_version || "–"}`), h("td", { class: "num" }, `${fmt(i.from_score)} → ${fmt(i.to_score)}`)))))));
}

// ---------- libraries: what each library does x where it sits ----------
const FN_LABEL = { cryptography: "cryptography", networking: "networking", rpc_api: "RPC / API server",
  serialization: "serialization", storage: "storage", compression: "compression", concurrency: "concurrency",
  observability: "logging / metrics", cli_config: "CLI / config", math_data: "math / data structures",
  platform: "OS / platform", build_codegen: "build / codegen", testing: "testing", cloud_sdk: "cloud SDK",
  chain_protocol: "blockchain protocol libs", utility: "utility", ci_workflow: "CI workflow (not in the node)", unclassified: "unclassified" };
const METHOD_LABEL = { manual: "set by a person", ecosystem: "GitHub Actions", seed: "curated list", keyword: "name rule (0.6)", unclassified: "no rule matched" };

async function librariesView(scan) {
  const r = await tryApi(`/scans/${scan.id}/functional`);
  if (r._error) return errorBox(r._error);
  const t = r.totals;
  const out = h("div", {});
  add(out, h("div", { class: "grid" },
    stat(t.dependencies, "libraries in this release"),
    stat(t.with_zone, "reached from a node zone"),
    stat(r.sensitive_crossings.count, "sensitive crossings", r.sensitive_crossings.count ? "warn" : "good"),
    stat(r.sensitive_crossings.with_findings, "sensitive crossings with advisories", r.sensitive_crossings.with_findings ? "bad" : "good"),
    stat(t.unclassified, "not labelled (never guessed)", t.unclassified ? "warn" : "good")));
  add(out, h("div", { class: "note info" }, r.note,
    ` Labels: ${Object.entries(t.by_method).map(([k, v]) => `${v} ${METHOD_LABEL[k] || k}`).join(", ")}.`));

  // function summary
  const fnRows = Object.entries(r.by_function).sort((a, b) => b[1].dependencies - a[1].dependencies);
  add(out, h("section", { class: "card" }, h("h2", {}, "What the libraries do"),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Function"), h("th", { class: "num" }, "Libraries"), h("th", { class: "num" }, "Reached from a zone"),
        h("th", { class: "num" }, "With advisories"), h("th", { class: "num" }, "Advisories"), h("th", { class: "num" }, "Highest score"))),
      h("tbody", {}, fnRows.map(([k, v]) => h("tr", {}, h("td", {}, FN_LABEL[k] || k), h("td", { class: "num" }, v.dependencies),
        h("td", { class: "num" }, v.with_zone), h("td", { class: "num" }, v.with_findings), h("td", { class: "num" }, v.findings),
        h("td", { class: "num" }, v.max_score === null ? "–" : scoreBadge(v.max_score)))))))));

  // matrix
  const zones = [...r.zones, "(no zone)"];
  add(out, h("section", { class: "card" }, h("h2", {}, "Function × node zone"),
    h("p", { class: "muted small" }, "Number of libraries of each function reached from each zone. A library can be reached from several zones."),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Function"), zones.map((z) => h("th", { class: "num" }, ROLE_LABEL[z] || z)))),
      h("tbody", {}, fnRows.map(([k]) => h("tr", {}, h("td", {}, FN_LABEL[k] || k),
        zones.map((z) => h("td", { class: "num" }, (r.matrix[k] || {})[z] || "")))))))));

  // crossings
  const cx = r.sensitive_crossings;
  add(out, h("section", { class: "card" }, h("h2", {}, "Sensitive crossings"),
    h("p", { class: "muted small" }, "Libraries that handle secrets or parse outside input, reached from consensus, cryptography, p2p or RPC code. Reported for review; the score does not use these labels."),
    cx.items.length ? h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Library"), h("th", {}, "Function"), h("th", {}, "Zones"), h("th", { class: "num" }, "Advisories"), h("th", { class: "num" }, "Highest score"))),
      h("tbody", {}, cx.items.map((d) => h("tr", {}, h("td", {}, `${d.package_name} ${d.version}`),
        h("td", {}, FN_LABEL[d.function] || d.function, " ", h("span", { class: "chip off" }, METHOD_LABEL[d.method] || d.method)),
        h("td", {}, Object.keys(d.zones).map((z) => h("span", { class: "chip" }, ROLE_LABEL[z] || z))),
        h("td", { class: "num" }, d.findings), h("td", { class: "num" }, d.max_score === null ? "–" : scoreBadge(d.max_score))))))) 
      : h("p", { class: "muted" }, "None in this release.")));

  // agreement
  add(out, h("section", { class: "card" }, h("h2", {}, "Do zone and function agree?"),
    h("p", { class: "muted small" }, "If they always agreed, one dimension would be enough. Where they differ, the two views tell you different things."),
    list(r.agreement.map((a) => `${a.in_zone} libraries reached from ${ROLE_LABEL[a.zone] || a.zone} code; ${a.both} of them are ${FN_LABEL[a.function] || a.function} libraries` +
      (a.share_of_zone_with_function === null ? "." : ` (${Math.round(a.share_of_zone_with_function * 100)}%).`) +
      ` ${a.of_function} ${FN_LABEL[a.function] || a.function} libraries in total.`))));

  const bt = r.build_or_test_on_runtime_path;
  if (bt.count) add(out, h("section", { class: "card" }, h("h2", {}, `Build or test libraries reached from node code (${bt.count})`),
    h("p", { class: "muted small" }, bt.note), list(bt.items.map((d) => `${d.package_name} ${d.version} (${FN_LABEL[d.function]})`))));
  return out;
}

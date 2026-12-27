import changelogRaw from "../data/fedramp-changelog.json";
import { CACHE_CONTROL_NEGOTIATED, CACHE_CONTROL_PUBLIC, escapeHtml, securityHeaders } from "./security";

export interface FedrampDiffItem {
  id: string;
  slug: string;
  csp: string;
  cso: string;
  status?: string;
  impact_level?: string;
  from?: string;
  to?: string;
  marketplace_url: string;
}

export interface FedrampChangelogEntry {
  date: string;
  checked_at: string;
  baseline: boolean;
  dataset_sha256: string;
  previous_sha256: string | null;
  total_products: number;
  authorized_count: number;
  in_process_count: number;
  ready_count: number;
  delta_count: number;
  summary: string;
  added: FedrampDiffItem[];
  removed: FedrampDiffItem[];
  status_changed: FedrampDiffItem[];
  impact_changed: FedrampDiffItem[];
}

export interface FedrampChangelogDataset {
  meta: {
    source_name: string;
    source_url: string;
    updated_at: string;
    latest_dataset_sha256: string;
    total_entries: number;
    total_deltas_recorded: number;
  };
  entries: FedrampChangelogEntry[];
}

const CHANGELOG: FedrampChangelogDataset = changelogRaw as FedrampChangelogDataset;
const DEFAULT_ORIGIN = "https://fips.specverify.dev";
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const CSS = `
:root{--bg:#f8fafc;--surface:#fff;--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--accent:#0369a1;--accent-bg:#f0f9ff;--ok:#15803d;--ok-bg:#f0fdf4;--warn:#b45309;--warn-bg:#fffbeb;--bad:#b91c1c;--bad-bg:#fef2f2;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
*{box-sizing:border-box}
body{margin:0;font-family:var(--sans);background:var(--bg);color:var(--ink);line-height:1.55;font-size:15px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1040px;margin:0 auto;padding:0 20px}
header.site{background:#0f172a;color:#f8fafc;border-bottom:1px solid #1e293b}
header.site .wrap{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 20px;flex-wrap:wrap}
.brand{color:#fff;font-weight:700;font-size:17px;letter-spacing:-0.02em;display:flex;flex-direction:column;line-height:1.15}
.brand small{font-weight:400;font-size:11px;color:#94a3b8;letter-spacing:0.02em}
nav.primary{display:flex;gap:16px;flex-wrap:wrap;font-size:14px}
nav.primary a{color:#cbd5e1;font-weight:500}nav.primary a:hover{color:#fff;text-decoration:none}
main.wrap{padding:28px 20px 48px}
h1{font-size:28px;line-height:1.2;margin:0 0 10px;letter-spacing:-0.02em}
h2{font-size:20px;margin:28px 0 10px;letter-spacing:-0.01em}
h3{font-size:16px;margin:16px 0 6px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:16px 0}
.atomic{background:var(--accent-bg);border:1px solid #bae6fd;border-left:4px solid var(--accent);border-radius:8px;padding:14px 18px;margin:14px 0 20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.stat .k{font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted)}
.stat .v{font-size:22px;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}
.mono{font-family:var(--mono);font-size:12.5px;word-break:break-all}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;border:1px solid var(--line);background:#f1f5f9;color:var(--ink)}
.badge.ok{background:var(--ok-bg);border-color:#bbf7d0;color:var(--ok)}
.badge.warn{background:var(--warn-bg);border-color:#fde68a;color:var(--warn)}
.badge.bad{background:var(--bad-bg);border-color:#fecaca;color:var(--bad)}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:10px 0}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f1f5f9;font-weight:600;color:#334155;font-size:12px;text-transform:uppercase;letter-spacing:0.03em}
.table-wrap{overflow-x:auto}
.cta{display:inline-block;background:#0f172a;color:#fff;padding:9px 14px;border-radius:7px;font-size:13.5px;font-weight:600}
.cta:hover{background:#1e293b;text-decoration:none}
footer.site{border-top:1px solid var(--line);background:var(--surface);padding:20px 0;font-size:13px;color:var(--muted)}
footer.site .cols{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
`;

export function getFipsChangelogData(): FedrampChangelogDataset {
  return CHANGELOG;
}

export function getLatestFedrampSha256(): string {
  return CHANGELOG.meta.latest_dataset_sha256;
}

export function getFipsChangelogSummary(since?: string | null): {
  meta: FedrampChangelogDataset["meta"];
  since: string | null;
  entry_count: number;
  total_deltas: number;
  entries: FedrampChangelogEntry[];
} {
  const cleanSince = since && DATE_RE.test(since) ? since : null;
  const entries = cleanSince
    ? CHANGELOG.entries.filter((e) => e.date >= cleanSince)
    : CHANGELOG.entries;
  return {
    meta: CHANGELOG.meta,
    since: cleanSince,
    entry_count: entries.length,
    total_deltas: entries.reduce((sum, e) => sum + e.delta_count, 0),
    entries,
  };
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function toRfc822(isoOrDate: string): string {
  const d = new Date(isoOrDate.length === 10 ? `${isoOrDate}T06:00:00Z` : isoOrDate);
  if (Number.isNaN(d.getTime())) return new Date("2026-12-23T06:00:00Z").toUTCString();
  return d.toUTCString();
}

function preferredFormat(request: Request, url: URL): "html" | "md" | "json" {
  const qf = url.searchParams.get("format")?.toLowerCase();
  if (qf === "markdown" || qf === "md") return "md";
  if (qf === "json") return "json";
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  if (accept.includes("text/markdown")) return "md";
  if (accept.includes("application/json") && !accept.includes("text/html")) return "json";
  return "html";
}

function buildHeaders(contentType: string, cacheControl: string): Headers {
  const h = securityHeaders(contentType, cacheControl);
  h.set("Vary", "Accept");
  return h;
}

function renderDiffSection(title: string, items: FedrampDiffItem[], mode: "list" | "change"): string {
  if (items.length === 0) return "";
  const rows = items
    .map((item) => {
      const detail =
        mode === "change"
          ? `<span class="badge warn">${escapeHtml(item.from || "?")}</span> &rarr; <span class="badge ok">${escapeHtml(item.to || "?")}</span>`
          : `${escapeHtml(item.status || "")} &middot; ${escapeHtml(item.impact_level || "")}`;
      return `<tr>
        <td class="mono"><a href="/fedramp/${encodeURIComponent(item.slug)}">${escapeHtml(item.id)}</a></td>
        <td><strong>${escapeHtml(item.csp)}</strong> — ${escapeHtml(item.cso)}</td>
        <td>${detail}</td>
        <td><a href="${escapeHtml(item.marketplace_url)}" rel="noopener noreferrer">Marketplace</a></td>
      </tr>`;
    })
    .join("");
  return `<h3>${escapeHtml(title)} (${items.length})</h3>
  <div class="table-wrap"><table><thead><tr><th>ID</th><th>Provider / Offering</th><th>Change</th><th>Source</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function renderChangelogHtml(origin: string): string {
  const latest = CHANGELOG.entries[0];
  const entriesHtml = CHANGELOG.entries
    .map((e) => {
      const badge = e.baseline
        ? `<span class="badge">Baseline Snapshot</span>`
        : e.delta_count > 0
          ? `<span class="badge warn">${e.delta_count} Delta${e.delta_count === 1 ? "" : "s"}</span>`
          : `<span class="badge ok">0 Deltas (Verified)</span>`;
      const diffs =
        renderDiffSection("Added Products", e.added, "list") +
        renderDiffSection("Removed Products", e.removed, "list") +
        renderDiffSection("Status Changes", e.status_changed, "change") +
        renderDiffSection("Impact Level Changes", e.impact_changed, "change");
      return `<article class="card" id="${escapeHtml(e.date)}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
          <h2 style="margin:0">${escapeHtml(e.date)}</h2>
          ${badge}
        </div>
        <p style="margin:8px 0">${escapeHtml(e.summary)}</p>
        <p style="margin:6px 0;font-size:13px;color:var(--muted)">
          Total: <strong>${e.total_products}</strong> &middot;
          Authorized: <strong>${e.authorized_count}</strong> &middot;
          In Process: <strong>${e.in_process_count}</strong> &middot;
          Ready: <strong>${e.ready_count}</strong><br>
          Dataset SHA-256: <span class="mono">${escapeHtml(e.dataset_sha256)}</span>
        </p>
        ${diffs}
      </article>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FedRAMP Marketplace Diff Ledger &amp; Changelog — SpecVerify FIPS</title>
<meta name="description" content="Nightly cryptographic diff ledger tracking additions, removals, status transitions, and impact changes in the official FedRAMP Marketplace dataset.">
<link rel="canonical" href="${escapeHtml(origin)}/changelog">
<link rel="alternate" type="text/markdown" href="${escapeHtml(origin)}/changelog.md">
<link rel="alternate" type="application/rss+xml" title="SpecVerify FedRAMP Diff Ledger RSS" href="${escapeHtml(origin)}/rss.xml">
<style>${CSS}</style>
</head>
<body>
<header class="site">
  <div class="wrap">
    <a class="brand" href="/">
      <span>SpecVerify FIPS</span>
      <small>FedRAMP · FIPS 140-3 · HIPAA BAA</small>
    </a>
    <nav class="primary" aria-label="Primary">
      <a href="/#vendors">Vendors</a>
      <a href="/fedramp">FedRAMP</a>
      <a href="/solver">Solver</a>
      <a href="/compare">Compare</a>
      <a href="/about">About</a>
      <a href="/contact">Contact</a>
    </nav>
  </div>
</header>
<main class="wrap">
  <h1>FedRAMP Marketplace Diff Ledger</h1>
  <div class="atomic">
    <strong>Verified State (${escapeHtml(CHANGELOG.meta.updated_at)}):</strong>
    This ledger diffs the live official
    <a href="${escapeHtml(CHANGELOG.meta.source_url)}" rel="noopener noreferrer">FedRAMP Marketplace GitHub JSON</a>
    nightly at <code>06:00 UTC</code>, recording deterministic additions, removals, authorization status transitions, impact-level shifts, and canonical SHA-256 hashes.
    Subscribe via <a href="/rss.xml">RSS 2.0</a>, query <a href="/api/v1/diff"><code>/api/v1/diff</code></a>, or fetch <a href="/changelog.md">Markdown</a>.
  </div>
  <div class="stats">
    <div class="stat"><div class="k">Total Products</div><div class="v">${latest?.total_products ?? 652}</div></div>
    <div class="stat"><div class="k">Authorized</div><div class="v">${latest?.authorized_count ?? 533}</div></div>
    <div class="stat"><div class="k">In Process</div><div class="v">${latest?.in_process_count ?? 60}</div></div>
    <div class="stat"><div class="k">Ready</div><div class="v">${latest?.ready_count ?? 59}</div></div>
    <div class="stat"><div class="k">Recorded Deltas</div><div class="v">${CHANGELOG.meta.total_deltas_recorded}</div></div>
  </div>
  <div class="card">
    <strong>Latest Canonical SHA-256:</strong> <span class="mono">${escapeHtml(CHANGELOG.meta.latest_dataset_sha256)}</span><br>
    <span style="font-size:13px;color:var(--muted)">Machine API: <code>GET /api/v1/diff</code> (optional <code>?since=2026-12-22</code>) &middot; <a href="/traps">Compliance Trap Guides</a> &middot; <a href="/dossier-request">Request Timestamped Audit Dossier</a></span>
  </div>
  ${entriesHtml}
</main>
<footer class="site">
  <div class="wrap cols">
    <div>
      <strong>SpecVerify Media</strong> · Automated FedRAMP Marketplace diff ledger.<br>
      Updated ${escapeHtml(CHANGELOG.meta.updated_at)} · Source: FedRAMP Marketplace Official JSON. Informational only — not legal or audit advice.
    </div>
    <div style="display:flex;gap:14px;flex-wrap:wrap;align-items:center">
      <a href="/traps">Trap Guides</a>
      <a href="/rss.xml">RSS</a>
      <a href="/about">About</a>
      <a href="/privacy">Privacy</a>
      <a href="/terms">Terms</a>
      <a href="/contact">Contact</a>
      <a href="https://specverify.dev">SpecVerify Hub</a>
    </div>
  </div>
</footer>
</body>
</html>`;
}

function renderChangelogMarkdown(origin: string): string {
  const lines: string[] = [
    "# FedRAMP Marketplace Diff Ledger — SpecVerify FIPS",
    "",
    `- **Source:** ${CHANGELOG.meta.source_url}`,
    `- **Updated:** ${CHANGELOG.meta.updated_at}`,
    `- **Latest Canonical SHA-256:** \`${CHANGELOG.meta.latest_dataset_sha256}\``,
    `- **JSON API:** \`GET /api/v1/diff\` (optional \`?since=2026-12-22\`)`,
    `- **RSS Feed:** \`${origin}/rss.xml\``,
    "",
  ];
  for (const e of CHANGELOG.entries) {
    lines.push(`## ${e.date}${e.baseline ? " (Baseline)" : ""}`);
    lines.push("");
    lines.push(e.summary);
    lines.push("");
    lines.push(
      `- Counts: ${e.total_products} total (${e.authorized_count} Authorized, ${e.in_process_count} In Process, ${e.ready_count} Ready)`
    );
    lines.push(`- Deltas: ${e.delta_count}`);
    lines.push(`- SHA-256: \`${e.dataset_sha256}\``);
    for (const item of e.added) {
      lines.push(`  - **ADDED** \`${item.id}\` ${item.csp} — ${item.cso} (${item.status}, ${item.impact_level})`);
    }
    for (const item of e.removed) {
      lines.push(`  - **REMOVED** \`${item.id}\` ${item.csp} — ${item.cso} (was ${item.status}, ${item.impact_level})`);
    }
    for (const item of e.status_changed) {
      lines.push(`  - **STATUS** \`${item.id}\` ${item.csp} — ${item.cso}: ${item.from} -> ${item.to}`);
    }
    for (const item of e.impact_changed) {
      lines.push(`  - **IMPACT** \`${item.id}\` ${item.csp} — ${item.cso}: ${item.from} -> ${item.to}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

function renderRssXml(origin: string): string {
  const items = CHANGELOG.entries
    .map((e) => {
      const title = `${e.date}: ${e.delta_count} FedRAMP Marketplace Delta${e.delta_count === 1 ? "" : "s"}${e.baseline ? " (Baseline)" : ""}`;
      const link = `${origin}/changelog#${encodeURIComponent(e.date)}`;
      const guid = `urn:specverify:fedramp:${e.date}:${e.dataset_sha256.slice(0, 16)}`;
      const desc = `${e.summary} SHA-256: ${e.dataset_sha256}.`;
      return `    <item>
      <title>${escapeXml(title)}</title>
      <link>${escapeXml(link)}</link>
      <guid isPermaLink="false">${escapeXml(guid)}</guid>
      <pubDate>${escapeXml(toRfc822(e.checked_at || e.date))}</pubDate>
      <description>${escapeXml(desc)}</description>
    </item>`;
    })
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>SpecVerify FedRAMP Marketplace Diff Ledger</title>
    <link>${escapeXml(origin)}/changelog</link>
    <description>Nightly cryptographic diff tracking FedRAMP Marketplace additions, removals, status transitions, and impact changes.</description>
    <language>en-us</language>
    <lastBuildDate>${escapeXml(toRfc822(CHANGELOG.meta.updated_at))}</lastBuildDate>
    <atom:link href="${escapeXml(origin)}/rss.xml" rel="self" type="application/rss+xml"/>
${items}
  </channel>
</rss>
`;
}

export function handleFipsChangelogRequest(request: Request, url: URL): Response | null {
  const pathname = url.pathname.replace(/\/+$/, "") || "/";
  const isChangelog = pathname === "/changelog" || pathname === "/changelog.md";
  const isRss = pathname === "/rss.xml";
  const isDiffApi = pathname === "/api/v1/diff";

  if (!isChangelog && !isRss && !isDiffApi) return null;

  const origin =
    url.hostname === "localhost" || url.hostname === "127.0.0.1"
      ? `${url.protocol}//${url.host}`
      : DEFAULT_ORIGIN;

  const isHead = request.method === "HEAD";
  if (request.method !== "GET" && !isHead) {
    const headers = buildHeaders("application/json; charset=utf-8", "no-store");
    headers.set("Allow", "GET, HEAD");
    return new Response(
      JSON.stringify({
        error: "Method not allowed",
        code: "METHOD_NOT_ALLOWED",
        allowed_methods: ["GET", "HEAD"],
        valid_params: ["since", "format"],
        example_url: `${origin}/api/v1/diff?since=${CHANGELOG.meta.updated_at}`,
        hint: "Use HTTP GET or HEAD on /api/v1/diff, /changelog, or /rss.xml.",
      }),
      {
        status: 405,
        headers,
      }
    );
  }

  if (isRss) {
    const xml = renderRssXml(origin);
    return new Response(isHead ? null : xml, {
      status: 200,
      headers: buildHeaders("application/rss+xml; charset=utf-8", CACHE_CONTROL_PUBLIC),
    });
  }

  if (isDiffApi) {
    const unknownParams: string[] = [];
    for (const key of url.searchParams.keys()) {
      if (key !== "since" && key !== "format") unknownParams.push(key);
    }
    if (unknownParams.length > 0) {
      return new Response(
        JSON.stringify({
          error: "Unknown query parameter(s)",
          code: "UNKNOWN_QUERY_PARAM",
          unknown_params: unknownParams,
          valid_params: ["since", "format"],
          did_you_mean: { since: "YYYY-MM-DD" },
          retry_url: `${origin}/api/v1/diff?since=${CHANGELOG.meta.updated_at}`,
          example_url: `${origin}/api/v1/diff?since=${CHANGELOG.meta.updated_at}`,
          hint: "Pass optional ?since=YYYY-MM-DD to filter FedRAMP Marketplace diff entries on or after that date.",
        }),
        {
          status: 400,
          headers: buildHeaders("application/json; charset=utf-8", "no-store"),
        }
      );
    }

    const since = url.searchParams.get("since");
    if (since !== null && !DATE_RE.test(since)) {
      return new Response(
        JSON.stringify({
          error: "Invalid 'since' date format; expected YYYY-MM-DD",
          code: "INVALID_DATE_FORMAT",
          received: since,
          valid_params: ["since", "format"],
          valid_example: "2026-12-22",
          retry_url: `${origin}/api/v1/diff?since=2026-12-22`,
          example_url: `${origin}/api/v1/diff?since=2026-12-22`,
          hint: "Format the 'since' query parameter as an ISO-8601 calendar date (YYYY-MM-DD).",
        }),
        {
          status: 400,
          headers: buildHeaders("application/json; charset=utf-8", "no-store"),
        }
      );
    }

    const payload = getFipsChangelogSummary(since);
    return new Response(isHead ? null : JSON.stringify(payload, null, 2), {
      status: 200,
      headers: buildHeaders("application/json; charset=utf-8", CACHE_CONTROL_PUBLIC),
    });
  }

  // /changelog or /changelog.md
  const isMdMirror = pathname.endsWith(".md");
  const changelogCache = isMdMirror ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED;
  const fmt = isMdMirror ? "md" : preferredFormat(request, url);
  if (fmt === "md") {
    const md = renderChangelogMarkdown(origin);
    return new Response(isHead ? null : md, {
      status: 200,
      headers: buildHeaders("text/markdown; charset=utf-8", changelogCache),
    });
  }
  if (fmt === "json") {
    return new Response(isHead ? null : JSON.stringify(getFipsChangelogSummary(null), null, 2), {
      status: 200,
      headers: buildHeaders("application/json; charset=utf-8", changelogCache),
    });
  }

  const html = renderChangelogHtml(origin);
  return new Response(isHead ? null : html, {
    status: 200,
    headers: buildHeaders("text/html; charset=utf-8", changelogCache),
  });
}

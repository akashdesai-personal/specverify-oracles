import buildingCodesData from "../data/building-codes.json";
import {
  CACHE_CONTROL_NEGOTIATED,
  CACHE_CONTROL_PUBLIC,
  classifyUserAgent,
  escapeHtml,
  pickAllowedFields,
  readBoundedJson,
  readBoundedText,
  securityHeaders,
} from "./security";
import { handleCodesTrapRequest, getCodesTrapSitemapPaths } from "./traps";
import { handleCodesAddressRoute } from "./codes-address";
import { createAttestation, getCachedDatasetSha256 } from "./attestation";

export type ProjectType =
  | "residential_solar"
  | "commercial_ti"
  | "adu"
  | "ev_charger"
  | "heat_pump";

export interface CityCodeRecord {
  slug: string;
  city: string;
  state: string;
  county: string;
  ahj_name: string;
  ahj_url: string;
  ibc_edition: string;
  irc_edition: string;
  iecc_edition: string;
  ashrae_90_1_edition: string;
  nec_edition: string;
  solarapp_adopted: boolean | "pilot";
  solar_portal_note: string;
  upcoming_transition: string | null;
  amendment_tags: string[];
  key_local_amendments: string[];
  source_urls: string[];
  verified_at: string;
}

export interface StateBaselineRecord {
  name: string;
  ibc: string;
  irc: string;
  iecc: string;
  nec: string;
  fema_tier: string;
  source_url: string;
}

interface BuildingCodesDataset {
  metadata: {
    dataset: string;
    verified_at: string;
    cycle_note: string;
    primary_sources: string[];
  };
  cities: CityCodeRecord[];
  state_baselines: Record<string, StateBaselineRecord>;
}

const DATA = buildingCodesData as unknown as BuildingCodesDataset;
const CITIES: CityCodeRecord[] = DATA.cities;
const STATE_BASELINES: Record<string, StateBaselineRecord> = DATA.state_baselines;
const VERIFIED_AT = DATA.metadata.verified_at;
const CODES_ORIGIN_DEFAULT = "https://codes.specverify.dev";

const PROJECT_TYPES: ProjectType[] = [
  "residential_solar",
  "commercial_ti",
  "adu",
  "ev_charger",
  "heat_pump",
];

const PROJECT_TYPE_LABELS: Record<ProjectType, string> = {
  residential_solar: "Residential Solar PV & Storage",
  commercial_ti: "Commercial Tenant Improvement (TI)",
  adu: "Accessory Dwelling Unit (ADU)",
  ev_charger: "EV Charger Installation",
  heat_pump: "Heat Pump / Electrification Retrofit",
};

const CITY_BY_SLUG = new Map<string, CityCodeRecord>();
for (const c of CITIES) {
  CITY_BY_SLUG.set(c.slug, c);
}

// Alias map so state-suffixed slugs and common abbreviations resolve cleanly
const SLUG_ALIASES: Record<string, string> = {
  nyc: "new-york-city",
  "new-york": "new-york-city",
  "new-york-ny": "new-york-city",
  la: "los-angeles",
  "los-angeles-ca": "los-angeles",
  sf: "san-francisco",
  "san-francisco-ca": "san-francisco",
  sd: "san-diego",
  "san-diego-ca": "san-diego",
  sj: "san-jose",
  "san-jose-ca": "san-jose",
  sac: "sacramento",
  "sacramento-ca": "sacramento",
  "chicago-il": "chicago",
  "houston-tx": "houston",
  "austin-tx": "austin",
  "dallas-tx": "dallas",
  "san-antonio-tx": "san-antonio",
  phx: "phoenix",
  "phoenix-az": "phoenix",
  philly: "philadelphia",
  "philadelphia-pa": "philadelphia",
  "seattle-wa": "seattle",
  "denver-co": "denver",
  "boston-ma": "boston",
  miami: "miami-dade",
  "miami-fl": "miami-dade",
  "miami-dade-fl": "miami-dade",
  "atlanta-ga": "atlanta",
  pdx: "portland",
  "portland-or": "portland",
  mpls: "minneapolis",
  "minneapolis-mn": "minneapolis",
  dc: "washington-dc",
  washington: "washington-dc",
  "washington-d-c": "washington-dc",
  "las-vegas-nv": "las-vegas",
  "nashville-tn": "nashville",
  "charlotte-nc": "charlotte",
  slc: "salt-lake-city",
  "salt-lake-city-ut": "salt-lake-city",
};

function resolveCity(input: string | null | undefined): CityCodeRecord | null {
  if (!input) return null;
  const norm = input
    .trim()
    .toLowerCase()
    .replace(/\.md$/, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!norm) return null;

  const exact = CITY_BY_SLUG.get(norm);
  if (exact) return exact;

  const alias = Object.hasOwn(SLUG_ALIASES, norm) ? SLUG_ALIASES[norm] : undefined;
  if (alias) return CITY_BY_SLUG.get(alias) ?? null;

  // Match by city name or state-suffixed slug stripping
  const byName = CITIES.find(
    (c) =>
      c.city.toLowerCase().replace(/[^a-z0-9]+/g, "-") === norm ||
      `${c.slug}-${c.state.toLowerCase()}` === norm
  );
  return byName ?? null;
}

function resolveState(input: string | null | undefined): { abbr: string; record: StateBaselineRecord } | null {
  if (!input) return null;
  const cleaned = input.trim().replace(/\.md$/i, "");
  if (!cleaned) return null;
  const upper = cleaned.toUpperCase();
  const exact = Object.hasOwn(STATE_BASELINES, upper) ? STATE_BASELINES[upper] : undefined;
  if (exact) return { abbr: upper, record: exact };

  const lower = cleaned.toLowerCase();
  for (const [abbr, rec] of Object.entries(STATE_BASELINES)) {
    if (rec.name.toLowerCase() === lower) {
      return { abbr, record: rec };
    }
  }
  return null;
}

function levenshtein(a: string, b: string): number {
  const sa = a.slice(0, 100);
  const sb = b.slice(0, 100);
  const m = sa.length;
  const n = sb.length;
  const dp: number[] = new Array((m + 1) * (n + 1)).fill(0);
  const idx = (i: number, j: number) => i * (n + 1) + j;
  for (let i = 0; i <= m; i++) dp[idx(i, 0)] = i;
  for (let j = 0; j <= n; j++) dp[idx(0, j)] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = sa[i - 1] === sb[j - 1] ? 0 : 1;
      const del = (dp[idx(i - 1, j)] ?? 0) + 1;
      const ins = (dp[idx(i, j - 1)] ?? 0) + 1;
      const sub = (dp[idx(i - 1, j - 1)] ?? 0) + cost;
      dp[idx(i, j)] = Math.min(del, ins, sub);
    }
  }
  return dp[idx(m, n)] ?? Math.max(m, n);
}

function suggestParam(input: string, candidates: string[], limit = 3): string[] {
  const q = input.trim().toLowerCase();
  return [...candidates]
    .sort((a, b) => levenshtein(q, a) - levenshtein(q, b))
    .slice(0, limit);
}

function isLocalHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "0.0.0.0" || h.endsWith(".workers.dev");
}

const CODES_QUERY_PARAM_ALIASES: Record<string, string> = {
  solar_app: "solarapp",
  solarapp_adopted: "solarapp",
  solar_app_plus: "solarapp",
  st: "state",
  state_code: "state",
  jurisdiction: "city",
  city_slug: "city",
};

const CODES_SOLVE_PARAM_ALIASES: Record<string, string> = {
  jurisdiction: "city",
  city_slug: "city",
  st: "state",
  state_code: "state",
  type: "project_type",
  project: "project_type",
  scope: "project_type",
};

const PROJECT_TYPE_ALIASES: Record<string, ProjectType> = {
  residential_solar: "residential_solar",
  solar: "residential_solar",
  pv: "residential_solar",
  commercial_ti: "commercial_ti",
  commercial: "commercial_ti",
  ti: "commercial_ti",
  adu: "adu",
  ev_charger: "ev_charger",
  ev: "ev_charger",
  heat_pump: "heat_pump",
  heatpump: "heat_pump",
  hvac: "heat_pump",
};

const CITY_FULL_FIELDS = new Set<string>([
  "slug",
  "city",
  "state",
  "county",
  "ahj_name",
  "ahj_url",
  "ibc_edition",
  "irc_edition",
  "iecc_edition",
  "ashrae_90_1_edition",
  "nec_edition",
  "solarapp_adopted",
  "solar_portal_note",
  "upcoming_transition",
  "amendment_tags",
  "key_local_amendments",
  "source_urls",
  "verified_at",
]);

const CITY_COMPACT_FIELDS = new Set<string>([
  "slug",
  "city",
  "state",
  "ibc",
  "iecc",
  "nec",
  "solarapp_adopted",
]);

const SOLVER_FULL_FIELDS = new Set<string>([
  "jurisdiction",
  "state",
  "city_slug",
  "ahj_name",
  "ahj_url",
  "project_type",
  "project_label",
  "codes",
  "solarapp_eligible",
  "solar_portal_note",
  "upcoming_transition",
  "amendment_traps",
  "disqualified_with_reason",
  "verified_at",
  "source_urls",
  "attestation",
]);

const SOLVER_COMPACT_FIELDS = new Set<string>([
  "jurisdiction",
  "project_type",
  "codes",
  "solarapp_eligible",
  "disqualified_with_reason",
  "top_traps",
  "verified_at",
  "attestation",
]);

function suggestCities(query: string, limit = 3): string[] {
  const q = query.trim().toLowerCase();
  if (!q) return CITIES.slice(0, limit).map((c) => c.slug);
  return CITIES.map((c) => {
    const slugDist = levenshtein(q, c.slug);
    const nameDist = levenshtein(q, c.city.toLowerCase());
    const prefixBonus = c.slug.includes(q) || c.city.toLowerCase().includes(q) ? -5 : 0;
    return { slug: c.slug, score: Math.min(slugDist, nameDist) + prefixBonus };
  })
    .sort((a, b) => a.score - b.score)
    .slice(0, limit)
    .map((item) => item.slug);
}

function suggestStates(query: string, limit = 3): string[] {
  const q = query.trim().toUpperCase();
  const entries = Object.entries(STATE_BASELINES);
  return entries
    .map(([abbr, rec]) => {
      const d1 = levenshtein(q, abbr);
      const d2 = levenshtein(q.toLowerCase(), rec.name.toLowerCase());
      return { abbr: abbr.toLowerCase(), score: Math.min(d1, d2) };
    })
    .sort((a, b) => a.score - b.score)
    .slice(0, limit)
    .map((item) => item.abbr);
}

function resolveOrigin(env: Record<string, string | undefined>, url?: URL): string {
  if (env.CODES_ORIGIN) return env.CODES_ORIGIN.replace(/\/+$/, "");
  if (url && (url.hostname === "localhost" || url.hostname === "127.0.0.1")) {
    return url.origin;
  }
  return CODES_ORIGIN_DEFAULT;
}

function wantsMarkdown(request: Request): boolean {
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  return accept.includes("text/markdown") && !accept.includes("text/html");
}

function wantsJson(request: Request): boolean {
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  return accept.includes("application/json") && !accept.includes("text/html");
}

function jsonResponse(
  data: unknown,
  status = 200,
  cacheControl = CACHE_CONTROL_NEGOTIATED,
  extra?: Record<string, string>
): Response {
  const h = securityHeaders("application/json; charset=utf-8", cacheControl);
  h.set("Vary", "Accept");
  if (extra) {
    for (const [k, v] of Object.entries(extra)) h.set(k, v);
  }
  return new Response(JSON.stringify(data, null, 2), { status, headers: h });
}

function mdResponse(
  markdown: string,
  status = 200,
  cacheControl = CACHE_CONTROL_NEGOTIATED,
  extra?: Record<string, string>
): Response {
  const h = securityHeaders("text/markdown; charset=utf-8", cacheControl);
  h.set("Vary", "Accept");
  if (extra) {
    for (const [k, v] of Object.entries(extra)) h.set(k, v);
  }
  return new Response(markdown, { status, headers: h });
}

function htmlResponse(
  html: string,
  status = 200,
  cacheControl = CACHE_CONTROL_NEGOTIATED,
  extra?: Record<string, string>
): Response {
  const h = securityHeaders("text/html; charset=utf-8", cacheControl);
  h.set("Vary", "Accept");
  if (extra) {
    for (const [k, v] of Object.entries(extra)) h.set(k, v);
  }
  return new Response(html, { status, headers: h });
}

function notFoundResponse(pathname: string, isApi: boolean, origin: string): Response {
  if (isApi) {
    return jsonResponse(
      {
        error: `Resource not found at '${pathname}'.`,
        code: "NOT_FOUND",
        path: pathname,
        valid_endpoints: [
          "/api/v1/query",
          "/api/v1/solve",
          "/api/v1/compare",
          "/api/v1/address",
          "/mcp",
          "/.well-known/mcp.json",
          "/.well-known/agent-card.json",
          "/llms.txt",
          "/llms-full.txt",
          "/openapi.json",
        ],
        did_you_mean: ["/api/v1/query", "/api/v1/solve", "/api/v1/compare", "/api/v1/address"],
        retry_url: `${origin}/api/v1/query`,
        example_url: `${origin}/api/v1/solve?city=san-francisco&project_type=residential_solar&format=compact`,
        hint: "Use one of valid_endpoints on codes.specverify.dev, or inspect /openapi.json.",
      },
      404,
      "no-store"
    );
  }
  const body = `
    <div class="card">
      <h1>404 — Jurisdiction or Route Not Found</h1>
      <p>The path <code>${escapeHtml(pathname)}</code> does not match any verified city, state, or documentation route on <strong>codes.specverify.dev</strong>.</p>
      <p>Try browsing the <a href="/">25-city &amp; 50-state directory</a>, running the <a href="/solver">Code &amp; Permit Solver</a>, or comparing cities on <a href="/compare">Compare</a>.</p>
    </div>
  `;
  return htmlResponse(
    renderLayout("404 Not Found", "No matching building code jurisdiction.", body, origin, undefined, {
      canonicalPath: "/",
      robots: "noindex, nofollow",
    }),
    404,
    "no-store",
    { "X-Robots-Tag": "noindex, nofollow" }
  );
}

function solarBadgeHtml(status: boolean | "pilot"): string {
  if (status === true) return `<span class="badge badge-ok">SolarAPP+ Live</span>`;
  if (status === "pilot") return `<span class="badge badge-warn">SolarAPP+ Pilot</span>`;
  return `<span class="badge badge-muted">Custom Portal</span>`;
}

function solarStatusLabel(status: boolean | "pilot"): string {
  if (status === true) return "Yes (Live)";
  if (status === "pilot") return "Pilot";
  return "No (Custom Portal / Traditional Review)";
}

function renderStyles(): string {
  return `
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --ink: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --accent: #0369a1;
      --accent-soft: #e0f2fe;
      --ok-bg: #dcfce7;
      --ok-ink: #166534;
      --warn-bg: #fef3c7;
      --warn-ink: #92400e;
      --alert-bg: #fee2e2;
      --alert-ink: #991b1b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.55;
      font-size: 15px;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.88em; }
    .site-header {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .header-inner {
      max-width: 1140px;
      margin: 0 auto;
      padding: 12px 20px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand {
      font-weight: 700;
      font-size: 16px;
      color: var(--ink);
      letter-spacing: -0.01em;
    }
    .brand span { color: var(--accent); }
    nav.main-nav {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      font-size: 14px;
      font-weight: 500;
    }
    nav.main-nav a { color: var(--muted); }
    nav.main-nav a:hover { color: var(--ink); text-decoration: none; }
    main {
      max-width: 1140px;
      margin: 0 auto;
      padding: 24px 20px 48px;
    }
    h1 { font-size: 28px; line-height: 1.2; margin: 0 0 10px; letter-spacing: -0.02em; }
    h2 { font-size: 20px; margin: 28px 0 12px; letter-spacing: -0.01em; }
    h3 { font-size: 16px; margin: 18px 0 8px; }
    p { margin: 0 0 12px; }
    .subtitle { color: var(--muted); font-size: 15px; margin-bottom: 18px; }
    .atomic-box {
      background: var(--accent-soft);
      border: 1px solid #bae6fd;
      border-left: 4px solid var(--accent);
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 20px;
      font-size: 14px;
    }
    .alert-box {
      background: var(--warn-bg);
      border: 1px solid #fcd34d;
      border-left: 4px solid #d97706;
      border-radius: 8px;
      padding: 12px 16px;
      margin-bottom: 20px;
      font-size: 14px;
      color: #78350f;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin: 18px 0 24px;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
    }
    .kpi-val { font-size: 22px; font-weight: 700; color: var(--ink); }
    .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; margin-top: 2px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 18px;
    }
    .table-wrap {
      overflow-x: auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 24px;
    }
    table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
    th, td {
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }
    th {
      background: #f1f5f9;
      font-weight: 600;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      white-space: nowrap;
    }
    tr:last-child td { border-bottom: none; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 600;
      white-space: nowrap;
    }
    .badge-ok { background: var(--ok-bg); color: var(--ok-ink); }
    .badge-warn { background: var(--warn-bg); color: var(--warn-ink); }
    .badge-alert { background: var(--alert-bg); color: var(--alert-ink); }
    .badge-muted { background: #e2e8f0; color: #334155; }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
      align-items: end;
    }
    label { display: block; font-size: 12.5px; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
    select, input[type="text"], input[type="email"] {
      width: 100%;
      padding: 9px 10px;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      font-size: 14px;
      background: #fff;
      color: var(--ink);
    }
    button, .btn {
      display: inline-block;
      background: var(--accent);
      color: #fff;
      border: none;
      border-radius: 6px;
      padding: 9px 16px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
    }
    button:hover, .btn:hover { background: #075985; text-decoration: none; }
    .btn-outline {
      background: transparent;
      color: var(--accent);
      border: 1px solid var(--accent);
    }
    .btn-outline:hover { background: var(--accent-soft); }
    .cta-banner {
      background: #0f172a;
      color: #f8fafc;
      border-radius: 10px;
      padding: 18px 20px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      margin: 22px 0;
    }
    .cta-banner p { margin: 4px 0 0; color: #cbd5e1; font-size: 13.5px; }
    .cta-banner .btn { background: #38bdf8; color: #0f172a; }
    .cta-banner .btn:hover { background: #7dd3fc; }
    .trap-list { padding-left: 18px; margin: 8px 0; }
    .trap-list li { margin-bottom: 6px; }
    .source-list { padding-left: 18px; font-size: 13px; color: var(--muted); word-break: break-all; }
    .site-footer {
      border-top: 1px solid var(--border);
      background: var(--surface);
      padding: 20px;
      font-size: 13px;
      color: var(--muted);
    }
    .footer-inner {
      max-width: 1140px;
      margin: 0 auto;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 12px;
    }
    .delta-row { background: #fefce8; }
  `;
}

function renderLayout(
  title: string,
  description: string,
  bodyHtml: string,
  origin: string,
  jsonLd?: Record<string, unknown>,
  meta?: { canonicalPath?: string; robots?: string }
): string {
  const ldTag = jsonLd
    ? `<script type="application/ld+json">${JSON.stringify(jsonLd).replace(/</g, "\\u003c")}</script>`
    : "";
  const canonicalTag = meta?.canonicalPath
    ? `<link rel="canonical" href="${escapeHtml(origin + meta.canonicalPath)}" />`
    : "";
  const robotsTag = meta?.robots
    ? `<meta name="robots" content="${escapeHtml(meta.robots)}" />`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} | SpecVerify Building Codes</title>
  <meta name="description" content="${escapeHtml(description)}" />
  ${canonicalTag}
  ${robotsTag}
  <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
  <link rel="llms-txt" href="${escapeHtml(origin)}/llms.txt" />
  <style>${renderStyles()}</style>
  ${ldTag}
</head>
<body>
  <header class="site-header">
    <div class="header-inner">
      <a class="brand" href="/">SpecVerify <span>Codes</span></a>
      <nav class="main-nav" aria-label="Primary">
        <a href="/#cities">Cities</a>
        <a href="/#states">States</a>
        <a href="/solver">Solver</a>
        <a href="/compare">Compare</a>
        <a href="/about">About</a>
        <a href="/contact">Contact</a>
      </nav>
    </div>
  </header>
  <main>
    ${bodyHtml}
  </main>
  <footer class="site-footer">
    <div class="footer-inner">
      <div>
        <strong>SpecVerify Building Codes &amp; AHJ Index</strong> · Verified ${VERIFIED_AT} · Published by <a href="https://specverify.dev">SpecVerify Media</a>
      </div>
      <div>
        <a href="/about">Methodology</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="/contact">Contact</a>
      </div>
    </div>
  </footer>
</body>
</html>`;
}

interface SolverEvaluation {
  jurisdiction: string;
  state: string;
  city_slug: string | null;
  ahj_name: string;
  ahj_url: string;
  project_type: ProjectType;
  project_label: string;
  codes: {
    ibc: string;
    irc: string;
    iecc: string;
    ashrae_90_1: string;
    nec: string;
  };
  solarapp_eligible: boolean | "pilot" | "n/a";
  solar_portal_note: string;
  upcoming_transition: string | null;
  amendment_traps: string[];
  disqualified_with_reason: string[];
  verified_at: string;
  source_urls: string[];
}

function evaluateCityProject(city: CityCodeRecord, projectType: ProjectType): SolverEvaluation {
  const traps: string[] = [];
  const disqualified: string[] = [];
  const tags = new Set(city.amendment_tags);

  if (city.upcoming_transition) {
    traps.push(`TRANSITION ALERT: ${city.upcoming_transition}`);
  }

  if (projectType === "residential_solar") {
    if (city.solarapp_adopted === false) {
      disqualified.push(`SolarAPP+ instant automated permitting is NOT adopted by ${city.ahj_name}. ${city.solar_portal_note}`);
    } else if (city.solarapp_adopted === "pilot") {
      traps.push(`SolarAPP+ is in pilot scope only; verify address eligibility before quoting instant turnaround.`);
    }
    if (tags.has("hvhz")) {
      disqualified.push("Prescriptive/instant wind-load tables disqualified in HVHZ; PE-stamped 175+ mph uplift calculations and Miami-Dade NOA approvals mandatory.");
    }
    if (tags.has("pe_stamp_solar")) {
      traps.push("Requires licensed PE/RA structural/electrical stamped plans due to high-density roof access or rowhouse wind/dead-load rules.");
    }
    if (tags.has("fdny_roof_access")) {
      traps.push("FDNY rooftop access pathways and clear perimeter setback compliance strictly audited at plan check.");
    }
    if (tags.has("emt_conduit")) {
      disqualified.push("NM-B (Romex) / non-metallic residential PV branch runs prohibited inside Chicago Title 14E jurisdiction; EMT or rigid metal conduit required.");
    }
    if (tags.has("solar_utility_gate")) {
      traps.push("Municipal/utility interconnection approval is separate from AHJ permit issuance and frequently controls export tariff economics.");
    }
    if (tags.has("snow_load")) {
      traps.push("High ground/roof snow loads govern racking span and truss reinforcement checks.");
    }
    if (tags.has("title_24")) {
      traps.push("2025 CA Title 24 Part 6 uses Long-Term System Cost (LSC); verify whether local utility is CPUC NEM 3.0 or municipal (LADWP/SMUD).");
    }
    if (tags.has("historic_rowhouse")) {
      traps.push("Historic district overlays can restrict or prohibit street-facing rooftop PV panels.");
    }
  } else if (projectType === "commercial_ti") {
    if (tags.has("electrification_mandate")) {
      traps.push("Local electrification/carbon mandates restrict new fossil-fuel HVAC or trigger heat-pump replacement evaluations.");
    }
    if (tags.has("custom_code")) {
      traps.push("Custom municipal building/plumbing/electrical code overrides standard ICC/IPC/NEC assumptions.");
    }
    if (tags.has("emt_conduit")) {
      disqualified.push("MC/AC/NM shortcuts restricted under Chicago Title 14E; metal conduit (EMT/RMC/IMC) required for commercial TI wiring.");
    }
    if (tags.has("dual_agency_ahj")) {
      traps.push("Split AHJ workflow: zoning/land-development and building/MEP enforcement sit in separate agencies.");
    }
    if (tags.has("seismic_ca") || tags.has("seismic_pnw")) {
      traps.push("High Seismic Design Category (D/E) triggers nonstructural MEP bracing and potential seismic/URM retrofit review.");
    }
    if (tags.has("hvhz")) {
      traps.push("HVHZ impact glazing, storefront assemblies, and exterior penetrations require Miami-Dade NOA / Florida Product Approval.");
    }
    if (city.state === "TX") {
      traps.push("Commercial projects exceeding $50,000 require Texas Accessibility Standards (TAS) registration and inspection via TDLR.");
    }
    if (city.slug === "philadelphia") {
      traps.push("PA accessibility exception: verify against 2018 IBC Chapter 11 and ANSI A117.1-2009 per Commonwealth Court ruling.");
    }
    if (city.slug === "new-york-city") {
      traps.push("2025 NYCECC (eff. Mar 30, 2026) enforces thermal-bridge psi/chi documentation and removes automatic historic energy exemptions.");
    }
  } else if (projectType === "adu") {
    if (tags.has("custom_code")) {
      disqualified.push("Standalone IRC is NOT adopted; ADU/small residential scope must comply with custom municipal Building Code provisions.");
    }
    if (tags.has("adu_streamlined")) {
      traps.push("State/local ministerial ADU reforms streamline setbacks and parking, but utility capacity, fire access, and coastal/historic overlays still apply.");
    }
    if (tags.has("wildfire_wui")) {
      traps.push("WUI brush-zone designation adds Class A roof, ignition-resistant siding, and defensible-space requirements.");
    }
    if (tags.has("floodplain_strict")) {
      traps.push("Strict local floodplain freeboard ordinances govern finished floor and MEP equipment elevation.");
    }
    if (tags.has("expansive_clay")) {
      traps.push("Expansive clay soils typically require geotechnical report and PE-stamped foundation design.");
    }
    if (tags.has("snow_load")) {
      traps.push("Frost-depth footing minimums (24–60 in.) and snow loads heavily impact detached ADU foundation/roof budgets.");
    }
    if (tags.has("title_24")) {
      traps.push("CA AB 130 (Oct 2025 – Jun 2031) freezes new local residential reach codes, while 2025 Title 24 statewide heat-pump baseline remains active.");
    }
  } else if (projectType === "ev_charger") {
    if (tags.has("emt_conduit")) {
      disqualified.push("Non-metallic Romex/NM-B feeder runs disqualified under Chicago Title 14E; metal conduit required.");
    }
    if (tags.has("ev_ready")) {
      traps.push("Local EV-ready / CALGreen / Stretch Code mandates trigger conduit, panel capacity, or load-management pre-wiring on new construction and major parking alterations.");
    }
    if (city.nec_edition.includes("2026 NEC")) {
      traps.push("2026 NEC enforces updated GFCI, load-calculation, and EV supply equipment (Article 625) rules.");
    }
    if (city.nec_edition.includes("2014 NEC")) {
      disqualified.push("Legacy 2014 NEC lacks modern EV/ESS Article 625/706 updates — verify AHJ written acceptance for dynamic load management systems.");
    }
    if (city.slug === "new-york-city") {
      traps.push("Installations >=1,000 kVA or >600V require DOB Electrical Plan Review (EPR) by an NYS PE/RA.");
    }
    if (city.state === "TX" && city.slug !== "austin" && city.slug !== "houston") {
      traps.push("Reconcile local 2023 NEC ordinance against TX TDLR statewide 2026 NEC enforcement (eff. Sep 1, 2026) before pulling electrical permit.");
    }
  } else if (projectType === "heat_pump") {
    if (tags.has("electrification_mandate")) {
      traps.push("Jurisdiction enforces aggressive electrification/decarbonization mandates (heat-pump baseline or HVAC end-of-life replacement rules).");
    }
    if (tags.has("title_24")) {
      traps.push("2025 CA Title 24 Part 6 (eff. Jan 1, 2026) establishes heat-pump space/water heating as residential baseline and transitions HERS to ECC.");
    }
    if (tags.has("snow_load")) {
      traps.push("Cold-climate sizing (-20°F to 0°F design temp), elevated snow stands, and condensate defrost drainage protection are required.");
    }
    if (tags.has("stretch_code")) {
      traps.push("MA Specialized Opt-In Stretch Code (225 CMR) sets strict HERS / envelope / fossil-fuel pre-wiring rules.");
    }
    if (tags.has("historic_rowhouse")) {
      traps.push("Historic commission review may prohibit visible exterior condensers or street-facing line-set covers.");
    }
    if (tags.has("emt_conduit")) {
      traps.push("New 240V heat-pump circuits must use metal conduit (EMT/RMC) under Chicago Title 14E.");
    }
  }

  // Always include top city-specific amendments so zero insight is lost
  for (const note of city.key_local_amendments) {
    if (!traps.includes(note)) traps.push(note);
  }

  return {
    jurisdiction: `${city.city}, ${city.state}`,
    state: city.state,
    city_slug: city.slug,
    ahj_name: city.ahj_name,
    ahj_url: city.ahj_url,
    project_type: projectType,
    project_label: PROJECT_TYPE_LABELS[projectType],
    codes: {
      ibc: city.ibc_edition,
      irc: city.irc_edition,
      iecc: city.iecc_edition,
      ashrae_90_1: city.ashrae_90_1_edition,
      nec: city.nec_edition,
    },
    solarapp_eligible: projectType === "residential_solar" ? city.solarapp_adopted : "n/a",
    solar_portal_note: city.solar_portal_note,
    upcoming_transition: city.upcoming_transition,
    amendment_traps: traps,
    disqualified_with_reason: disqualified,
    verified_at: city.verified_at,
    source_urls: city.source_urls,
  };
}

function evaluateStateProject(abbr: string, rec: StateBaselineRecord, projectType: ProjectType): SolverEvaluation {
  const citiesInState = CITIES.filter((c) => c.state === abbr);
  const traps: string[] = [
    `State baseline only — local municipal/county amendments override statewide minimums where permitted (FEMA BCAT tier: ${rec.fema_tier}).`,
  ];
  const disqualified: string[] = [];

  if (rec.ibc.toLowerCase().includes("home rule") || rec.irc.toLowerCase().includes("home rule")) {
    disqualified.push(`${rec.name} is a Home Rule state without a single mandatory statewide ${projectType === "commercial_ti" ? "IBC" : "IRC"} edition; verify exact municipal AHJ.`);
  }
  if (projectType === "residential_solar") {
    traps.push("SolarAPP+ adoption is determined at the municipal/county AHJ level; check gosolarapp.org or city portal.");
  }
  if (citiesInState.length > 0) {
    traps.push(`Tracked major AHJs in ${rec.name}: ${citiesInState.map((c) => `${c.city} (/city/${c.slug})`).join(", ")}.`);
  }

  return {
    jurisdiction: `${rec.name} (State Baseline)`,
    state: abbr,
    city_slug: null,
    ahj_name: `${rec.name} State Baseline (verify local AHJ)`,
    ahj_url: rec.source_url,
    project_type: projectType,
    project_label: PROJECT_TYPE_LABELS[projectType],
    codes: {
      ibc: rec.ibc,
      irc: rec.irc,
      iecc: rec.iecc,
      ashrae_90_1: "See state DOE BECP portal",
      nec: rec.nec,
    },
    solarapp_eligible: "n/a",
    solar_portal_note: "SolarAPP+ is adopted locally by individual municipalities/counties, not statewide.",
    upcoming_transition: abbr === "FL" ? "9th Ed. 2026 FBC takes effect Dec 31, 2026." : abbr === "DC" ? "All-electric mandate eff. Jan 1, 2027." : null,
    amendment_traps: traps,
    disqualified_with_reason: disqualified,
    verified_at: VERIFIED_AT,
    source_urls: [rec.source_url, ...DATA.metadata.primary_sources.slice(0, 3)],
  };
}

function compactSolver(ev: SolverEvaluation): Record<string, unknown> {
  return {
    jurisdiction: ev.jurisdiction,
    project_type: ev.project_type,
    codes: {
      ibc: ev.codes.ibc,
      irc: ev.codes.irc,
      iecc: ev.codes.iecc,
      nec: ev.codes.nec,
    },
    solarapp_eligible: ev.solarapp_eligible,
    disqualified_with_reason: ev.disqualified_with_reason,
    top_traps: ev.amendment_traps.slice(0, 4),
    verified_at: ev.verified_at,
  };
}

function renderCityMarkdown(city: CityCodeRecord, origin: string): string {
  const lines = [
    `# ${city.city}, ${city.state} — Building Codes & AHJ Profile`,
    ``,
    `> **Verified:** ${city.verified_at} · **AHJ:** ${city.ahj_name} (${city.ahj_url}) · **County:** ${city.county}`,
    ``,
  ];
  if (city.upcoming_transition) {
    lines.push(`**⚠️ Upcoming Code Transition:** ${city.upcoming_transition}`, ``);
  }
  lines.push(
    `## Active Code Editions`,
    `- **IBC (Commercial):** ${city.ibc_edition}`,
    `- **IRC (Residential):** ${city.irc_edition}`,
    `- **IECC (Energy):** ${city.iecc_edition}`,
    `- **ASHRAE 90.1:** ${city.ashrae_90_1_edition}`,
    `- **NEC (Electrical):** ${city.nec_edition}`,
    `- **SolarAPP+ Adopted:** ${solarStatusLabel(city.solarapp_adopted)}`,
    `- **Solar Permitting Note:** ${city.solar_portal_note}`,
    ``,
    `## Key Local Amendments & Permit Traps`,
    ...city.key_local_amendments.map((a) => `- ${a}`),
    ``,
    `## Primary Sources`,
    ...city.source_urls.map((u) => `- ${u}`),
    ``,
    `## Machine Endpoints`,
    `- Solver (Residential Solar): ${origin}/api/v1/solve?city=${city.slug}&project_type=residential_solar&format=compact`,
    `- Compare JSON: POST ${origin}/api/v1/compare`,
    `- Web Page: ${origin}/city/${city.slug}`,
  );
  return lines.join("\n") + "\n";
}

function renderStateMarkdown(abbr: string, rec: StateBaselineRecord, origin: string): string {
  const citiesInState = CITIES.filter((c) => c.state === abbr);
  const lines = [
    `# ${rec.name} (${abbr}) — Statewide Building Code Baseline`,
    ``,
    `> **Verified:** ${VERIFIED_AT} · **FEMA BCAT Tier:** ${rec.fema_tier}`,
    ``,
    `- **IBC (Commercial):** ${rec.ibc}`,
    `- **IRC (Residential):** ${rec.irc}`,
    `- **IECC (Energy):** ${rec.iecc}`,
    `- **NEC (Electrical):** ${rec.nec}`,
    `- **Primary Source:** ${rec.source_url}`,
    ``,
  ];
  if (citiesInState.length > 0) {
    lines.push(`## Tracked Major AHJs in ${rec.name}`);
    for (const c of citiesInState) {
      lines.push(`- [${c.city}](${origin}/city/${c.slug}.md): ${c.ahj_name} (SolarAPP+: ${solarStatusLabel(c.solarapp_adopted)})`);
    }
    lines.push(``);
  }
  lines.push(`- Solver API: ${origin}/api/v1/solve?state=${abbr.toLowerCase()}&project_type=commercial_ti`);
  return lines.join("\n") + "\n";
}

export function buildCodesLlmsFullTxt(origin: string): string {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const stateRows = Object.entries(STATE_BASELINES)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(
      ([abbr, rec]) =>
        `| ${abbr} | ${rec.name} | ${rec.ibc} | ${rec.irc} | ${rec.iecc} | ${rec.nec} | ${rec.fema_tier} |`
    )
    .join("\n");

  const header = [
    `# SpecVerify Municipal Building Codes & AHJ Index — Complete Corpus`,
    ``,
    `> Verified: ${VERIFIED_AT} | Curated Major AHJs: ${CITIES.length} | State & DC Baselines: ${Object.keys(STATE_BASELINES).length} | Nationwide Address Resolution: 30,467 FEMA BCAT Jurisdictions | License: CC-BY-4.0`,
    `> Informational reference only; not legal, architectural, or engineering-stamp advice. Confirm final adopted editions and local amendments with the governing AHJ.`,
    ``,
    `## Machine Endpoints`,
    `- **Street Address Resolver (30,467 FEMA BCAT + 25 curated AHJs):** ${cleanOrigin}/api/v1/address`,
    `- **Deterministic Query API:** ${cleanOrigin}/api/v1/query`,
    `- **Project-Type Code & Permit Solver (with Ed25519 attestation):** ${cleanOrigin}/api/v1/solve`,
    `- **Multi-City Delta Compare:** POST ${cleanOrigin}/api/v1/compare`,
    `- **Streamable HTTP MCP:** POST ${cleanOrigin}/mcp`,
    `- **MCP Manifest:** ${cleanOrigin}/.well-known/mcp.json`,
    `- **A2A Agent Card:** ${cleanOrigin}/.well-known/agent-card.json`,
    `- **Public Ed25519 JWKS:** ${cleanOrigin}/.well-known/specverify-jwks.json`,
    `- **OpenAPI 3.1:** ${cleanOrigin}/openapi.json`,
    ``,
    `## 50-State + DC Building Code Baselines`,
    ``,
    `| State | Name | IBC | IRC | IECC | NEC | FEMA BCAT Tier |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- | :--- |`,
    stateRows,
    ``,
    `---`,
    ``,
  ].join("\n");

  const cityCorpus = CITIES.map((c) => renderCityMarkdown(c, cleanOrigin).trim()).join("\n\n---\n\n");
  return `${header}${cityCorpus}\n`;
}

function renderHomeMarkdown(origin: string): string {
  const solarLive = CITIES.filter((c) => c.solarapp_adopted === true).map((c) => c.city);
  const lines = [
    `# SpecVerify Municipal Building Codes & AHJ Index`,
    ``,
    `> Late-2026 / entering-2027 primary-source lookup covering **${CITIES.length} major US cities/counties** and **50 states + DC** baseline IBC, IRC, IECC, ASHRAE 90.1, NEC, local amendment traps, and NREL SolarAPP+ eligibility. Verified ${VERIFIED_AT}.`,
    ``,
    `- **SolarAPP+ Live in tracked major cities (${solarLive.length}/${CITIES.length}):** ${solarLive.join(", ")}`,
    `- **Imminent Cutoffs:** Miami-Dade 9th Ed. FBC (Dec 31, 2026); Washington, D.C. all-electric mandate (Jan 1, 2027).`,
    ``,
    `## Major US Cities & Counties (${CITIES.length})`,
    `| City | State | IBC | IECC | NEC | SolarAPP+ |`,
    `| --- | --- | --- | --- | --- | --- |`,
    ...CITIES.map(
      (c) =>
        `| [${c.city}](${origin}/city/${c.slug}.md) | ${c.state} | ${c.ibc_edition} | ${c.iecc_edition} | ${c.nec_edition} | ${c.solarapp_adopted === true ? "Yes" : c.solarapp_adopted === "pilot" ? "Pilot" : "No"} |`
    ),
    ``,
    `## API & MCP`,
    `- Query: ${origin}/api/v1/query?q=miami`,
    `- Solve: ${origin}/api/v1/solve?city=san-francisco&project_type=residential_solar&format=compact`,
    `- Compare: POST ${origin}/api/v1/compare`,
    `- MCP: POST ${origin}/mcp`,
  ];
  return lines.join("\n") + "\n";
}

function renderDossierBanner(): string {
  return `
    <div class="cta-banner">
      <div>
        <strong>Need a Parcel-Specific Compliance Brief?</strong>
        <p>$29 Timestamped Primary-Source Address Building-Code &amp; AHJ Compliance Brief (PDF) — Early Access (currently $0 waitlist, no payment collected).</p>
      </div>
      <a class="btn" href="/dossier-request">Request Early Access ($0)</a>
    </div>
  `;
}

function renderHomePage(origin: string): string {
  const solarCount = CITIES.filter((c) => c.solarapp_adopted === true).length;
  const nec2026Count = CITIES.filter((c) => c.nec_edition.includes("2026 NEC")).length;
  const transitionCount = CITIES.filter((c) => c.upcoming_transition !== null).length;
  const stateEntries = Object.entries(STATE_BASELINES).sort((a, b) => a[1].name.localeCompare(b[1].name));

  const cityRows = CITIES.map((c) => {
    const trFlag = c.upcoming_transition
      ? `<span class="badge badge-alert" style="margin-left:6px">Transition</span>`
      : "";
    return `
      <tr>
        <td><strong><a href="/city/${c.slug}">${escapeHtml(c.city)}</a></strong>${trFlag}<div style="font-size:12px;color:var(--muted)">${escapeHtml(c.ahj_name)}</div></td>
        <td><a href="/state/${c.state.toLowerCase()}">${c.state}</a></td>
        <td>${escapeHtml(c.ibc_edition)}</td>
        <td>${escapeHtml(c.irc_edition)}</td>
        <td>${escapeHtml(c.iecc_edition)}</td>
        <td>${escapeHtml(c.nec_edition)}</td>
        <td>${solarBadgeHtml(c.solarapp_adopted)}</td>
      </tr>
    `;
  }).join("");

  const stateRows = stateEntries
    .map(
      ([abbr, rec]) => `
      <tr>
        <td><strong><a href="/state/${abbr.toLowerCase()}">${escapeHtml(rec.name)} (${abbr})</a></strong></td>
        <td>${escapeHtml(rec.ibc)}</td>
        <td>${escapeHtml(rec.irc)}</td>
        <td>${escapeHtml(rec.iecc)}</td>
        <td>${escapeHtml(rec.nec)}</td>
        <td><span class="badge badge-muted">${escapeHtml(rec.fema_tier)}</span></td>
      </tr>
    `
    )
    .join("");

  const body = `
    <h1>US Municipal Building Code &amp; AHJ Index</h1>
    <p class="subtitle">Late-2026 / entering-2027 edition matrix across 25 major US cities/counties and all 50 states + DC. Zero client-side JS, deterministic API, primary-source cited.</p>

    <div class="atomic-box">
      <strong>Direct Answer (${VERIFIED_AT}):</strong> Building code enforcement in the United States is fragmented across municipal Authorities Having Jurisdiction (AHJs), state baselines, and Home Rule cities. Among the <strong>25 major US markets</strong> tracked here, <strong>${solarCount} cities</strong> (San Francisco, Sacramento, Houston, Phoenix, Denver) run live <strong>NREL SolarAPP+</strong> automated permitting, while major hubs like Los Angeles (PermitLA), San Jose (SJPermits), San Diego (DSD), and Las Vegas use proprietary portals. Entering 2027, watch two imminent statutory cutoffs: <strong>Miami-Dade / Florida 9th Ed. FBC</strong> (effective Dec 31, 2026) and <strong>Washington, D.C. all-electric / 2024 IECC eq. mandate</strong> (effective Jan 1, 2027).
    </div>

    <div class="alert-box">
      <strong>Imminent Late-2026 / Early-2027 Code Cutoffs:</strong>
      Miami-Dade RER cuts off 8th Ed. FBC submissions at 4:00 PM Dec 30, 2026 ahead of the <strong>9th Ed. (2026) FBC</strong> (2024 I-Codes + 2023 NEC) on <strong>Dec 31, 2026</strong>.
      <strong>Washington, D.C.</strong> mandates all-electric heating for new commercial / &ge;4-story multifamily &amp; additions &gt;10,000 sq ft on <strong>Jan 1, 2027</strong> (12-code overhaul comments close Jan 18, 2027).
      Recently enacted in 2026: CA 2025 Title 24 + AB 130, NYC 2025 NYCECC (Mar 30), Chicago Title 14N Phase 3 (Dec 1), and 2026 NEC in TX (TDLR Sep 1), MN (Aug 17), OR (Oct 1), MA (Apr 24), and Denver.
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-val">${CITIES.length}</div><div class="kpi-label">Major US Cities / AHJs</div></div>
      <div class="kpi"><div class="kpi-val">${stateEntries.length}</div><div class="kpi-label">States + DC Baselines</div></div>
      <div class="kpi"><div class="kpi-val">${solarCount} / ${CITIES.length}</div><div class="kpi-label">SolarAPP+ Live Cities</div></div>
      <div class="kpi"><div class="kpi-val">${nec2026Count}</div><div class="kpi-label">2026 NEC Major Cities</div></div>
      <div class="kpi"><div class="kpi-val">${transitionCount}</div><div class="kpi-label">Active Transition Alerts</div></div>
    </div>

    <div class="card">
      <h2 style="margin-top:0">Instant Code &amp; Permit Solver</h2>
      <form method="get" action="/solver">
        <div class="form-grid">
          <div>
            <label for="city">City / County AHJ</label>
            <select id="city" name="city">
              <option value="">— Select a city —</option>
              ${CITIES.map((c) => `<option value="${c.slug}">${escapeHtml(c.city)}, ${c.state}</option>`).join("")}
            </select>
          </div>
          <div>
            <label for="state">Or State Baseline</label>
            <select id="state" name="state">
              <option value="">— Optional state —</option>
              ${stateEntries.map(([abbr, rec]) => `<option value="${abbr.toLowerCase()}">${escapeHtml(rec.name)} (${abbr})</option>`).join("")}
            </select>
          </div>
          <div>
            <label for="project_type">Project Type</label>
            <select id="project_type" name="project_type">
              ${PROJECT_TYPES.map((pt) => `<option value="${pt}">${escapeHtml(PROJECT_TYPE_LABELS[pt])}</option>`).join("")}
            </select>
          </div>
          <div>
            <button type="submit" style="width:100%">Check Codes &amp; Traps</button>
          </div>
        </div>
      </form>
    </div>

    <h2 id="cities">${CITIES.length} Major US Cities &amp; Counties</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>City / AHJ</th>
            <th>ST</th>
            <th>IBC (Commercial)</th>
            <th>IRC (Residential)</th>
            <th>IECC (Energy)</th>
            <th>NEC (Electrical)</th>
            <th>SolarAPP+</th>
          </tr>
        </thead>
        <tbody>${cityRows}</tbody>
      </table>
    </div>

    ${renderDossierBanner()}

    <h2 id="states">All 50 US States + DC Baseline Matrix</h2>
    <p class="subtitle">Statewide minimum codes per FEMA BCAT, US DOE BECP (<code>energycodes.gov</code>), NFPA NEC maps, and state building boards. Home Rule states delegate code adoption to local cities and counties.</p>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>State / District</th>
            <th>IBC Baseline</th>
            <th>IRC Baseline</th>
            <th>IECC / Energy Baseline</th>
            <th>NEC Baseline</th>
            <th>FEMA BCAT Tier</th>
          </tr>
        </thead>
        <tbody>${stateRows}</tbody>
      </table>
    </div>
  `;

  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "Dataset",
    name: "SpecVerify US Municipal Building Code & AHJ Index",
    description: DATA.metadata.cycle_note,
    url: `${origin}/`,
    dateModified: VERIFIED_AT,
    creator: { "@type": "Organization", name: "SpecVerify Media", url: "https://specverify.dev" },
    license: "https://codes.specverify.dev/terms",
  };

  return renderLayout(
    "US Municipal Building Code & AHJ Index (2026–2027)",
    "Primary-source IBC, IRC, IECC, ASHRAE 90.1, NEC, and SolarAPP+ adoption index across 25 major US cities and all 50 states + DC.",
    body,
    origin,
    jsonLd,
    { canonicalPath: "/" }
  );
}

function renderCityPage(city: CityCodeRecord, origin: string): string {
  const stateRec = STATE_BASELINES[city.state];
  const transitionHtml = city.upcoming_transition
    ? `<div class="alert-box"><strong>Upcoming Code Transition:</strong> ${escapeHtml(city.upcoming_transition)}</div>`
    : "";

  const body = `
    <p style="font-size:13px;color:var(--muted)"><a href="/">← All Cities &amp; States</a> · <a href="/state/${city.state.toLowerCase()}">${escapeHtml(stateRec ? stateRec.name : city.state)} Baseline</a> · <a href="/city/${city.slug}.md">Markdown mirror</a></p>
    <h1>${escapeHtml(city.city)}, ${city.state} — Building Codes &amp; AHJ</h1>
    <p class="subtitle">${escapeHtml(city.ahj_name)} · ${escapeHtml(city.county)} · Verified ${city.verified_at}</p>

    ${transitionHtml}

    <div class="atomic-box">
      <strong>Direct Answer:</strong> ${escapeHtml(city.city)} is enforced by <strong>${escapeHtml(city.ahj_name)}</strong> under <strong>${escapeHtml(city.ibc_edition)}</strong>, <strong>${escapeHtml(city.iecc_edition)}</strong>, and <strong>${escapeHtml(city.nec_edition)}</strong>. Automated <strong>SolarAPP+</strong> permitting is <strong>${solarStatusLabel(city.solarapp_adopted)}</strong>.
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Standard / Attribute</th><th>Active Edition / Status</th></tr></thead>
        <tbody>
          <tr><td><strong>AHJ Portal</strong></td><td><a href="${escapeHtml(city.ahj_url)}" rel="noopener noreferrer">${escapeHtml(city.ahj_name)}</a></td></tr>
          <tr><td><strong>IBC (Commercial)</strong></td><td>${escapeHtml(city.ibc_edition)}</td></tr>
          <tr><td><strong>IRC (Residential)</strong></td><td>${escapeHtml(city.irc_edition)}</td></tr>
          <tr><td><strong>IECC (Energy)</strong></td><td>${escapeHtml(city.iecc_edition)}</td></tr>
          <tr><td><strong>ASHRAE 90.1</strong></td><td>${escapeHtml(city.ashrae_90_1_edition)}</td></tr>
          <tr><td><strong>NEC (Electrical)</strong></td><td>${escapeHtml(city.nec_edition)}</td></tr>
          <tr><td><strong>SolarAPP+ Eligibility</strong></td><td>${solarBadgeHtml(city.solarapp_adopted)} — ${escapeHtml(city.solar_portal_note)}</td></tr>
          <tr><td><strong>Verified Date</strong></td><td><code>${city.verified_at}</code></td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2 style="margin-top:0">Key Local Amendments &amp; Permit Traps</h2>
      <ul class="trap-list">
        ${city.key_local_amendments.map((a) => `<li>${escapeHtml(a)}</li>`).join("")}
      </ul>
    </div>

    <div class="card">
      <h2 style="margin-top:0">Run Project-Specific Solver for ${escapeHtml(city.city)}</h2>
      <p style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:0">
        ${PROJECT_TYPES.map(
          (pt) =>
            `<a class="btn btn-outline" href="/solver?city=${city.slug}&amp;project_type=${pt}">${escapeHtml(PROJECT_TYPE_LABELS[pt])}</a>`
        ).join("")}
        <a class="btn" href="/compare?cities=${city.slug},los-angeles,miami-dade">Compare vs. LA &amp; Miami-Dade</a>
      </p>
    </div>

    ${renderDossierBanner()}

    <h2>Primary Sources</h2>
    <ul class="source-list">
      ${city.source_urls.map((u) => `<li><a href="${escapeHtml(u)}" rel="noopener noreferrer">${escapeHtml(u)}</a></li>`).join("")}
    </ul>
  `;

  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "GovernmentService",
    name: `${city.city}, ${city.state} Building Code Enforcement`,
    provider: { "@type": "GovernmentOrganization", name: city.ahj_name, url: city.ahj_url },
    areaServed: `${city.city}, ${city.state}`,
    url: `${origin}/city/${city.slug}`,
  };

  return renderLayout(
    `${city.city}, ${city.state} Building Codes (IBC/IRC/IECC/NEC)`,
    `Verified late-2026 building codes, AHJ, local amendments, and SolarAPP+ status for ${city.city}, ${city.state}.`,
    body,
    origin,
    jsonLd,
    { canonicalPath: `/city/${city.slug}` }
  );
}

function renderStatePage(abbr: string, rec: StateBaselineRecord, origin: string): string {
  const citiesInState = CITIES.filter((c) => c.state === abbr);
  const citySection =
    citiesInState.length > 0
      ? `<h2>Tracked Major Cities in ${escapeHtml(rec.name)}</h2>
         <div class="table-wrap"><table>
           <thead><tr><th>City / AHJ</th><th>IBC</th><th>IECC</th><th>NEC</th><th>SolarAPP+</th></tr></thead>
           <tbody>${citiesInState
             .map(
               (c) => `<tr>
                 <td><strong><a href="/city/${c.slug}">${escapeHtml(c.city)}</a></strong><div style="font-size:12px;color:var(--muted)">${escapeHtml(c.ahj_name)}</div></td>
                 <td>${escapeHtml(c.ibc_edition)}</td>
                 <td>${escapeHtml(c.iecc_edition)}</td>
                 <td>${escapeHtml(c.nec_edition)}</td>
                 <td>${solarBadgeHtml(c.solarapp_adopted)}</td>
               </tr>`
             )
             .join("")}</tbody>
         </table></div>`
      : `<div class="card"><p>No major municipal AHJ profile is currently tracked inside ${escapeHtml(rec.name)}. Use the state baseline above and confirm parcel-level local amendments directly with the city or county building department.</p></div>`;

  const body = `
    <p style="font-size:13px;color:var(--muted)"><a href="/#states">← All 50 States + DC</a> · <a href="/state/${abbr.toLowerCase()}.md">Markdown mirror</a></p>
    <h1>${escapeHtml(rec.name)} (${abbr}) — Building Code Baseline</h1>
    <p class="subtitle">FEMA BCAT Tier: <strong>${escapeHtml(rec.fema_tier)}</strong> · Verified ${VERIFIED_AT}</p>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Model Code</th><th>Statewide Baseline</th></tr></thead>
        <tbody>
          <tr><td><strong>IBC (Commercial)</strong></td><td>${escapeHtml(rec.ibc)}</td></tr>
          <tr><td><strong>IRC (Residential)</strong></td><td>${escapeHtml(rec.irc)}</td></tr>
          <tr><td><strong>IECC / Energy</strong></td><td>${escapeHtml(rec.iecc)}</td></tr>
          <tr><td><strong>NEC (Electrical)</strong></td><td>${escapeHtml(rec.nec)}</td></tr>
          <tr><td><strong>FEMA BCAT Tier</strong></td><td><span class="badge badge-muted">${escapeHtml(rec.fema_tier)}</span></td></tr>
          <tr><td><strong>Primary Source</strong></td><td><a href="${escapeHtml(rec.source_url)}" rel="noopener noreferrer">${escapeHtml(rec.source_url)}</a></td></tr>
        </tbody>
      </table>
    </div>

    ${citySection}
    ${renderDossierBanner()}
  `;

  return renderLayout(
    `${rec.name} (${abbr}) Building Code Baseline`,
    `Statewide IBC, IRC, IECC, NEC baseline and FEMA BCAT tier for ${rec.name} (${abbr}).`,
    body,
    origin,
    undefined,
    { canonicalPath: `/state/${abbr.toLowerCase()}` }
  );
}

function renderSolverPage(url: URL, origin: string): string {
  const cityParam = url.searchParams.get("city") || "";
  const stateParam = url.searchParams.get("state") || "";
  const rawPt = url.searchParams.get("project_type") || "residential_solar";
  const projectType: ProjectType = PROJECT_TYPES.includes(rawPt as ProjectType)
    ? (rawPt as ProjectType)
    : "residential_solar";

  const city = resolveCity(cityParam);
  const stateHit = !city ? resolveState(stateParam) : null;
  const evaluation: SolverEvaluation | null = city
    ? evaluateCityProject(city, projectType)
    : stateHit
      ? evaluateStateProject(stateHit.abbr, stateHit.record, projectType)
      : null;

  const stateEntries = Object.entries(STATE_BASELINES).sort((a, b) => a[1].name.localeCompare(b[1].name));

  let resultHtml = "";
  if ((cityParam || stateParam) && !evaluation) {
    const guesses = suggestCities(cityParam || stateParam);
    resultHtml = `<div class="alert-box"><strong>Jurisdiction not found:</strong> <code>${escapeHtml(cityParam || stateParam)}</code>. Did you mean: ${guesses.map((g) => `<a href="/solver?city=${g}&amp;project_type=${projectType}"><code>${g}</code></a>`).join(", ")}?</div>`;
  } else if (evaluation) {
    const disqHtml =
      evaluation.disqualified_with_reason.length > 0
        ? `<div class="alert-box" style="background:var(--alert-bg);border-color:#fca5a5;border-left-color:#dc2626;color:#7f1d1d">
             <strong>Disqualified / Hard-Gate Flags (${evaluation.disqualified_with_reason.length}):</strong>
             <ul class="trap-list">${evaluation.disqualified_with_reason.map((d) => `<li>${escapeHtml(d)}</li>`).join("")}</ul>
           </div>`
        : `<div class="atomic-box" style="background:var(--ok-bg);border-color:#86efac;border-left-color:#16a34a;color:#14532d"><strong>No hard-gate disqualifiers flagged</strong> for standard prescriptive scope — confirm local amendment traps below before filing.</div>`;

    resultHtml = `
      <div class="card">
        <h2 style="margin-top:0">${escapeHtml(evaluation.jurisdiction)} — ${escapeHtml(evaluation.project_label)}</h2>
        <p class="subtitle" style="margin-bottom:12px">AHJ: <a href="${escapeHtml(evaluation.ahj_url)}" rel="noopener noreferrer">${escapeHtml(evaluation.ahj_name)}</a> · Verified ${evaluation.verified_at} · <a href="/api/v1/solve?${city ? `city=${city.slug}` : `state=${evaluation.state.toLowerCase()}`}&amp;project_type=${projectType}">JSON API</a></p>
        ${disqHtml}
        <div class="table-wrap">
          <table>
            <tbody>
              <tr><th>IBC</th><td>${escapeHtml(evaluation.codes.ibc)}</td></tr>
              <tr><th>IRC</th><td>${escapeHtml(evaluation.codes.irc)}</td></tr>
              <tr><th>IECC</th><td>${escapeHtml(evaluation.codes.iecc)}</td></tr>
              <tr><th>ASHRAE 90.1</th><td>${escapeHtml(evaluation.codes.ashrae_90_1)}</td></tr>
              <tr><th>NEC</th><td>${escapeHtml(evaluation.codes.nec)}</td></tr>
              ${
                projectType === "residential_solar"
                  ? `<tr><th>SolarAPP+</th><td>${typeof evaluation.solarapp_eligible === "string" ? escapeHtml(evaluation.solarapp_eligible) : solarBadgeHtml(evaluation.solarapp_eligible)} — ${escapeHtml(evaluation.solar_portal_note)}</td></tr>`
                  : ""
              }
            </tbody>
          </table>
        </div>
        <h3>Local Amendment Traps &amp; Compliance Checks</h3>
        <ul class="trap-list">
          ${evaluation.amendment_traps.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
        </ul>
      </div>
    `;
  }

  const body = `
    <h1>Deterministic Building Code &amp; Permit Solver</h1>
    <p class="subtitle">0-KB-JS server-rendered lookup: pick a city (or state baseline) and project type to retrieve active code editions, SolarAPP+ eligibility, disqualifiers, and amendment traps.</p>
    <div class="card">
      <form method="get" action="/solver">
        <div class="form-grid">
          <div>
            <label for="city">City / County AHJ</label>
            <select id="city" name="city">
              <option value="">— Select a city —</option>
              ${CITIES.map((c) => `<option value="${c.slug}"${city?.slug === c.slug ? " selected" : ""}>${escapeHtml(c.city)}, ${c.state}</option>`).join("")}
            </select>
          </div>
          <div>
            <label for="state">Or State Baseline</label>
            <select id="state" name="state">
              <option value="">— Optional state —</option>
              ${stateEntries.map(([abbr, rec]) => `<option value="${abbr.toLowerCase()}"${!city && stateHit?.abbr === abbr ? " selected" : ""}>${escapeHtml(rec.name)} (${abbr})</option>`).join("")}
            </select>
          </div>
          <div>
            <label for="project_type">Project Type</label>
            <select id="project_type" name="project_type">
              ${PROJECT_TYPES.map((pt) => `<option value="${pt}"${projectType === pt ? " selected" : ""}>${escapeHtml(PROJECT_TYPE_LABELS[pt])}</option>`).join("")}
            </select>
          </div>
          <div>
            <button type="submit" style="width:100%">Run Solver</button>
          </div>
        </div>
      </form>
    </div>
    ${resultHtml}
    ${renderDossierBanner()}
  `;

  return renderLayout(
    "Building Code & Permit Solver",
    "Deterministic IBC, IRC, IECC, NEC, SolarAPP+, and amendment trap solver for US cities and states.",
    body,
    origin,
    undefined,
    { canonicalPath: "/solver" }
  );
}

function buildCompareMatrix(cities: CityCodeRecord[]): {
  cities: CityCodeRecord[];
  rows: Array<{ field: string; values: string[]; differs: boolean }>;
  verified_at: string;
} {
  const fields: Array<{ field: string; fn: (c: CityCodeRecord) => string }> = [
    { field: "State", fn: (c) => c.state },
    { field: "AHJ", fn: (c) => c.ahj_name },
    { field: "IBC (Commercial)", fn: (c) => c.ibc_edition },
    { field: "IRC (Residential)", fn: (c) => c.irc_edition },
    { field: "IECC (Energy)", fn: (c) => c.iecc_edition },
    { field: "ASHRAE 90.1", fn: (c) => c.ashrae_90_1_edition },
    { field: "NEC (Electrical)", fn: (c) => c.nec_edition },
    { field: "SolarAPP+ Adopted", fn: (c) => solarStatusLabel(c.solarapp_adopted) },
    { field: "Upcoming Transition", fn: (c) => c.upcoming_transition || "None flagged" },
  ];
  const rows = fields.map(({ field, fn }) => {
    const values = cities.map(fn);
    const unique = new Set(values);
    return { field, values, differs: unique.size > 1 };
  });
  return { cities, rows, verified_at: VERIFIED_AT };
}

function renderComparePage(url: URL, origin: string): string {
  const raw = url.searchParams.get("cities") || "san-francisco,chicago,miami-dade";
  const tokens = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 5);
  const selected: CityCodeRecord[] = [];
  const seen = new Set<string>();
  for (const t of tokens) {
    const c = resolveCity(t);
    if (c && !seen.has(c.slug)) {
      selected.push(c);
      seen.add(c.slug);
    }
  }
  if (selected.length < 2) {
    for (const fallback of ["san-francisco", "miami-dade", "austin"]) {
      const c = CITY_BY_SLUG.get(fallback);
      if (c && !seen.has(c.slug)) {
        selected.push(c);
        seen.add(c.slug);
      }
      if (selected.length >= 2) break;
    }
  }
  const matrix = buildCompareMatrix(selected);

  const body = `
    <h1>Side-by-Side City Code Comparison</h1>
    <p class="subtitle">Compare 2 to 5 US municipalities side-by-side. Highlighted rows mark code edition or permitting deltas.</p>
    <div class="card">
      <form method="get" action="/compare">
        <div class="form-grid">
          <div style="grid-column: span 2">
            <label for="cities">Comma-separated city slugs (2–5)</label>
            <input type="text" id="cities" name="cities" value="${escapeHtml(selected.map((c) => c.slug).join(","))}" placeholder="san-francisco,chicago,miami-dade" />
          </div>
          <div>
            <button type="submit" style="width:100%">Compare Cities</button>
          </div>
        </div>
      </form>
      <p style="font-size:12.5px;color:var(--muted);margin:10px 0 0">Quick presets:
        <a href="/compare?cities=los-angeles,san-francisco,san-diego,sacramento">California Hubs</a> ·
        <a href="/compare?cities=houston,austin,dallas,san-antonio">Texas Triangle</a> ·
        <a href="/compare?cities=new-york-city,boston,philadelphia,washington-dc">Northeast Corridor</a> ·
        <a href="/compare?cities=miami-dade,washington-dc,chicago">Active Transition &amp; Custom Codes</a>
      </p>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Code / Attribute</th>
            ${matrix.cities.map((c) => `<th><a href="/city/${c.slug}">${escapeHtml(c.city)}</a></th>`).join("")}
          </tr>
        </thead>
        <tbody>
          ${matrix.rows
            .map(
              (r) => `<tr class="${r.differs ? "delta-row" : ""}">
                <td><strong>${escapeHtml(r.field)}</strong>${r.differs ? ' <span class="badge badge-warn">Delta</span>' : ""}</td>
                ${r.values.map((v) => `<td>${escapeHtml(v)}</td>`).join("")}
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    </div>
    ${renderDossierBanner()}
  `;

  return renderLayout(
    "Compare US City Building Codes",
    "Side-by-side IBC, IRC, IECC, ASHRAE 90.1, NEC, and SolarAPP+ delta table across US cities.",
    body,
    origin,
    undefined,
    { canonicalPath: "/compare" }
  );
}

async function handleDossierRequest(request: Request, url: URL, origin: string): Promise<Response> {
  if (request.method === "POST") {
    const rawBody = await readBoundedText(request, 16384);
    if (!rawBody.ok) {
      return jsonResponse({ error: "Request body exceeds 16 KB limit." }, 400, "no-store");
    }
    let address = "";
    let city = "";
    let projectType = "";
    let honeypot = "";
    const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
    if (contentType.includes("application/json")) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody.text);
      } catch {
        return jsonResponse({ error: "Malformed JSON body." }, 400, "no-store");
      }
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const json = parsed as Record<string, unknown>;
        address = typeof json.address === "string" ? json.address.slice(0, 300) : "";
        city = typeof json.city === "string" ? json.city.slice(0, 100) : "";
        projectType = typeof json.project_type === "string" ? json.project_type.slice(0, 100) : "";
        honeypot = typeof json.website === "string" ? json.website.trim().slice(0, 200) : "";
      }
    } else if (contentType.includes("application/x-www-form-urlencoded")) {
      const form = new URLSearchParams(rawBody.text);
      address = (form.get("address") || "").slice(0, 300);
      city = (form.get("city") || "").slice(0, 100);
      projectType = (form.get("project_type") || "").slice(0, 100);
      honeypot = (form.get("website") || "").trim().slice(0, 200);
    }

    const safeCity = CITY_BY_SLUG.has(city.trim().toLowerCase()) ? city.trim().toLowerCase() : "other";
    const safeProjectType = (PROJECT_TYPES as readonly string[]).includes(projectType.trim().toLowerCase())
      ? projectType.trim().toLowerCase()
      : "other";

    // Honest $0 Demand Validation telemetry (allowlisted enums only; zero raw PII/email/address logged; skip honeypot bots)
    if (!honeypot) {
      console.log(
        JSON.stringify({
          event: "dossier_painted_door_submit",
          host: "codes.specverify.dev",
          product: "address_building_code_ahj_brief_29",
          city: safeCity,
          project_type: safeProjectType,
          has_address: address.trim().length > 0,
          ua_class: classifyUserAgent(request.headers.get("User-Agent")),
          ts: new Date().toISOString(),
        })
      );
    }

    const body = `
      <div class="card">
        <h1>Early Access Demand Logged ($0 Charged)</h1>
        <div class="atomic-box" style="background:var(--ok-bg);border-color:#86efac;border-left-color:#16a34a;color:#14532d">
          <strong>No payment was collected and no email address was stored.</strong> This is an honest Early Access demand check for the upcoming <strong>$29 Timestamped Primary-Source Address Building-Code &amp; AHJ Compliance Brief (PDF)</strong>.
        </div>
        <p>We logged anonymized demand for ${escapeHtml(city || address || "your jurisdiction")} (${escapeHtml(projectType || "building code brief")}). Want direct notification when automated PDF briefs launch? Email <a href="mailto:editorial@specverify.dev?subject=Building%20Code%20Brief%20Early%20Access">editorial@specverify.dev</a>. In the meantime, use our free <a href="/solver">Code &amp; Permit Solver</a> and <a href="/">25-city / 50-state index</a>.</p>
      </div>
    `;
    return htmlResponse(
      renderLayout("Early Access Confirmed ($0)", "No payment collected — anonymized early access demand recorded.", body, origin, undefined, {
        canonicalPath: "/dossier-request",
        robots: "noindex, nofollow",
      }),
      200,
      "no-store",
      { "X-Robots-Tag": "noindex, nofollow" }
    );
  }

  const body = `
    <h1>$29 Timestamped Primary-Source Address Building-Code &amp; AHJ Compliance Brief (PDF) — Early Access</h1>
    <p class="subtitle">Currently <strong>$0 — Early Access Demand Validation</strong>. Zero credit card required, no checkout active, and no email database storing waitlist addresses.</p>
    <div class="atomic-box">
      <strong>What we are validating:</strong> A parcel-specific, timestamped PDF packet verifying the exact AHJ boundary, active IBC/IRC/IECC/ASHRAE 90.1/NEC editions, imminent code cutoff dates, SolarAPP+ eligibility, local amendments, and primary municipal citation links for one US street address. Submitting below logs anonymized jurisdiction demand only; email <a href="mailto:editorial@specverify.dev?subject=Building%20Code%20Brief%20Early%20Access">editorial@specverify.dev</a> for direct launch notification.
    </div>
    <div class="card">
      <form method="POST" action="/dossier-request">
        <div style="position:absolute;left:-9999px;opacity:0" aria-hidden="true">
          <label for="website">Website</label>
          <input type="text" id="website" name="website" tabindex="-1" autocomplete="off" />
        </div>
        <div class="form-grid">
          <div>
            <label for="city">City / Jurisdiction</label>
            <select id="city" name="city">
              ${CITIES.map((c) => `<option value="${c.slug}">${escapeHtml(c.city)}, ${c.state}</option>`).join("")}
            </select>
          </div>
          <div>
            <label for="project_type">Project Type</label>
            <select id="project_type" name="project_type">
              ${PROJECT_TYPES.map((pt) => `<option value="${pt}">${escapeHtml(PROJECT_TYPE_LABELS[pt])}</option>`).join("")}
            </select>
          </div>
          <div>
            <label for="address">Street Address or ZIP (optional, not persisted)</label>
            <input type="text" id="address" name="address" placeholder="123 Main St, ZIP" />
          </div>
        </div>
        <p style="margin-top:14px;margin-bottom:0">
          <button type="submit">Register $0 Early-Access Demand</button>
        </p>
      </form>
    </div>
  `;

  return htmlResponse(
    renderLayout("Early Access Building-Code Brief ($0)", "Honest $0 early access waitlist for address-specific building code PDF brief.", body, origin, undefined, {
      canonicalPath: "/dossier-request",
      robots: "noindex, nofollow",
    }),
    200,
    "no-store",
    { "X-Robots-Tag": "noindex, nofollow" }
  );
}

function renderStaticPage(slug: "about" | "privacy" | "terms" | "contact", origin: string): string {
  if (slug === "about") {
    const body = `
      <h1>About &amp; Methodology</h1>
      <div class="card">
        <p><strong>codes.specverify.dev</strong> is published by <a href="https://specverify.dev">SpecVerify Media</a> as a zero-client-JS, primary-source reference index tracking US building code adoption (IBC, IRC, IECC, ASHRAE 90.1, NEC), local amendments, AHJ portals, and NREL SolarAPP+ eligibility.</p>
        <h3>Verification Cadence</h3>
        <p>Current snapshot verified <code>${VERIFIED_AT}</code>. Every city record links directly to its municipal AHJ portal and primary national trackers:</p>
        <ul class="source-list">
          ${DATA.metadata.primary_sources.map((u) => `<li><a href="${escapeHtml(u)}" rel="noopener noreferrer">${escapeHtml(u)}</a></li>`).join("")}
        </ul>
      </div>
    `;
    return renderLayout("About & Methodology", "How SpecVerify verifies US building code adoption data.", body, origin, undefined, { canonicalPath: "/about" });
  }
  if (slug === "privacy") {
    const body = `
      <h1>Privacy Policy</h1>
      <div class="card">
        <p><strong>codes.specverify.dev</strong> serves zero client-side JavaScript tracking cookies and sells no personal data. Voluntary Early Access waitlist submissions on <code>/dossier-request</code> are logged solely as aggregate demand signals in Cloudflare Workers Observability with no payment data collected.</p>
      </div>
    `;
    return renderLayout("Privacy Policy", "Privacy policy for codes.specverify.dev.", body, origin, undefined, { canonicalPath: "/privacy" });
  }
  if (slug === "terms") {
    const body = `
      <h1>Terms of Use</h1>
      <div class="card">
        <p>Information on <strong>codes.specverify.dev</strong> is provided for reference and preliminary scoping only. It is not legal, architectural, or licensed engineering advice. Always confirm parcel-specific code editions, effective cutoffs, and local amendments directly with the governing Authority Having Jurisdiction (AHJ) prior to permit filing.</p>
      </div>
    `;
    return renderLayout("Terms of Use", "Terms of use and engineering disclaimer for codes.specverify.dev.", body, origin, undefined, { canonicalPath: "/terms" });
  }
  const body = `
    <h1>Contact</h1>
    <div class="card">
      <p>Report a code cycle update, municipal ordinance change, or SolarAPP+ status correction for <strong>codes.specverify.dev</strong> via <a href="https://specverify.dev/contact">SpecVerify Media Contact</a> or email <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a>.</p>
      <p>Please include the jurisdiction name, official ordinance/bulletin number, effective date, and a direct <code>.gov</code> source link.</p>
    </div>
  `;
  return renderLayout("Contact", "Submit building code updates or corrections to SpecVerify.", body, origin, undefined, { canonicalPath: "/contact" });
}

// =========================================================================
// Public Exports Required by src/index.ts, src/discovery.ts, and src/mcp.ts
// =========================================================================

export function getCodesSitemapPaths(): string[] {
  const paths = [
    "/",
    "/address",
    "/solver",
    "/compare",
    ...getCodesTrapSitemapPaths(),
    "/about",
    "/privacy",
    "/terms",
    "/contact",
  ];
  for (const c of CITIES) {
    paths.push(`/city/${c.slug}`);
  }
  for (const abbr of Object.keys(STATE_BASELINES).sort()) {
    paths.push(`/state/${abbr.toLowerCase()}`);
  }
  return paths;
}

export function getCodesMcpTools(): Array<{
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}> {
  return [
    {
      name: "codes_lookup_city",
      description:
        "Look up verified late-2026 building code editions (IBC, IRC, IECC, ASHRAE 90.1, NEC), AHJ portal, SolarAPP+ adoption, imminent transitions, and local amendment traps for a major US city or county.",
      inputSchema: {
        type: "object",
        required: ["city"],
        properties: {
          city: { type: "string", description: "City slug or name (e.g. 'san-francisco', 'miami-dade', 'chicago', 'austin', 'nyc')." },
        },
      },
    },
    {
      name: "codes_lookup_state",
      description: "Look up statewide baseline IBC, IRC, IECC, NEC editions and FEMA BCAT tier for any of the 50 US states or DC.",
      inputSchema: {
        type: "object",
        required: ["state"],
        properties: {
          state: { type: "string", description: "Two-letter state abbreviation or full name (e.g. 'CA', 'TX', 'FL', 'DC')." },
        },
      },
    },
    {
      name: "codes_solve_project",
      description:
        "Single-round-trip deterministic code solver returning active code editions, SolarAPP+ eligibility, hard-gate disqualifiers (disqualified_with_reason), and local amendment traps for a given city/state and project type.",
      inputSchema: {
        type: "object",
        required: ["project_type"],
        properties: {
          city: { type: "string", description: "City slug or name (optional if state is supplied)." },
          state: { type: "string", description: "Two-letter state code (used when city is omitted)." },
          project_type: {
            type: "string",
            enum: PROJECT_TYPES,
            description: "Project scope to evaluate.",
          },
          format: { type: "string", enum: ["full", "compact"] },
        },
      },
    },
    {
      name: "codes_compare_cities",
      description: "Compare 2 to 5 US cities side-by-side and return edition/SolarAPP+/transition deltas.",
      inputSchema: {
        type: "object",
        required: ["cities"],
        properties: {
          cities: {
            type: "array",
            items: { type: "string" },
            minItems: 2,
            maxItems: 5,
            description: "Array of 2 to 5 city slugs or names.",
          },
        },
      },
    },
  ];
}

export function callCodesMcpTool(
  name: string,
  args: Record<string, unknown>
): { content: Array<{ type: "text"; text: string }>; isError?: boolean } {
  if (name === "codes_lookup_city") {
    const raw = String(args.city || "");
    const city = resolveCity(raw);
    if (!city) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: `City '${raw}' not found.`,
              did_you_mean: suggestCities(raw),
              available_count: CITIES.length,
            }),
          },
        ],
      };
    }
    return { content: [{ type: "text", text: JSON.stringify(city, null, 2) }] };
  }

  if (name === "codes_lookup_state") {
    const raw = String(args.state || "");
    const hit = resolveState(raw);
    if (!hit) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: `State '${raw}' not found.`,
              did_you_mean: suggestStates(raw),
            }),
          },
        ],
      };
    }
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              state: hit.abbr,
              ...hit.record,
              tracked_cities: CITIES.filter((c) => c.state === hit.abbr).map((c) => c.slug),
              verified_at: VERIFIED_AT,
            },
            null,
            2
          ),
        },
      ],
    };
  }

  if (name === "codes_solve_project") {
    const ptRaw = String(args.project_type || "residential_solar");
    if (!PROJECT_TYPES.includes(ptRaw as ProjectType)) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: `Invalid project_type '${ptRaw}'.`,
              valid_project_types: PROJECT_TYPES,
            }),
          },
        ],
      };
    }
    const projectType = ptRaw as ProjectType;
    const cityRaw = args.city ? String(args.city) : "";
    const stateRaw = args.state ? String(args.state) : "";
    const city = resolveCity(cityRaw);
    const stateHit = !city ? resolveState(stateRaw) : null;
    if (!city && !stateHit) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: `Could not resolve city '${cityRaw}' or state '${stateRaw}'.`,
              did_you_mean: cityRaw ? suggestCities(cityRaw) : suggestStates(stateRaw),
            }),
          },
        ],
      };
    }
    const ev = city
      ? evaluateCityProject(city, projectType)
      : evaluateStateProject(stateHit!.abbr, stateHit!.record, projectType);
    const payload = args.format === "compact" ? compactSolver(ev) : ev;
    return { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }] };
  }

  if (name === "codes_compare_cities") {
    const arr = Array.isArray(args.cities) ? args.cities.map((x) => String(x)) : [];
    const resolved: CityCodeRecord[] = [];
    const unknown: string[] = [];
    for (const item of arr) {
      const c = resolveCity(item);
      if (c) resolved.push(c);
      else unknown.push(item);
    }
    if (unknown.length > 0 || resolved.length < 2 || resolved.length > 5) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: "Provide 2 to 5 valid city slugs.",
              unknown,
              did_you_mean: unknown.length > 0 ? suggestCities(unknown[0] ?? "") : ["san-francisco", "miami-dade"],
            }),
          },
        ],
      };
    }
    const matrix = buildCompareMatrix(resolved);
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              cities: matrix.cities.map((c) => c.slug),
              deltas_only: matrix.rows.filter((r) => r.differs),
              rows: matrix.rows,
              verified_at: matrix.verified_at,
            },
            null,
            2
          ),
        },
      ],
    };
  }

  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify({ error: `Unknown MCP tool '${name}'.` }) }],
  };
}

export async function handleCodesRequest(
  request: Request,
  url: URL,
  env: Record<string, string | undefined>
): Promise<Response> {
  const origin = resolveOrigin(env, url);
  const pathname = url.pathname.replace(/\/+$/, "") || "/";
  const isLocal = isLocalHostname(url.hostname);
  const isMdExt = pathname.endsWith(".md");
  const cleanPath =
    pathname === "/index.md"
      ? "/"
      : isMdExt
        ? pathname.slice(0, -3) || "/"
        : pathname;

  // --- Nationwide Address Lookup (/address, /api/v1/address) & Trap Guides (/traps/*) ---
  if (
    cleanPath === "/address" ||
    cleanPath === "/api/v1/address"
  ) {
    return handleCodesAddressRoute(request, url, env);
  }

  const trapRes = handleCodesTrapRequest(request, url);
  if (trapRes) return trapRes;

  // --- API routes ---
  if (cleanPath === "/api/v1/query") {
    const queryExampleUrl = `${origin}/api/v1/query?state=CA&solarapp=true&format=compact`;
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse(
        {
          error: "Method not allowed. Use GET.",
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["GET", "HEAD"],
          valid_params: ["q", "city", "state", "solarapp", "ibc", "nec", "fields", "format"],
          example_url: queryExampleUrl,
          hint: "Send HTTP GET or HEAD to /api/v1/query with optional filter parameters.",
        },
        405,
        "no-store",
        { Allow: "GET, HEAD" }
      );
    }
    const validParams = ["q", "city", "state", "solarapp", "ibc", "nec", "fields", "format"];
    const validSet = new Set(validParams);
    const unknownKeys: string[] = [];
    const normParams = new Map<string, string>();
    for (const [rawKey, rawVal] of url.searchParams.entries()) {
      const k = rawKey.trim().toLowerCase();
      if (!k) continue;
      if (isLocal && k === "host") continue;
      const canonical = validSet.has(k)
        ? k
        : Object.hasOwn(CODES_QUERY_PARAM_ALIASES, k)
          ? CODES_QUERY_PARAM_ALIASES[k]
          : undefined;
      if (!canonical) {
        if (!unknownKeys.includes(rawKey)) unknownKeys.push(rawKey);
        continue;
      }
      normParams.set(canonical, rawVal.trim());
    }
    if (unknownKeys.length > 0) {
      const didYouMean: Record<string, string[]> = {};
      const retry = new URLSearchParams();
      for (const [k, v] of url.searchParams.entries()) {
        if (unknownKeys.includes(k)) {
          const sug = suggestParam(k, validParams);
          didYouMean[k] = sug;
          if (sug[0] && !retry.has(sug[0]) && !normParams.has(sug[0])) retry.set(sug[0], v);
        } else {
          retry.set(k, v);
        }
      }
      return jsonResponse(
        {
          error: `Unrecognized query parameter(s): ${unknownKeys.join(", ")}. Unknown filter parameters are rejected instead of silently ignored.`,
          code: "UNKNOWN_QUERY_PARAM",
          unknown_params: unknownKeys,
          did_you_mean: didYouMean,
          valid_params: validParams,
          retry_url: `${origin}/api/v1/query${retry.toString() ? `?${retry.toString()}` : ""}`,
          example_url: queryExampleUrl,
          hint: `Use only supported keys from valid_params (${validParams.join(", ")}).`,
        },
        400,
        "no-store"
      );
    }

    const rawFormat = (normParams.get("format") || "full").toLowerCase();
    if (rawFormat !== "full" && rawFormat !== "compact" && rawFormat !== "json") {
      return jsonResponse(
        {
          error: `Invalid format '${rawFormat}'.`,
          code: "INVALID_FORMAT",
          valid_params: validParams,
          allowed_values: ["full", "compact"],
          did_you_mean: suggestParam(rawFormat, ["full", "compact"]),
          retry_url: `${origin}/api/v1/query?format=compact`,
          example_url: queryExampleUrl,
          hint: "Pass ?format=full or ?format=compact.",
        },
        400,
        "no-store"
      );
    }
    const compact = rawFormat === "compact";

    const rawSolar = (normParams.get("solarapp") || "").toLowerCase();
    let solarFilter: "true" | "false" | "pilot" | "" = "";
    if (rawSolar && rawSolar !== "any") {
      if (rawSolar === "true" || rawSolar === "1" || rawSolar === "yes" || rawSolar === "live") {
        solarFilter = "true";
      } else if (rawSolar === "false" || rawSolar === "0" || rawSolar === "no") {
        solarFilter = "false";
      } else if (rawSolar === "pilot") {
        solarFilter = "pilot";
      } else {
        const next = new URLSearchParams(url.searchParams);
        next.set("solarapp", "true");
        return jsonResponse(
          {
            error: `Invalid solarapp filter '${rawSolar}'.`,
            code: "INVALID_SOLARAPP_FILTER",
            valid_params: validParams,
            allowed_values: ["any", "true", "pilot", "false"],
            did_you_mean: suggestParam(rawSolar, ["true", "pilot", "false"]),
            retry_url: `${origin}/api/v1/query?${next.toString()}`,
            example_url: queryExampleUrl,
            hint: "Pass ?solarapp=true, ?solarapp=pilot, ?solarapp=false, or ?solarapp=any.",
          },
          400,
          "no-store"
        );
      }
    }

    const q = (normParams.get("q") || "").slice(0, 200).toLowerCase();
    const cityFilterRaw = (normParams.get("city") || "").slice(0, 100);
    const cityResolved = cityFilterRaw ? resolveCity(cityFilterRaw) : null;
    if (cityFilterRaw && !cityResolved) {
      const sug = suggestCities(cityFilterRaw);
      return jsonResponse(
        {
          error: `Unknown city '${cityFilterRaw}'.`,
          code: "UNKNOWN_CITY_SLUG",
          valid_params: validParams,
          valid_slugs_sample: CITIES.slice(0, 10).map((c) => c.slug),
          did_you_mean: sug,
          retry_url: `${origin}/api/v1/query?city=${encodeURIComponent(sug[0] ?? "san-francisco")}`,
          example_url: `${origin}/api/v1/query?city=san-francisco`,
          hint: "Use a canonical city slug from did_you_mean, or resolve any US street address via /api/v1/address?q=...",
        },
        400,
        "no-store"
      );
    }
    const stateFilter = (normParams.get("state") || "").slice(0, 50).toUpperCase();
    const ibcFilter = (normParams.get("ibc") || "").slice(0, 80).toLowerCase();
    const necFilter = (normParams.get("nec") || "").slice(0, 80).toLowerCase();

    // Optional sparse ?fields= projection (strict allowlist; zero prototype pollution)
    let fields: string[] | undefined;
    const rawFields = normParams.get("fields");
    if (rawFields) {
      const allowedSet = compact ? CITY_COMPACT_FIELDS : CITY_FULL_FIELDS;
      const allowedList = Array.from(allowedSet);
      const tokens = rawFields.split(",").map((s) => s.trim()).filter(Boolean);
      if (tokens.length === 0 || tokens.length > 20) {
        return jsonResponse(
          {
            error: "Parameter 'fields' must contain between 1 and 20 comma-separated field names.",
            code: "INVALID_FIELDS_COUNT",
            valid_params: validParams,
            valid_fields: allowedList,
            retry_url: `${origin}/api/v1/query?fields=slug,city,state,ibc_edition`,
            example_url: `${origin}/api/v1/query?fields=slug,city,state,ibc_edition`,
            hint: "Pass 1 to 20 comma-separated field names from valid_fields.",
          },
          400,
          "no-store"
        );
      }
      const invalid = tokens.filter((t) => !allowedSet.has(t));
      if (invalid.length > 0) {
        return jsonResponse(
          {
            error: `Invalid field(s) requested: ${invalid.join(", ")}`,
            code: "INVALID_FIELD_NAME",
            invalid_fields: invalid,
            valid_params: validParams,
            valid_fields: allowedList,
            did_you_mean: Object.fromEntries(invalid.map((f) => [f, suggestParam(f, allowedList)])),
            retry_url: `${origin}/api/v1/query?fields=slug,city,state`,
            example_url: `${origin}/api/v1/query?fields=slug,city,state,ibc_edition`,
            hint: "Select only allowlisted field names from valid_fields.",
          },
          400,
          "no-store"
        );
      }
      fields = Array.from(new Set(tokens));
    }

    const matchedCities = CITIES.filter((c) => {
      if (cityResolved && c.slug !== cityResolved.slug) return false;
      if (stateFilter && c.state !== stateFilter) return false;
      if (solarFilter === "true" && c.solarapp_adopted !== true) return false;
      if (solarFilter === "false" && c.solarapp_adopted !== false) return false;
      if (solarFilter === "pilot" && c.solarapp_adopted !== "pilot") return false;
      if (ibcFilter && !c.ibc_edition.toLowerCase().includes(ibcFilter)) return false;
      if (necFilter && !c.nec_edition.toLowerCase().includes(necFilter)) return false;
      if (q) {
        const hay = `${c.slug} ${c.city} ${c.state} ${c.ahj_name} ${c.ibc_edition} ${c.iecc_edition} ${c.nec_edition} ${c.key_local_amendments.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const matchedStates = cityResolved
      ? []
      : Object.entries(STATE_BASELINES)
          .filter(([abbr, rec]) => {
            if (stateFilter && abbr !== stateFilter) return false;
            if (ibcFilter && !rec.ibc.toLowerCase().includes(ibcFilter)) return false;
            if (necFilter && !rec.nec.toLowerCase().includes(necFilter)) return false;
            if (q) {
              const hay = `${abbr} ${rec.name} ${rec.ibc} ${rec.irc} ${rec.iecc} ${rec.nec}`.toLowerCase();
              if (!hay.includes(q)) return false;
            }
            return true;
          })
          .map(([abbr, rec]) => ({ state: abbr, ...rec }));

    const baseCities = compact
      ? matchedCities.map((c) => ({
          slug: c.slug,
          city: c.city,
          state: c.state,
          ibc: c.ibc_edition,
          iecc: c.iecc_edition,
          nec: c.nec_edition,
          solarapp_adopted: c.solarapp_adopted,
        }))
      : matchedCities;
    const outCities = fields
      ? baseCities.map((c) =>
          pickAllowedFields(c, fields!, compact ? CITY_COMPACT_FIELDS : CITY_FULL_FIELDS)
        )
      : baseCities;

    return jsonResponse(
      {
        count_cities: matchedCities.length,
        count_states: matchedStates.length,
        verified_at: VERIFIED_AT,
        cities: outCities,
        states: matchedStates,
      },
      200,
      CACHE_CONTROL_PUBLIC
    );
  }

  if (cleanPath === "/api/v1/solve") {
    const solveExampleUrl = `${origin}/api/v1/solve?city=san-francisco&project_type=residential_solar&format=compact`;
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse(
        {
          error: "Method not allowed. Use GET.",
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["GET", "HEAD"],
          valid_params: ["city", "state", "project_type", "fields", "format"],
          example_url: solveExampleUrl,
          hint: "Send HTTP GET or HEAD to /api/v1/solve with city or state and project_type parameters.",
        },
        405,
        "no-store",
        { Allow: "GET, HEAD" }
      );
    }
    const validParams = ["city", "state", "project_type", "fields", "format"];
    const validSet = new Set(validParams);
    const unknownKeys: string[] = [];
    const normParams = new Map<string, string>();
    for (const [rawKey, rawVal] of url.searchParams.entries()) {
      const k = rawKey.trim().toLowerCase();
      if (!k) continue;
      if (isLocal && k === "host") continue;
      const canonical = validSet.has(k)
        ? k
        : Object.hasOwn(CODES_SOLVE_PARAM_ALIASES, k)
          ? CODES_SOLVE_PARAM_ALIASES[k]
          : undefined;
      if (!canonical) {
        if (!unknownKeys.includes(rawKey)) unknownKeys.push(rawKey);
        continue;
      }
      normParams.set(canonical, rawVal.trim());
    }
    if (unknownKeys.length > 0) {
      const didYouMean: Record<string, string[]> = {};
      const retry = new URLSearchParams();
      for (const [k, v] of url.searchParams.entries()) {
        if (unknownKeys.includes(k)) {
          const sug = suggestParam(k, validParams);
          didYouMean[k] = sug;
          if (sug[0] && !retry.has(sug[0]) && !normParams.has(sug[0])) retry.set(sug[0], v);
        } else {
          retry.set(k, v);
        }
      }
      if (!retry.has("city") && !retry.has("state")) retry.set("city", "san-francisco");
      if (!retry.has("project_type")) retry.set("project_type", "residential_solar");
      return jsonResponse(
        {
          error: `Unrecognized query parameter(s): ${unknownKeys.join(", ")}. Unknown filter parameters are rejected instead of silently ignored.`,
          code: "UNKNOWN_QUERY_PARAM",
          unknown_params: unknownKeys,
          did_you_mean: didYouMean,
          valid_params: validParams,
          accepted_aliases: CODES_SOLVE_PARAM_ALIASES,
          retry_url: `${origin}/api/v1/solve?${retry.toString()}`,
          example_url: solveExampleUrl,
          hint: `Use only supported keys from valid_params (${validParams.join(", ")}).`,
        },
        400,
        "no-store"
      );
    }

    const cityParam = (normParams.get("city") || "").slice(0, 100) || null;
    const stateParam = (normParams.get("state") || "").slice(0, 50) || null;
    const rawPtInput = (normParams.get("project_type") || "residential_solar").toLowerCase();
    const mappedPt = Object.hasOwn(PROJECT_TYPE_ALIASES, rawPtInput)
      ? PROJECT_TYPE_ALIASES[rawPtInput]
      : undefined;
    const rawFormat = (normParams.get("format") || "full").toLowerCase();

    if (rawFormat !== "full" && rawFormat !== "compact" && rawFormat !== "json") {
      return jsonResponse(
        {
          error: `Invalid format '${rawFormat}'.`,
          code: "INVALID_FORMAT",
          valid_params: validParams,
          allowed_values: ["full", "compact"],
          did_you_mean: suggestParam(rawFormat, ["full", "compact"]),
          retry_url: `${origin}/api/v1/solve?city=${encodeURIComponent(cityParam || "san-francisco")}&project_type=${mappedPt || "residential_solar"}&format=compact`,
          example_url: solveExampleUrl,
          hint: "Pass ?format=full or ?format=compact.",
        },
        400,
        "no-store"
      );
    }

    if (!mappedPt) {
      return jsonResponse(
        {
          error: `Invalid project_type '${rawPtInput}'.`,
          code: "INVALID_PROJECT_TYPE",
          valid_params: validParams,
          valid_project_types: PROJECT_TYPES,
          did_you_mean: suggestParam(rawPtInput, PROJECT_TYPES),
          retry_url: `${origin}/api/v1/solve?city=${encodeURIComponent(cityParam || "san-francisco")}&project_type=residential_solar`,
          example_url: solveExampleUrl,
          hint: `Use one of valid_project_types: ${PROJECT_TYPES.join(", ")}.`,
        },
        400,
        "no-store"
      );
    }

    const projectType: ProjectType = mappedPt;
    const city = resolveCity(cityParam);
    const stateHit = !city ? resolveState(stateParam) : null;

    if (!city && !stateHit) {
      const suggestions = cityParam ? suggestCities(cityParam) : suggestStates(stateParam || "ca");
      const first = suggestions[0] ?? "san-francisco";
      return jsonResponse(
        {
          error: cityParam
            ? `Unknown city '${cityParam}'.`
            : stateParam
              ? `Unknown state '${stateParam}'.`
              : "Provide a 'city' or 'state' query parameter.",
          code: cityParam ? "UNKNOWN_CITY_SLUG" : stateParam ? "UNKNOWN_STATE_CODE" : "MISSING_JURISDICTION",
          did_you_mean: suggestions,
          valid_params: validParams,
          valid_slugs_sample: CITIES.slice(0, 10).map((c) => c.slug),
          retry_url: `${origin}/api/v1/solve?${cityParam ? `city=${first}` : `state=${first}`}&project_type=${projectType}`,
          example_url: solveExampleUrl,
          hint: "Pass a curated city slug (?city=san-francisco), a 2-letter US state (?state=CA), or resolve any US street address via /api/v1/address?q=...",
        },
        400,
        "no-store"
      );
    }

    const ev = city
      ? evaluateCityProject(city, projectType)
      : evaluateStateProject(stateHit!.abbr, stateHit!.record, projectType);
    const compact = rawFormat === "compact";
    const datasetSha256 = await getCachedDatasetSha256("codes-bundle", DATA);
    const att = await createAttestation({
      domain: "codes.specverify.dev",
      endpoint: "/api/v1/solve",
      verifiedAt: ev.verified_at,
      datasetSha256,
      queryInput: {
        city: city?.slug ?? null,
        state: stateHit?.abbr ?? city?.state ?? null,
        project_type: projectType,
      },
      verdictData: {
        jurisdiction: ev.jurisdiction,
        project_type: ev.project_type,
        codes: ev.codes,
        solarapp_eligible: ev.solarapp_eligible,
        disqualified_with_reason: ev.disqualified_with_reason,
        verified_at: ev.verified_at,
      },
      querySummary: `${ev.jurisdiction} (${projectType})`,
      verdictSummary: `IBC: ${ev.codes.ibc} | NEC: ${ev.codes.nec} | SolarAPP+: ${String(ev.solarapp_eligible)} | Disqualifications: ${ev.disqualified_with_reason.length}`,
      primarySourceUrls: ev.source_urls,
      env,
    });
    const basePayload = compact ? compactSolver(ev) : ev;
    const payload = {
      ...basePayload,
      attestation: compact ? att.compact : att.attestation,
    };

    const rawFields = normParams.get("fields");
    if (rawFields) {
      const allowedSet = compact ? SOLVER_COMPACT_FIELDS : SOLVER_FULL_FIELDS;
      const allowedList = Array.from(allowedSet);
      const tokens = rawFields.split(",").map((s) => s.trim()).filter(Boolean);
      const invalid = tokens.filter((t) => !allowedSet.has(t));
      if (tokens.length === 0 || tokens.length > 20 || invalid.length > 0) {
        return jsonResponse(
          {
            error: invalid.length > 0 ? `Invalid field(s) requested: ${invalid.join(", ")}` : "Invalid fields parameter.",
            invalid_fields: invalid,
            valid_fields: allowedList,
            did_you_mean: invalid.length > 0 ? Object.fromEntries(invalid.map((f) => [f, suggestParam(f, allowedList)])) : ["jurisdiction", "codes"],
            retry_url: `${origin}/api/v1/solve?${city ? `city=${city.slug}` : `state=${stateHit!.abbr.toLowerCase()}`}&project_type=${projectType}&fields=jurisdiction,codes`,
          },
          400,
          "no-store"
        );
      }
      return jsonResponse(
        pickAllowedFields(payload, Array.from(new Set(tokens)), allowedSet),
        200,
        CACHE_CONTROL_PUBLIC
      );
    }

    return jsonResponse(payload, 200, CACHE_CONTROL_PUBLIC);
  }

  if (cleanPath === "/api/v1/compare") {
    const sampleCities = CITIES.slice(0, 10).map((c) => c.slug);
    const compareExampleUrl = `${origin}/api/v1/compare`;
    if (request.method !== "POST") {
      return jsonResponse(
        {
          error: "Method not allowed. Use POST with JSON body { \"cities\": [\"san-francisco\", \"miami-dade\"] }.",
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["POST"],
          valid_params: ["cities"],
          valid_slugs_sample: sampleCities,
          retry_url: compareExampleUrl,
          example_url: compareExampleUrl,
          hint: 'Send HTTP POST with Content-Type: application/json and body {"cities": ["san-francisco", "miami-dade"]}.',
        },
        405,
        "no-store",
        { Allow: "POST" }
      );
    }
    const parsed = await readBoundedJson(request, 16384);
    if (!parsed.ok) {
      return jsonResponse(
        {
          error:
            parsed.reason === "too_large"
              ? "Request body exceeds 16 KB maximum size."
              : 'Malformed JSON body. Expected {"cities": ["san-francisco", "miami-dade"]}.',
          code: parsed.reason === "too_large" ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST_BODY",
          valid_params: ["cities"],
          valid_slugs_sample: sampleCities,
          did_you_mean: ["san-francisco", "miami-dade"],
          retry_url: compareExampleUrl,
          example_url: compareExampleUrl,
          hint: 'Send valid JSON with Content-Type: application/json matching {"cities": ["san-francisco", "miami-dade"]}.',
        },
        400,
        "no-store"
      );
    }
    const body = parsed.data;
    if (!body || typeof body !== "object" || Array.isArray(body) || !Object.hasOwn(body, "cities")) {
      return jsonResponse(
        {
          error: 'Expected JSON object with "cities" array of 2 to 5 valid city slugs.',
          code: "INVALID_REQUEST_BODY",
          valid_params: ["cities"],
          valid_slugs_sample: sampleCities,
          did_you_mean: ["san-francisco", "miami-dade"],
          retry_url: compareExampleUrl,
          example_url: compareExampleUrl,
          hint: 'Include a top-level "cities" array with 2 to 5 canonical slugs from valid_slugs_sample.',
        },
        400,
        "no-store"
      );
    }
    const rawCities = (body as { cities: unknown }).cities;
    if (
      !Array.isArray(rawCities) ||
      rawCities.length > 20 ||
      rawCities.some((x) => typeof x !== "string" || x.length > 100)
    ) {
      return jsonResponse(
        {
          error: '"cities" must be an array of 2 to 5 string city slugs (max 100 chars each).',
          code: "INVALID_REQUEST_BODY",
          valid_params: ["cities"],
          valid_slugs_sample: sampleCities,
          did_you_mean: ["san-francisco", "miami-dade"],
          retry_url: compareExampleUrl,
          example_url: compareExampleUrl,
          hint: 'Pass 2 to 5 string city slugs, e.g. {"cities": ["san-francisco", "miami-dade"]}.',
        },
        400,
        "no-store"
      );
    }
    const resolved: CityCodeRecord[] = [];
    const seen = new Set<string>();
    const unknown: string[] = [];
    for (const item of rawCities as string[]) {
      const c = resolveCity(item);
      if (c) {
        if (!seen.has(c.slug)) {
          seen.add(c.slug);
          resolved.push(c);
        }
      } else {
        unknown.push(item);
      }
    }
    if (unknown.length > 0 || resolved.length < 2 || resolved.length > 5) {
      const suggestions = unknown.length > 0 ? suggestCities(unknown[0] ?? "") : ["san-francisco", "miami-dade"];
      return jsonResponse(
        {
          error: "Provide an array of 2 to 5 unique valid city slugs in 'cities'.",
          code: unknown.length > 0 ? "UNKNOWN_CITY_SLUG" : "INVALID_CITY_COUNT",
          unknown,
          valid_params: ["cities"],
          valid_slugs_sample: sampleCities,
          did_you_mean: suggestions,
          retry_url: compareExampleUrl,
          example_url: compareExampleUrl,
          hint: 'Send 2 to 5 unique city slugs from did_you_mean or valid_slugs_sample.',
        },
        400,
        "no-store"
      );
    }
    const matrix = buildCompareMatrix(resolved);
    return jsonResponse(
      {
        cities: matrix.cities.map((c) => c.slug),
        deltas_only: matrix.rows.filter((r) => r.differs),
        rows: matrix.rows,
        verified_at: matrix.verified_at,
      },
      200,
      "no-store"
    );
  }

  // --- Editorial & Data Routes ---
  const mdCache = isMdExt ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED;
  if (cleanPath === "/") {
    if (isMdExt || wantsMarkdown(request)) return mdResponse(renderHomeMarkdown(origin), 200, mdCache);
    if (wantsJson(request)) {
      return jsonResponse({
        metadata: DATA.metadata,
        count_cities: CITIES.length,
        count_states: Object.keys(STATE_BASELINES).length,
        cities: CITIES,
        state_baselines: STATE_BASELINES,
      });
    }
    return htmlResponse(renderHomePage(origin));
  }

  if (cleanPath.startsWith("/city/")) {
    const rawSlug = cleanPath.slice("/city/".length);
    const city = resolveCity(rawSlug);
    if (!city) return notFoundResponse(pathname, false, origin);
    if (isMdExt || wantsMarkdown(request)) return mdResponse(renderCityMarkdown(city, origin), 200, mdCache);
    if (wantsJson(request)) return jsonResponse(city);
    return htmlResponse(renderCityPage(city, origin));
  }

  if (cleanPath.startsWith("/state/")) {
    const rawState = cleanPath.slice("/state/".length);
    const hit = resolveState(rawState);
    if (!hit) return notFoundResponse(pathname, false, origin);
    if (isMdExt || wantsMarkdown(request)) return mdResponse(renderStateMarkdown(hit.abbr, hit.record, origin), 200, mdCache);
    if (wantsJson(request)) {
      return jsonResponse({
        state: hit.abbr,
        ...hit.record,
        tracked_cities: CITIES.filter((c) => c.state === hit.abbr),
        verified_at: VERIFIED_AT,
      });
    }
    return htmlResponse(renderStatePage(hit.abbr, hit.record, origin));
  }

  if (cleanPath === "/solver") {
    if (isMdExt || wantsMarkdown(request)) {
      return mdResponse(
        `# SpecVerify Building Code & Permit Solver\n\nUse \`GET ${origin}/api/v1/solve?city=san-francisco&project_type=residential_solar&format=compact\` or visit ${origin}/solver.\n\nSupported project types: ${PROJECT_TYPES.join(", ")}.\n`,
        200,
        mdCache
      );
    }
    return htmlResponse(renderSolverPage(url, origin));
  }

  if (cleanPath === "/compare") {
    if (isMdExt || wantsMarkdown(request)) {
      return mdResponse(
        `# SpecVerify City Code Comparison\n\nUse \`POST ${origin}/api/v1/compare\` with JSON body \`{"cities":["san-francisco","chicago","miami-dade"]}\` or visit ${origin}/compare.\n`,
        200,
        mdCache
      );
    }
    return htmlResponse(renderComparePage(url, origin));
  }

  if (cleanPath === "/dossier-request") {
    return handleDossierRequest(request, url, origin);
  }

  if (cleanPath === "/about" || cleanPath === "/privacy" || cleanPath === "/terms" || cleanPath === "/contact") {
    const slug = cleanPath.slice(1) as "about" | "privacy" | "terms" | "contact";
    if (isMdExt || wantsMarkdown(request)) {
      return mdResponse(`# ${slug.toUpperCase()} — SpecVerify Building Codes\n\nSee ${origin}/${slug}\n`, 200, mdCache);
    }
    return htmlResponse(renderStaticPage(slug, origin));
  }

  return notFoundResponse(pathname, pathname.startsWith("/api/") || wantsJson(request), origin);
}

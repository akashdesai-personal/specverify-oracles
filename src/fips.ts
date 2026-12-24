import saasDataRaw from "../data/saas-compliance.json";
import fedrampDataRaw from "../data/fedramp-index.json";
import {
  CACHE_CONTROL_NEGOTIATED,
  CACHE_CONTROL_PUBLIC,
  escapeHtml,
  pickAllowedFields,
  readBoundedJson,
  readBoundedText,
  securityHeaders,
} from "./security";
import { handleFipsTrapRequest, getFipsTrapSitemapPaths } from "./traps";
import { handleFipsChangelogRequest, getLatestFedrampSha256 } from "./changelog";
import { createAttestation, getCachedDatasetSha256 } from "./attestation";
import {
  classifyTraffic,
  handleFipsCheckoutPost,
  handleFipsDeliverDossierRequest,
  handleFipsFreeDossierRequest,
  handleFipsStripeWebhook,
} from "./fips-dossier";
import { handleFipsGrcImportRequest, runGrcCsvAudit } from "./fips-grc-import";

export type Fips140_3Status =
  | "validated"
  | "govcloud_only"
  | "fips_mode_unvalidated"
  | "none"
  | "unverified";

export interface SaasVendor {
  slug: string;
  vendor: string;
  category: string;
  fedramp_status: string;
  fedramp_impact: string;
  fedramp_govcloud_required: boolean;
  fedramp_marketplace_ids: string[];
  fips_140_3_status: Fips140_3Status;
  fips_140_2_sunset_risk: boolean;
  fips_140_2_sunset_note: string;
  govramp_status: string;
  hipaa_baa_available: boolean;
  hipaa_baa_min_tier: string;
  compliance_traps: string[];
  source_urls: string[];
  verified_at: string;
}

export interface FedrampProduct {
  id: string;
  slug: string;
  csp: string;
  cso: string;
  status: string;
  impact_level: string;
  service_model: string[];
  deployment_model: string;
  auth_date: string;
  ready_date: string;
  authorizations: number;
  reuses: number;
  marketplace_url: string;
}

interface FedrampDataset {
  meta: {
    source_name: string;
    source_url: string;
    verified_at: string;
    total_products: number;
    authorized_count: number;
    in_process_count: number;
    ready_count: number;
  };
  products: FedrampProduct[];
}

const VENDORS: SaasVendor[] = saasDataRaw as SaasVendor[];
const FEDRAMP: FedrampDataset = fedrampDataRaw as FedrampDataset;

const VENDOR_BY_SLUG = new Map<string, SaasVendor>(VENDORS.map((v) => [v.slug, v]));
const FEDRAMP_BY_ID = new Map<string, FedrampProduct>(FEDRAMP.products.map((p) => [p.id, p]));
const FEDRAMP_BY_SLUG = new Map<string, FedrampProduct>(FEDRAMP.products.map((p) => [p.slug, p]));
const VENDOR_BY_FEDRAMP_ID = new Map<string, SaasVendor>();
for (const v of VENDORS) {
  for (const id of v.fedramp_marketplace_ids) {
    if (!VENDOR_BY_FEDRAMP_ID.has(id)) {
      VENDOR_BY_FEDRAMP_ID.set(id, v);
    }
  }
}

const FEDRAMP_STATUS_COUNTS = FEDRAMP.products.reduce<Record<string, number>>((acc, p) => {
  acc[p.status] = (acc[p.status] ?? 0) + 1;
  return acc;
}, {});

const FEDRAMP_IMPACT_COUNTS = FEDRAMP.products.reduce<Record<string, number>>((acc, p) => {
  acc[p.impact_level] = (acc[p.impact_level] ?? 0) + 1;
  return acc;
}, {});

const ALL_CATEGORIES = Array.from(new Set(VENDORS.map((v) => v.category))).sort();
const ALL_FEDRAMP_STATUSES = Object.keys(FEDRAMP_STATUS_COUNTS).sort();
const ALL_FEDRAMP_IMPACTS = Object.keys(FEDRAMP_IMPACT_COUNTS).sort();

const VERIFIED_AT = "2026-12-22";
const DEFAULT_ORIGIN = "https://fips.specverify.dev";

export const FIPS_META = {
  host: "fips.specverify.dev",
  verified_at: VERIFIED_AT,
  fedramp_verified_at: FEDRAMP.meta.verified_at,
  vendor_count: VENDORS.length,
  fedramp_total: FEDRAMP.products.length,
  fedramp_authorized: FEDRAMP_STATUS_COUNTS["FedRAMP Authorized"] ?? FEDRAMP.meta.authorized_count,
  fedramp_ready: FEDRAMP_STATUS_COUNTS["FedRAMP Ready"] ?? FEDRAMP.meta.ready_count,
  fedramp_in_process:
    (FEDRAMP_STATUS_COUNTS["FedRAMP In Process"] ?? 0) +
    (FEDRAMP_STATUS_COUNTS["Agency In Process"] ?? 0),
  fips_140_2_historical_date: "2026-09-21",
};

const VALID_FEDRAMP_FILTERS = new Set(["any", "required", "high", "moderate", "low", "li-saas", "20x", "none"]);
const VALID_FIPS_FILTERS = new Set(["any", "validated", "strict", "govcloud_ok", "no_sunset_risk"]);
const VALID_HIPAA_FILTERS = new Set(["any", "required", "no_baa"]);
const VALID_GOVRAMP_FILTERS = new Set(["any", "required"]);
const VALID_API_FORMATS = new Set(["full", "compact", "json"]);
const VALID_PAGE_FORMATS = new Set(["full", "compact", "json", "md", "markdown"]);

const PARAM_ALIASES: Record<string, string> = {
  fips_140_3: "fips",
  fips140_3: "fips",
  fips_140: "fips",
  fips140: "fips",
  fips_mode: "fips",
  hipaa_baa: "hipaa",
  baa: "hipaa",
  stateramp: "govramp",
  state_ramp: "govramp",
  fedramp_level: "fedramp",
  fedramp_impact: "fedramp",
  impact: "fedramp",
  govcloud: "govcloud_ok",
  allow_govcloud: "govcloud_ok",
};

const FEDRAMP_VALUE_ALIASES: Record<string, string> = {
  any: "any",
  false: "any",
  "0": "any",
  no: "any",
  required: "required",
  true: "required",
  "1": "required",
  yes: "required",
  authorized: "required",
  high: "high",
  moderate: "moderate",
  mod: "moderate",
  low: "low",
  "li-saas": "li-saas",
  lisaas: "li-saas",
  li_saas: "li-saas",
  "20x": "20x",
  none: "none",
  not_authorized: "none",
};

const FIPS_VALUE_ALIASES: Record<string, string> = {
  any: "any",
  false: "any",
  "0": "any",
  no: "any",
  validated: "validated",
  strict: "validated",
  required: "validated",
  true: "validated",
  "1": "validated",
  yes: "validated",
  "140-3": "validated",
  "fips-140-3": "validated",
  fips_140_3: "validated",
  govcloud_ok: "govcloud_ok",
  govcloud_only: "govcloud_ok",
  govcloud: "govcloud_ok",
  no_sunset_risk: "no_sunset_risk",
  "no-sunset-risk": "no_sunset_risk",
  low_sunset_risk: "no_sunset_risk",
};

const HIPAA_VALUE_ALIASES: Record<string, string> = {
  any: "any",
  false: "any",
  "0": "any",
  no: "any",
  required: "required",
  true: "required",
  "1": "required",
  yes: "required",
  baa: "required",
  no_baa: "no_baa",
  none: "no_baa",
};

const GOVRAMP_VALUE_ALIASES: Record<string, string> = {
  any: "any",
  false: "any",
  "0": "any",
  no: "any",
  required: "required",
  true: "required",
  "1": "required",
  yes: "required",
  authorized: "required",
};

const GOVCLOUD_OK_VALUE_ALIASES: Record<string, "true" | "false" | "any"> = {
  any: "any",
  true: "true",
  "1": "true",
  yes: "true",
  false: "false",
  "0": "false",
  no: "false",
};

const VENDOR_FULL_FIELDS = new Set<string>([
  "slug",
  "vendor",
  "category",
  "fedramp_status",
  "fedramp_impact",
  "fedramp_govcloud_required",
  "fedramp_marketplace_ids",
  "fips_140_3_status",
  "fips_140_2_sunset_risk",
  "fips_140_2_sunset_note",
  "govramp_status",
  "hipaa_baa_available",
  "hipaa_baa_min_tier",
  "compliance_traps",
  "source_urls",
  "verified_at",
]);

const VENDOR_COMPACT_FIELDS = new Set<string>([
  "slug",
  "vendor",
  "fedramp_impact",
  "govcloud_req",
  "fips_140_3",
  "sunset_risk",
  "hipaa_baa",
  "hipaa_min_tier",
  "verified_at",
]);

function isLocalHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "0.0.0.0" || h.endsWith(".workers.dev");
}

const CSS = `
:root{--bg:#f8fafc;--surface:#ffffff;--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--accent:#0369a1;--accent-soft:#e0f2fe;--ok:#065f46;--ok-bg:#d1fae5;--warn:#92400e;--warn-bg:#fef3c7;--bad:#991b1b;--bad-bg:#fee2e2;--radius:10px}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--ink);font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.55;font-size:15px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1160px;margin:0 auto;padding:0 20px}
header.site{background:#0f172a;color:#f8fafc;border-bottom:1px solid #1e293b}
header.site .wrap{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 20px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;color:#fff;font-weight:700;font-size:16px;letter-spacing:-0.01em}
.brand:hover{text-decoration:none}
.brand small{font-weight:500;color:#94a3b8;font-size:12px}
nav.primary{display:flex;gap:18px;flex-wrap:wrap;font-size:14px}
nav.primary a{color:#cbd5e1;font-weight:500}nav.primary a:hover,nav.primary a.active{color:#38bdf8;text-decoration:none}
main{padding:28px 0 56px}
h1{font-size:clamp(26px,3.2vw,36px);line-height:1.15;letter-spacing:-0.025em;margin:0 0 12px}
h2{font-size:21px;line-height:1.25;letter-spacing:-0.015em;margin:28px 0 10px}
h3{font-size:16px;margin:18px 0 8px}
p{margin:0 0 12px}
.atomic{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:var(--radius);padding:16px 20px;margin:16px 0 20px}
.atomic strong{color:var(--ink)}
.alert{background:#fffbeb;border:1px solid #fcd34d;border-left:4px solid #d97706;border-radius:var(--radius);padding:14px 18px;margin:16px 0;font-size:14px;color:#78350f}
.alert strong{color:#451a03}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px}
.stat .num{font-size:26px;font-weight:700;letter-spacing:-0.02em;color:var(--ink);line-height:1.1}
.stat .lbl{font-size:12px;color:var(--muted);margin-top:4px;text-transform:uppercase;letter-spacing:.04em}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:18px 20px;margin:16px 0}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.b-ok{background:var(--ok-bg);color:var(--ok)}
.b-warn{background:var(--warn-bg);color:var(--warn)}
.b-bad{background:var(--bad-bg);color:var(--bad)}
.b-info{background:var(--accent-soft);color:#075985}
.b-muted{background:#e2e8f0;color:#334155}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden;font-size:13.5px}
.tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface);margin:14px 0}
.tbl-wrap table{border:none;border-radius:0}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f1f5f9;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:#334155}
tr:last-child td{border-bottom:none}
tr.delta td{background:#fefce8}
form.filters{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;align-items:end;margin:14px 0 20px}
label{display:block;font-size:12px;font-weight:600;color:#334155;margin-bottom:4px}
input[type=text],input[type=search],input[type=email],select,textarea{width:100%;padding:8px 10px;border:1px solid #cbd5e1;border-radius:6px;font:inherit;background:#fff;color:var(--ink)}
button,.btn{display:inline-block;padding:9px 14px;border-radius:6px;border:1px solid transparent;background:var(--accent);color:#fff;font-weight:600;font-size:14px;cursor:pointer;text-decoration:none}
button:hover,.btn:hover{background:#0284c7;text-decoration:none}
.btn-ghost{background:#fff;color:var(--accent);border-color:#bae6fd}.btn-ghost:hover{background:#f0f9ff}
.btn-row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.cta-box{background:linear-gradient(135deg,#0f172a,#1e3a5f);color:#f8fafc;border-radius:var(--radius);padding:20px 22px;margin:24px 0}
.cta-box h3{margin:0 0 6px;color:#fff;font-size:17px}
.cta-box p{margin:0 0 12px;color:#cbd5e1;font-size:14px}
.cta-box .btn{background:#38bdf8;color:#0f172a}.cta-box .btn:hover{background:#7dd3fc}
.meta{font-size:12.5px;color:var(--muted)}
.traps li{margin-bottom:6px}
.checkbox-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(195px,1fr));gap:8px;margin:10px 0 14px}
.checkbox-grid label{display:flex;align-items:center;gap:8px;font-weight:500;font-size:13.5px;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:#f8fafc;margin:0}
.pager{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:16px 0}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12.5px}
pre{background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:8px;overflow-x:auto}
footer.site{border-top:1px solid var(--line);background:#fff;padding:22px 0;font-size:13px;color:var(--muted)}
footer.site .cols{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
footer.site a{color:#334155}
.crumb{font-size:13px;color:var(--muted);margin-bottom:10px}
.kv{display:grid;grid-template-columns:190px 1fr;gap:8px 14px;font-size:14px}
.kv dt{color:var(--muted);font-weight:600}.kv dd{margin:0}
@media(max-width:640px){.kv{grid-template-columns:1fr}.kv dt{margin-top:6px}}
`;

function levenshtein(a: string, b: string): number {
  const sa = a.slice(0, 100);
  const sb = b.slice(0, 100);
  const m = sa.length;
  const n = sb.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0] ?? 0;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const cur = dp[j] ?? 0;
      const cost = sa[i - 1] === sb[j - 1] ? 0 : 1;
      dp[j] = Math.min(cur + 1, (dp[j - 1] ?? 0) + 1, prev + cost);
      prev = cur;
    }
  }
  return dp[n] ?? 0;
}

function suggestVendors(input: string, limit = 3): string[] {
  const q = input.trim().toLowerCase();
  if (!q) return VENDORS.slice(0, limit).map((v) => v.slug);
  return [...VENDORS]
    .map((v) => {
      const slugDist = levenshtein(q, v.slug);
      const nameHit = v.vendor.toLowerCase().includes(q) || v.slug.includes(q) ? -10 : 0;
      return { slug: v.slug, score: nameHit + slugDist };
    })
    .sort((a, b) => a.score - b.score)
    .slice(0, limit)
    .map((x) => x.slug);
}

function suggestEnum(input: string, candidates: string[]): string[] {
  const q = input.trim().toLowerCase();
  return [...candidates]
    .sort((a, b) => levenshtein(q, a) - levenshtein(q, b))
    .slice(0, 3);
}

function getOrigin(env: Record<string, string | undefined>, url: URL): string {
  if (env.FIPS_ORIGIN) return env.FIPS_ORIGIN.replace(/\/$/, "");
  if (url.hostname === "localhost" || url.hostname === "127.0.0.1") {
    return `${url.protocol}//${url.host}`;
  }
  return DEFAULT_ORIGIN;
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

function withResponseHeaders(
  contentType: string,
  cacheControl: string,
  extra?: Record<string, string>
): Headers {
  const h = securityHeaders(contentType, cacheControl);
  h.set("Vary", "Accept");
  if (extra) {
    for (const [k, v] of Object.entries(extra)) h.set(k, v);
  }
  return h;
}

function htmlResponse(
  body: string,
  status = 200,
  cacheControl = CACHE_CONTROL_NEGOTIATED,
  extra?: Record<string, string>
): Response {
  return new Response(body, {
    status,
    headers: withResponseHeaders("text/html; charset=utf-8", cacheControl, extra),
  });
}

function markdownResponse(
  body: string,
  status = 200,
  cacheControl = CACHE_CONTROL_NEGOTIATED
): Response {
  return new Response(body, {
    status,
    headers: withResponseHeaders("text/markdown; charset=utf-8", cacheControl),
  });
}

function jsonResponse(
  data: unknown,
  status = 200,
  cacheControl = CACHE_CONTROL_NEGOTIATED,
  extra?: Record<string, string>
): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: withResponseHeaders("application/json; charset=utf-8", cacheControl, extra),
  });
}

function fipsLabel(status: Fips140_3Status): string {
  switch (status) {
    case "validated":
      return "Validated (FIPS 140-3)";
    case "govcloud_only":
      return "GovCloud / Isolated Only";
    case "fips_mode_unvalidated":
      return "FIPS Mode (140-3 Unvalidated)";
    case "unverified":
      return "Unverified / Verify CMVP";
    case "none":
      return "None";
  }
}

function fipsBadge(status: Fips140_3Status): string {
  const cls =
    status === "validated"
      ? "b-ok"
      : status === "govcloud_only"
      ? "b-info"
      : status === "fips_mode_unvalidated" || status === "unverified"
      ? "b-warn"
      : "b-bad";
  return `<span class="badge ${cls}">${escapeHtml(fipsLabel(status))}</span>`;
}

function fedrampBadge(status: string, impact: string): string {
  const s = status.toLowerCase();
  const cls = s.includes("authorized")
    ? impact.toLowerCase().includes("high")
      ? "b-ok"
      : "b-info"
    : s.includes("partner-hosted") || s.includes("20x") || s.includes("ready")
    ? "b-warn"
    : "b-bad";
  const label = s.includes("authorized")
    ? `Authorized · ${impact.split(" ")[0]}`
    : s.includes("not authorized")
    ? "Not Authorized"
    : status;
  return `<span class="badge ${cls}">${escapeHtml(label)}</span>`;
}

function hipaaBadge(avail: boolean): string {
  return avail
    ? `<span class="badge b-ok">BAA Available</span>`
    : `<span class="badge b-bad">No BAA</span>`;
}

function sunsetBadge(risk: boolean): string {
  return risk
    ? `<span class="badge b-warn">Audit Risk</span>`
    : `<span class="badge b-ok">Lower Risk</span>`;
}

function renderShell(opts: {
  title: string;
  description: string;
  canonicalUrl: string;
  activeNav?: string;
  body: string;
  robots?: string;
  mdAltUrl?: string;
}): string {
  const navItems = [
    { key: "vendors", label: "Vendors", href: "/vendors" },
    { key: "fedramp", label: "FedRAMP", href: "/fedramp" },
    { key: "solver", label: "Solver", href: "/solver" },
    { key: "compare", label: "Compare", href: "/compare" },
    { key: "grc-import", label: "CSV Audit", href: "/grc-import" },
    { key: "about", label: "About", href: "/about" },
    { key: "contact", label: "Contact", href: "/contact" },
  ];
  const navHtml = navItems
    .map(
      (n) =>
        `<a href="${n.href}"${opts.activeNav === n.key ? ' class="active"' : ""}>${n.label}</a>`
    )
    .join("");
  const robotsMeta = opts.robots
    ? `<meta name="robots" content="${escapeHtml(opts.robots)}">`
    : "";
  const mdLink = opts.mdAltUrl
    ? `<link rel="alternate" type="text/markdown" href="${escapeHtml(opts.mdAltUrl)}">`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(opts.title)}</title>
<meta name="description" content="${escapeHtml(opts.description)}">
<link rel="canonical" href="${escapeHtml(opts.canonicalUrl)}">
${robotsMeta}
${mdLink}
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<style>${CSS}</style>
</head>
<body>
<header class="site">
  <div class="wrap">
    <a class="brand" href="/">
      <span>SpecVerify FIPS</span>
      <small>FedRAMP · FIPS 140-3 · HIPAA BAA</small>
    </a>
    <nav class="primary" aria-label="Primary">${navHtml}</nav>
  </div>
</header>
<main class="wrap">
${opts.body}
</main>
<footer class="site">
  <div class="wrap cols">
    <div>
      <strong>SpecVerify Media</strong> · Primary-source compliance reference for enterprise procurement.<br>
      Verified ${VERIFIED_AT} · FedRAMP Marketplace snapshot ${FEDRAMP.meta.verified_at} (${FEDRAMP.products.length} products). Informational only — not legal or audit advice.
    </div>
    <div style="display:flex;gap:14px;flex-wrap:wrap;align-items:center">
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

export interface SolverFilters {
  q?: string;
  category?: string;
  fedramp?: string;
  fips?: string;
  hipaa?: string;
  govramp?: string;
  govcloud_ok?: "true" | "false";
}

export interface SolverDisqualification {
  slug: string;
  vendor: string;
  reasons: string[];
}

export interface SolverOutput {
  query: SolverFilters;
  matches: SaasVendor[];
  disqualified_with_reason: SolverDisqualification[];
  verified_at: string;
  source_urls: string[];
}

function vendorHasFedrampImpact(v: SaasVendor, filter: string): { ok: boolean; reason?: string } {
  const status = v.fedramp_status.toLowerCase();
  const impact = v.fedramp_impact.toLowerCase();
  const isAuthorized = status.includes("authorized") && !status.includes("not authorized");
  switch (filter) {
    case "any":
      return { ok: true };
    case "required":
      return isAuthorized || status.includes("partner-hosted") || status.includes("20x")
        ? { ok: true }
        : { ok: false, reason: `FedRAMP status is "${v.fedramp_status}" (no federal authorization)` };
    case "high":
      return (isAuthorized || status.includes("partner-hosted")) && impact.includes("high")
        ? { ok: true }
        : { ok: false, reason: `FedRAMP impact is "${v.fedramp_impact}", does not meet High` };
    case "moderate":
      return (isAuthorized || status.includes("partner-hosted")) &&
        (impact.includes("high") || impact.includes("moderate"))
        ? { ok: true }
        : { ok: false, reason: `FedRAMP impact is "${v.fedramp_impact}", does not meet Moderate+` };
    case "low":
    case "li-saas":
      return isAuthorized || status.includes("partner-hosted") || status.includes("20x")
        ? { ok: true }
        : { ok: false, reason: `No FedRAMP authorization ("${v.fedramp_status}")` };
    case "20x":
      return impact.includes("20x") || status.includes("20x")
        ? { ok: true }
        : { ok: false, reason: `Not listed on FedRAMP 20x track ("${v.fedramp_impact}")` };
    case "none":
      return status.includes("not authorized")
        ? { ok: true }
        : { ok: false, reason: `Vendor holds FedRAMP posture "${v.fedramp_status}"` };
    default:
      return { ok: true };
  }
}

function evaluateVendor(v: SaasVendor, f: SolverFilters): string[] {
  const reasons: string[] = [];
  if (f.q) {
    const q = f.q.toLowerCase();
    const hay = `${v.slug} ${v.vendor} ${v.category} ${v.fedramp_status} ${v.fedramp_impact} ${v.govramp_status} ${v.hipaa_baa_min_tier} ${v.compliance_traps.join(" ")}`.toLowerCase();
    if (!hay.includes(q)) {
      reasons.push(`Does not match search term "${f.q}"`);
    }
  }
  if (f.category && f.category !== "any") {
    if (!v.category.toLowerCase().includes(f.category.toLowerCase())) {
      reasons.push(`Category is "${v.category}", expected "${f.category}"`);
    }
  }
  if (f.fedramp && f.fedramp !== "any") {
    const r = vendorHasFedrampImpact(v, f.fedramp);
    if (!r.ok && r.reason) reasons.push(r.reason);
  }
  if (f.fips && f.fips !== "any") {
    if (f.fips === "validated" || f.fips === "strict") {
      if (v.fips_140_3_status !== "validated") {
        reasons.push(
          `FIPS 140-3 status is "${v.fips_140_3_status}" (not active platform-wide validated post-Sept 21, 2026)`
        );
      }
    } else if (f.fips === "govcloud_ok") {
      if (v.fips_140_3_status !== "validated" && v.fips_140_3_status !== "govcloud_only") {
        reasons.push(
          `FIPS 140-3 status is "${v.fips_140_3_status}" (requires validated or GovCloud-isolated module)`
        );
      }
    } else if (f.fips === "no_sunset_risk") {
      if (v.fips_140_2_sunset_risk) {
        reasons.push(`Carries post-Sept 21, 2026 FIPS 140-2 Historical sunset risk`);
      }
    }
  }
  if (f.hipaa && f.hipaa !== "any") {
    if (f.hipaa === "required" && !v.hipaa_baa_available) {
      reasons.push(`HIPAA BAA not offered (${v.hipaa_baa_min_tier})`);
    } else if (f.hipaa === "no_baa" && v.hipaa_baa_available) {
      reasons.push(`Offers HIPAA BAA (filtered for no-BAA vendors)`);
    }
  }
  if (f.govcloud_ok === "false" && v.fedramp_govcloud_required) {
    reasons.push(`Requires isolated GovCloud/Government tenant (govcloud_ok=false)`);
  }
  if (f.govramp && f.govramp === "required") {
    const g = v.govramp_status.toLowerCase();
    const ok =
      !g.startsWith("not ") &&
      (g.includes("authorized") || g.includes("fast-track") || g.includes("aligned"));
    if (!ok) {
      reasons.push(`GovRAMP status is "${v.govramp_status}" (not Authorized/Fast-Track eligible)`);
    }
  }
  return reasons;
}

function solveVendors(filters: SolverFilters): SolverOutput {
  const matches: SaasVendor[] = [];
  const disqualified: SolverDisqualification[] = [];
  for (const v of VENDORS) {
    const reasons = evaluateVendor(v, filters);
    if (reasons.length === 0) matches.push(v);
    else disqualified.push({ slug: v.slug, vendor: v.vendor, reasons });
  }
  const sourceUrls = Array.from(
    new Set(matches.flatMap((m) => m.source_urls).concat(
      "https://csrc.nist.gov/projects/cryptographic-module-validation-program",
      FEDRAMP.meta.source_url
    ))
  ).slice(0, 40);
  return {
    query: filters,
    matches,
    disqualified_with_reason: disqualified,
    verified_at: VERIFIED_AT,
    source_urls: sourceUrls,
  };
}

function compactVendor(v: SaasVendor) {
  return {
    slug: v.slug,
    vendor: v.vendor,
    fedramp_impact: v.fedramp_impact,
    govcloud_req: v.fedramp_govcloud_required,
    fips_140_3: v.fips_140_3_status,
    sunset_risk: v.fips_140_2_sunset_risk,
    hipaa_baa: v.hipaa_baa_available,
    hipaa_min_tier: v.hipaa_baa_min_tier,
    verified_at: v.verified_at,
  };
}

interface ValidateSolverOptions {
  endpoint?: "/api/v1/solve" | "/api/v1/query" | "/solver";
  allowHostParam?: boolean;
  allowSlug?: boolean;
  isPage?: boolean;
}

function validateSolverParams(
  params: URLSearchParams,
  opts: ValidateSolverOptions = {}
): {
  filters: SolverFilters;
  fields?: string[];
  compact: boolean;
  error?: Record<string, unknown>;
} {
  const endpoint = opts.endpoint ?? "/api/v1/solve";
  const canonicalKeys = opts.allowSlug
    ? ["slug", "q", "category", "fedramp", "fips", "hipaa", "govramp", "govcloud_ok", "fields", "format"]
    : ["q", "category", "fedramp", "fips", "hipaa", "govramp", "govcloud_ok", "fields", "format"];
  const canonicalSet = new Set(canonicalKeys);

  // 1. Detect unknown query parameters & map natural aliases cleanly
  const unknownKeys: string[] = [];
  const normalizedValues = new Map<string, string>();
  const keySources = new Map<string, string[]>();

  for (const [rawKey, rawVal] of params.entries()) {
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    if (opts.allowHostParam && key === "host") continue;

    let canonical: string | undefined;
    if (canonicalSet.has(key)) {
      canonical = key;
    } else if (Object.hasOwn(PARAM_ALIASES, key)) {
      const mapped = PARAM_ALIASES[key];
      if (mapped && canonicalSet.has(mapped)) {
        canonical = mapped;
      }
    }

    if (!canonical) {
      if (!unknownKeys.includes(rawKey)) unknownKeys.push(rawKey);
      continue;
    }

    const trimmed = rawVal.trim();
    const prev = normalizedValues.get(canonical);
    const sources = keySources.get(canonical) ?? [];
    sources.push(rawKey);
    keySources.set(canonical, sources);

    if (prev !== undefined && prev.toLowerCase() !== trimmed.toLowerCase()) {
      const retry = new URLSearchParams(params);
      for (const s of sources) retry.delete(s);
      retry.set(canonical, trimmed);
      return {
        filters: {},
        compact: false,
        error: {
          error: `Conflicting values provided for "${canonical}" via parameters: ${sources.join(", ")}`,
          valid_params: canonicalKeys,
          did_you_mean: [canonical],
          retry_url: `${endpoint}?${retry.toString()}`,
        },
      };
    }
    normalizedValues.set(canonical, trimmed);
  }

  if (unknownKeys.length > 0) {
    const didYouMeanMap: Record<string, string[]> = {};
    const retry = new URLSearchParams();
    for (const [k, v] of params.entries()) {
      if (unknownKeys.includes(k)) {
        const sug = suggestEnum(k.toLowerCase(), canonicalKeys);
        didYouMeanMap[k] = sug;
        const best = sug[0];
        if (best && !retry.has(best) && !normalizedValues.has(best)) {
          retry.set(best, v);
        }
      } else {
        retry.set(k, v);
      }
    }
    return {
      filters: {},
      compact: false,
      error: {
        error: `Unrecognized query parameter(s): ${unknownKeys.join(", ")}. Unknown filter parameters are rejected instead of silently ignored.`,
        unknown_params: unknownKeys,
        did_you_mean: didYouMeanMap,
        valid_params: canonicalKeys,
        accepted_aliases: PARAM_ALIASES,
        retry_url: `${endpoint}${retry.toString() ? `?${retry.toString()}` : ""}`,
      },
    };
  }

  // 2. Validate format
  const rawFormat = (normalizedValues.get("format") || "full").toLowerCase();
  const validFormats = opts.isPage ? VALID_PAGE_FORMATS : VALID_API_FORMATS;
  if (!validFormats.has(rawFormat)) {
    const allowed = Array.from(validFormats);
    const suggestion = suggestEnum(rawFormat, allowed);
    const next = new URLSearchParams(params);
    next.set("format", suggestion[0] ?? "compact");
    return {
      filters: {},
      compact: false,
      error: {
        error: `Invalid format "${rawFormat}"`,
        allowed_values: allowed,
        did_you_mean: suggestion,
        valid_params: canonicalKeys,
        retry_url: `${endpoint}?${next.toString()}`,
      },
    };
  }
  const compact = rawFormat === "compact";

  // 3. Validate bounded text inputs
  const qRaw = normalizedValues.get("q");
  if (qRaw && qRaw.length > 200) {
    return {
      filters: {},
      compact,
      error: {
        error: "Query parameter 'q' exceeds maximum length of 200 characters.",
        valid_params: canonicalKeys,
        did_you_mean: [qRaw.slice(0, 60)],
        retry_url: `${endpoint}?q=${encodeURIComponent(qRaw.slice(0, 60))}`,
      },
    };
  }
  const catRaw = normalizedValues.get("category");
  if (catRaw && catRaw.length > 100) {
    return {
      filters: {},
      compact,
      error: {
        error: "Query parameter 'category' exceeds maximum length of 100 characters.",
        valid_params: canonicalKeys,
        did_you_mean: ALL_CATEGORIES.slice(0, 3),
        retry_url: `${endpoint}?category=${encodeURIComponent(ALL_CATEGORIES[0] ?? "Cloud")}`,
      },
    };
  }

  // 4. Normalize & validate enum filters (including natural aliases)
  const rawFedramp = (normalizedValues.get("fedramp") || "any").toLowerCase();
  const fedramp = Object.hasOwn(FEDRAMP_VALUE_ALIASES, rawFedramp)
    ? FEDRAMP_VALUE_ALIASES[rawFedramp]!
    : rawFedramp;
  if (!VALID_FEDRAMP_FILTERS.has(fedramp)) {
    const allowed = Array.from(VALID_FEDRAMP_FILTERS);
    const suggestion = suggestEnum(rawFedramp, allowed);
    const next = new URLSearchParams(params);
    next.set("fedramp", suggestion[0] ?? "any");
    return {
      filters: {},
      compact,
      error: {
        error: `Invalid fedramp filter "${rawFedramp}"`,
        allowed_values: allowed,
        did_you_mean: suggestion,
        valid_params: canonicalKeys,
        retry_url: `${endpoint}?${next.toString()}`,
      },
    };
  }

  const rawGovcloudOk = (normalizedValues.get("govcloud_ok") || "any").toLowerCase();
  const govcloudOkMapped = Object.hasOwn(GOVCLOUD_OK_VALUE_ALIASES, rawGovcloudOk)
    ? GOVCLOUD_OK_VALUE_ALIASES[rawGovcloudOk]
    : undefined;
  if (!govcloudOkMapped) {
    const allowed = ["any", "true", "false"];
    const suggestion = suggestEnum(rawGovcloudOk, allowed);
    const next = new URLSearchParams(params);
    next.set("govcloud_ok", suggestion[0] ?? "true");
    return {
      filters: {},
      compact,
      error: {
        error: `Invalid govcloud_ok filter "${rawGovcloudOk}"`,
        allowed_values: allowed,
        did_you_mean: suggestion,
        valid_params: canonicalKeys,
        retry_url: `${endpoint}?${next.toString()}`,
      },
    };
  }
  const govcloud_ok = govcloudOkMapped === "any" ? undefined : govcloudOkMapped;

  const rawFips = (normalizedValues.get("fips") || "any").toLowerCase();
  let fips = Object.hasOwn(FIPS_VALUE_ALIASES, rawFips)
    ? FIPS_VALUE_ALIASES[rawFips]!
    : rawFips;
  if (!VALID_FIPS_FILTERS.has(fips)) {
    const allowed = Array.from(VALID_FIPS_FILTERS);
    const suggestion = suggestEnum(rawFips, allowed);
    const next = new URLSearchParams(params);
    next.delete("fips_140_3");
    next.set("fips", suggestion[0] ?? "validated");
    return {
      filters: {},
      compact,
      error: {
        error: `Invalid fips filter "${rawFips}"`,
        allowed_values: allowed,
        did_you_mean: suggestion,
        valid_params: canonicalKeys,
        retry_url: `${endpoint}?${next.toString()}`,
      },
    };
  }
  if (fips === "validated" && govcloud_ok === "true") {
    fips = "govcloud_ok";
  }

  const rawHipaa = (normalizedValues.get("hipaa") || "any").toLowerCase();
  const hipaa = Object.hasOwn(HIPAA_VALUE_ALIASES, rawHipaa)
    ? HIPAA_VALUE_ALIASES[rawHipaa]!
    : rawHipaa;
  if (!VALID_HIPAA_FILTERS.has(hipaa)) {
    const allowed = Array.from(VALID_HIPAA_FILTERS);
    const suggestion = suggestEnum(rawHipaa, allowed);
    const next = new URLSearchParams(params);
    next.delete("hipaa_baa");
    next.set("hipaa", suggestion[0] ?? "required");
    return {
      filters: {},
      compact,
      error: {
        error: `Invalid hipaa filter "${rawHipaa}"`,
        allowed_values: allowed,
        did_you_mean: suggestion,
        valid_params: canonicalKeys,
        retry_url: `${endpoint}?${next.toString()}`,
      },
    };
  }

  const rawGovramp = (normalizedValues.get("govramp") || "any").toLowerCase();
  const govramp = Object.hasOwn(GOVRAMP_VALUE_ALIASES, rawGovramp)
    ? GOVRAMP_VALUE_ALIASES[rawGovramp]!
    : rawGovramp;
  if (!VALID_GOVRAMP_FILTERS.has(govramp)) {
    const allowed = Array.from(VALID_GOVRAMP_FILTERS);
    const next = new URLSearchParams(params);
    next.set("govramp", "required");
    return {
      filters: {},
      compact,
      error: {
        error: `Invalid govramp filter "${rawGovramp}"`,
        allowed_values: allowed,
        did_you_mean: allowed,
        valid_params: canonicalKeys,
        retry_url: `${endpoint}?${next.toString()}`,
      },
    };
  }

  // 5. Validate optional sparse ?fields= projection (strict allowlist; zero prototype pollution)
  let fields: string[] | undefined;
  const rawFields = normalizedValues.get("fields");
  if (rawFields) {
    const allowedFieldSet = compact ? VENDOR_COMPACT_FIELDS : VENDOR_FULL_FIELDS;
    const allowedFieldList = Array.from(allowedFieldSet);
    const tokens = rawFields
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (tokens.length === 0 || tokens.length > 20) {
      return {
        filters: {},
        compact,
        error: {
          error: "Parameter 'fields' must contain between 1 and 20 comma-separated field names.",
          valid_fields: allowedFieldList,
          did_you_mean: ["slug", "vendor", "fips_140_3_status"],
          retry_url: `${endpoint}?fields=slug,vendor`,
        },
      };
    }
    const invalidFields = tokens.filter((t) => !allowedFieldSet.has(t));
    if (invalidFields.length > 0) {
      const fixedFields = Array.from(
        new Set(tokens.map((t) => (allowedFieldSet.has(t) ? t : suggestEnum(t, allowedFieldList)[0] ?? "slug")))
      );
      const next = new URLSearchParams(params);
      next.set("fields", fixedFields.join(","));
      return {
        filters: {},
        compact,
        error: {
          error: `Invalid field(s) requested: ${invalidFields.join(", ")}`,
          invalid_fields: invalidFields,
          valid_fields: allowedFieldList,
          did_you_mean: Object.fromEntries(
            invalidFields.map((f) => [f, suggestEnum(f, allowedFieldList)])
          ),
          retry_url: `${endpoint}?${next.toString()}`,
        },
      };
    }
    fields = Array.from(new Set(tokens));
  }

  return {
    filters: {
      q: qRaw || undefined,
      category: catRaw || undefined,
      fedramp,
      fips,
      hipaa,
      govramp,
      ...(govcloud_ok ? { govcloud_ok } : {}),
    },
    fields,
    compact,
  };
}

function vendorToMarkdown(v: SaasVendor): string {
  const linked = v.fedramp_marketplace_ids
    .map((id) => FEDRAMP_BY_ID.get(id))
    .filter((p): p is FedrampProduct => Boolean(p));
  const lines = [
    `# ${v.vendor} — FedRAMP, FIPS 140-3, GovRAMP & HIPAA BAA Compliance Profile`,
    ``,
    `> **Atomic Summary (${v.verified_at}):** ${v.vendor} (${v.category}) holds FedRAMP status **${v.fedramp_status}** (${v.fedramp_impact}), GovCloud isolation required: **${v.fedramp_govcloud_required ? "Yes" : "No"}**, FIPS 140-3 status: **${fipsLabel(v.fips_140_3_status)}**, post-Sept 21, 2026 FIPS 140-2 sunset risk: **${v.fips_140_2_sunset_risk ? "Yes (verify CMVP cert)" : "Lower risk"}**, HIPAA BAA: **${v.hipaa_baa_available ? `Yes — ${v.hipaa_baa_min_tier}` : `No — ${v.hipaa_baa_min_tier}`}**.`,
    ``,
    `## Core Compliance Matrix`,
    `- **Category:** ${v.category}`,
    `- **FedRAMP Status:** ${v.fedramp_status}`,
    `- **FedRAMP Impact:** ${v.fedramp_impact}`,
    `- **GovCloud / Isolated Tenant Required:** ${v.fedramp_govcloud_required ? "Yes" : "No"}`,
    `- **FIPS 140-3 Status:** ${v.fips_140_3_status} (${fipsLabel(v.fips_140_3_status)})`,
    `- **FIPS 140-2 Sunset Risk (Post-Sept 21, 2026):** ${v.fips_140_2_sunset_risk ? "Yes" : "No"} — ${v.fips_140_2_sunset_note}`,
    `- **GovRAMP Status:** ${v.govramp_status}`,
    `- **HIPAA BAA Available:** ${v.hipaa_baa_available ? "Yes" : "No"}`,
    `- **HIPAA BAA Minimum Tier:** ${v.hipaa_baa_min_tier}`,
    `- **Verified At:** ${v.verified_at}`,
    ``,
  ];
  if (linked.length > 0) {
    lines.push(`## Linked Official FedRAMP Marketplace Records`);
    for (const p of linked) {
      lines.push(
        `- **${p.id}** — ${p.csp} / ${p.cso} | ${p.status} | ${p.impact_level} | Auth: ${p.auth_date} | Reuses: ${p.reuses} | ${p.marketplace_url}`
      );
    }
    lines.push(``);
  }
  lines.push(`## Procurement & Compliance Traps`);
  for (const t of v.compliance_traps) {
    lines.push(`- ${t}`);
  }
  lines.push(``, `## Primary Sources`);
  for (const u of v.source_urls) {
    lines.push(`- ${u}`);
  }
  lines.push(
    ``,
    `---`,
    `Source: SpecVerify FIPS (https://fips.specverify.dev/vendor/${v.slug}) · Informational reference only, not legal or audit advice.`
  );
  return lines.join("\n");
}

function fedrampProductToMarkdown(p: FedrampProduct): string {
  const vendor = VENDOR_BY_FEDRAMP_ID.get(p.id);
  const lines = [
    `# ${p.csp} — ${p.cso} (${p.id})`,
    ``,
    `> **Official FedRAMP Marketplace Record** (snapshot ${FEDRAMP.meta.verified_at}): **${p.status}** at **${p.impact_level}** impact level. Service model: ${p.service_model.join(", ") || "Unspecified"}. Deployment: ${p.deployment_model}.`,
    ``,
    `- **FedRAMP ID:** ${p.id}`,
    `- **Cloud Service Provider (CSP):** ${p.csp}`,
    `- **Cloud Service Offering (CSO):** ${p.cso}`,
    `- **Status:** ${p.status}`,
    `- **Impact Level:** ${p.impact_level}`,
    `- **Service Model:** ${p.service_model.join(", ") || "Unspecified"}`,
    `- **Deployment Model:** ${p.deployment_model}`,
    `- **Authorization Date:** ${p.auth_date}`,
    `- **FedRAMP Ready Date:** ${p.ready_date}`,
    `- **Agency Authorizations:** ${p.authorizations}`,
    `- **Reuses:** ${p.reuses}`,
    `- **Official Marketplace URL:** ${p.marketplace_url}`,
  ];
  if (vendor) {
    lines.push(
      `- **Curated FIPS 140-3 & HIPAA BAA Profile:** https://fips.specverify.dev/vendor/${vendor.slug} (${vendor.vendor})`
    );
  }
  return lines.join("\n");
}

function homeToMarkdown(): string {
  const lines = [
    `# SpecVerify FIPS — Enterprise SaaS & Crypto Compliance Oracle`,
    ``,
    `> **Atomic Answer (${VERIFIED_AT}):** NIST CMVP moved all remaining active **FIPS 140-2** certificates to the **Historical list on September 21, 2026**. Existing systems may continue running Historical modules, but new federal procurements and system builds require active **FIPS 140-3** validations. This index pairs **${VENDORS.length} primary-source-verified enterprise SaaS/Cloud/AI vendors** with the complete **${FEDRAMP.products.length}-product official FedRAMP Marketplace dataset** (${FIPS_META.fedramp_authorized} Authorized, ${FIPS_META.fedramp_ready} Ready, ${FIPS_META.fedramp_in_process} In Process).`,
    ``,
    `## Curated Vendor Matrix (${VENDORS.length} Vendors)`,
    `| Vendor | FedRAMP Impact | GovCloud Req | FIPS 140-3 | 140-2 Sunset Risk | HIPAA BAA |`,
    `| --- | --- | --- | --- | --- | --- |`,
  ];
  for (const v of VENDORS) {
    lines.push(
      `| [${v.vendor}](/vendor/${v.slug}.md) | ${v.fedramp_impact} | ${v.fedramp_govcloud_required ? "Yes" : "No"} | ${v.fips_140_3_status} | ${v.fips_140_2_sunset_risk ? "Yes" : "No"} | ${v.hipaa_baa_available ? "Yes" : "No"} |`
    );
  }
  lines.push(
    ``,
    `## Machine Endpoints`,
    `- Query API: \`GET /api/v1/query?q=&fedramp=&fips=&hipaa=&format=compact\``,
    `- Solver API: \`GET /api/v1/solve?fedramp=high&fips=validated&hipaa=required\``,
    `- Compare API: \`POST /api/v1/compare\` with JSON body \`{"vendors":["aws","azure","gcp"]}\``,
    `- MCP Endpoint: \`POST /mcp\` (JSON-RPC 2.0)`
  );
  return lines.join("\n");
}

function buildCompareDelta(slugs: string[]): {
  vendors: SaasVendor[];
  rows: Array<{ field: string; label: string; values: Record<string, string>; differs: boolean }>;
  source_urls: string[];
  verified_at: string;
} {
  const vendors = slugs
    .map((s) => VENDOR_BY_SLUG.get(s))
    .filter((v): v is SaasVendor => Boolean(v));
  const specs: Array<{ field: string; label: string; get: (v: SaasVendor) => string }> = [
    { field: "category", label: "Category", get: (v) => v.category },
    { field: "fedramp_status", label: "FedRAMP Status", get: (v) => v.fedramp_status },
    { field: "fedramp_impact", label: "FedRAMP Impact", get: (v) => v.fedramp_impact },
    {
      field: "fedramp_govcloud_required",
      label: "GovCloud / Isolated Required",
      get: (v) => (v.fedramp_govcloud_required ? "Yes" : "No"),
    },
    {
      field: "fips_140_3_status",
      label: "FIPS 140-3 Status",
      get: (v) => fipsLabel(v.fips_140_3_status),
    },
    {
      field: "fips_140_2_sunset_risk",
      label: "Post-Sept-2026 140-2 Sunset Risk",
      get: (v) => (v.fips_140_2_sunset_risk ? "Yes (verify CMVP)" : "Lower risk"),
    },
    { field: "govramp_status", label: "GovRAMP Status", get: (v) => v.govramp_status },
    {
      field: "hipaa_baa_available",
      label: "HIPAA BAA Available",
      get: (v) => (v.hipaa_baa_available ? "Yes" : "No"),
    },
    { field: "hipaa_baa_min_tier", label: "HIPAA BAA Minimum Tier", get: (v) => v.hipaa_baa_min_tier },
    {
      field: "fedramp_marketplace_ids",
      label: "FedRAMP Marketplace IDs",
      get: (v) => (v.fedramp_marketplace_ids.length ? v.fedramp_marketplace_ids.join(", ") : "None"),
    },
  ];
  const rows = specs.map((spec) => {
    const values: Record<string, string> = {};
    const uniq = new Set<string>();
    for (const v of vendors) {
      const val = spec.get(v);
      values[v.slug] = val;
      uniq.add(val);
    }
    return { field: spec.field, label: spec.label, values, differs: uniq.size > 1 };
  });
  return {
    vendors,
    rows,
    source_urls: Array.from(new Set(vendors.flatMap((v) => v.source_urls))),
    verified_at: VERIFIED_AT,
  };
}

function renderVendorTable(list: SaasVendor[]): string {
  const rows = list
    .map(
      (v) => `<tr>
  <td><strong><a href="/vendor/${escapeHtml(v.slug)}">${escapeHtml(v.vendor)}</a></strong><div class="meta">${escapeHtml(v.category)}</div></td>
  <td>${fedrampBadge(v.fedramp_status, v.fedramp_impact)}<div class="meta">${escapeHtml(v.fedramp_impact)}</div></td>
  <td>${v.fedramp_govcloud_required ? '<span class="badge b-info">GovCloud</span>' : '<span class="badge b-muted">Commercial OK</span>'}</td>
  <td>${fipsBadge(v.fips_140_3_status)}</td>
  <td>${sunsetBadge(v.fips_140_2_sunset_risk)}</td>
  <td>${hipaaBadge(v.hipaa_baa_available)}<div class="meta">${escapeHtml(v.hipaa_baa_min_tier.slice(0, 56))}${v.hipaa_baa_min_tier.length > 56 ? "…" : ""}</div></td>
</tr>`
    )
    .join("");
  return `<div class="tbl-wrap"><table>
<thead><tr>
  <th>Vendor</th>
  <th>FedRAMP</th>
  <th>Isolation</th>
  <th>FIPS 140-3</th>
  <th>140-2 Sunset</th>
  <th>HIPAA BAA</th>
</tr></thead>
<tbody>${rows || '<tr><td colspan="6">No vendors matched your filters.</td></tr>'}</tbody>
</table></div>`;
}

function renderFilterForm(action: string, f: SolverFilters): string {
  const catOpts = ALL_CATEGORIES.map(
    (c) => `<option value="${escapeHtml(c)}"${f.category === c ? " selected" : ""}>${escapeHtml(c)}</option>`
  ).join("");
  return `<form class="filters" method="GET" action="${escapeHtml(action)}">
  <div>
    <label for="f-q">Keyword / Vendor</label>
    <input id="f-q" type="search" name="q" value="${escapeHtml(f.q ?? "")}" placeholder="e.g. Snowflake, AI, GovCloud">
  </div>
  <div>
    <label for="f-fedramp">FedRAMP Requirement</label>
    <select id="f-fedramp" name="fedramp">
      <option value="any"${(!f.fedramp || f.fedramp === "any") ? " selected" : ""}>Any</option>
      <option value="required"${f.fedramp === "required" ? " selected" : ""}>Any Authorized / 20x</option>
      <option value="high"${f.fedramp === "high" ? " selected" : ""}>FedRAMP High</option>
      <option value="moderate"${f.fedramp === "moderate" ? " selected" : ""}>FedRAMP Moderate+</option>
      <option value="20x"${f.fedramp === "20x" ? " selected" : ""}>FedRAMP 20x Track</option>
      <option value="none"${f.fedramp === "none" ? " selected" : ""}>Not Authorized</option>
    </select>
  </div>
  <div>
    <label for="f-fips">FIPS 140-3 Gate</label>
    <select id="f-fips" name="fips">
      <option value="any"${(!f.fips || f.fips === "any") ? " selected" : ""}>Any</option>
      <option value="validated"${f.fips === "validated" ? " selected" : ""}>Validated (Active 140-3)</option>
      <option value="govcloud_ok"${f.fips === "govcloud_ok" ? " selected" : ""}>Validated or GovCloud Only</option>
      <option value="no_sunset_risk"${f.fips === "no_sunset_risk" ? " selected" : ""}>No 140-2 Sunset Risk</option>
    </select>
  </div>
  <div>
    <label for="f-hipaa">HIPAA BAA</label>
    <select id="f-hipaa" name="hipaa">
      <option value="any"${(!f.hipaa || f.hipaa === "any") ? " selected" : ""}>Any</option>
      <option value="required"${f.hipaa === "required" ? " selected" : ""}>BAA Required</option>
      <option value="no_baa"${f.hipaa === "no_baa" ? " selected" : ""}>No BAA Offered</option>
    </select>
  </div>
  <div>
    <label for="f-govramp">GovRAMP (StateRAMP)</label>
    <select id="f-govramp" name="govramp">
      <option value="any"${(!f.govramp || f.govramp === "any") ? " selected" : ""}>Any</option>
      <option value="required"${f.govramp === "required" ? " selected" : ""}>Authorized / Fast-Track</option>
    </select>
  </div>
  <div>
    <label for="f-cat">Category</label>
    <select id="f-cat" name="category">
      <option value="any"${(!f.category || f.category === "any") ? " selected" : ""}>All Categories</option>
      ${catOpts}
    </select>
  </div>
  <div class="btn-row">
    <button type="submit">Run Filter</button>
    <a class="btn btn-ghost" href="${escapeHtml(action)}">Reset</a>
  </div>
</form>`;
}

function renderDossierCta(vendorOrList?: string | string[]): string {
  const list = Array.isArray(vendorOrList)
    ? vendorOrList.filter(Boolean)
    : vendorOrList
      ? [vendorOrList]
      : [];
  const primarySlug = list[0];
  const freeQs = list.length > 0 ? `?vendors=${encodeURIComponent(list.join(","))}` : "";
  const reqQs = primarySlug ? `?vendor=${encodeURIComponent(primarySlug)}` : "";
  return `<div class="cta-box">
  <h3>Audit-Ready Vendor Security &amp; FIPS 140-3 Due-Diligence Dossier (1st Free · $49 Repeat)</h3>
  <p>Generate an instant, print-ready PDF packet with archived NIST CMVP FIPS 140-3 citations, FedRAMP Marketplace records, HIPAA BAA plan gates, procurement redlines, and an Ed25519 cryptographic attestation receipt.</p>
  <div class="btn-row">
    <a class="btn" href="/dossier/free${freeQs}">Generate Free Sample Dossier (1st Free)</a>
    <a class="btn btn-ghost" href="/dossier-request${reqQs}">Request $0 Early Access / Custom Packet</a>
  </div>
</div>`;
}

export function getFipsSitemapPaths(): string[] {
  const paths: string[] = [
    "/",
    "/vendors",
    "/fedramp",
    "/solver",
    "/compare",
    "/grc-import",
    "/changelog",
    ...getFipsTrapSitemapPaths(),
    "/about",
    "/privacy",
    "/terms",
    "/contact",
  ];
  for (const v of VENDORS) {
    paths.push(`/vendor/${v.slug}`);
  }
  for (const p of FEDRAMP.products) {
    paths.push(`/fedramp/${p.slug}`);
  }
  return paths;
}

export function getFipsMcpTools(): Array<{
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}> {
  return [
    {
      name: "fips_query_vendors",
      description:
        "Query 27 primary-source-verified enterprise SaaS, Cloud, and AI vendors for FedRAMP, FIPS 140-3 (post-Sept-21-2026 sunset), GovRAMP, and HIPAA BAA minimum tier facts.",
      inputSchema: {
        type: "object",
        properties: {
          slug: { type: "string", description: "Optional exact vendor slug (e.g. aws, snowflake, openai, linear)" },
          q: { type: "string", description: "Free-text search term across vendor, category, and compliance traps" },
          compact: { type: "boolean", description: "Return compact token-saving records" },
        },
      },
    },
    {
      name: "fips_solve_requirements",
      description:
        "Single-round-trip deterministic compliance solver returning matching vendors AND disqualified_with_reason for FedRAMP, FIPS 140-3, GovRAMP, and HIPAA BAA requirements.",
      inputSchema: {
        type: "object",
        properties: {
          fedramp: { type: "string", enum: ["any", "required", "high", "moderate", "low", "li-saas", "20x", "none"] },
          fips: { type: "string", enum: ["any", "validated", "strict", "govcloud_ok", "no_sunset_risk"] },
          hipaa: { type: "string", enum: ["any", "required", "no_baa"] },
          govramp: { type: "string", enum: ["any", "required"] },
          govcloud_ok: { type: "string", enum: ["any", "true", "false"] },
          category: { type: "string" },
          q: { type: "string" },
          compact: { type: "boolean" },
        },
      },
    },
    {
      name: "fips_compare_vendors",
      description: "Compare 2 to 5 enterprise vendors side-by-side and return delta flags across FedRAMP, FIPS 140-3, GovRAMP, and HIPAA BAA tiers.",
      inputSchema: {
        type: "object",
        properties: {
          vendors: {
            type: "array",
            items: { type: "string" },
            minItems: 2,
            maxItems: 5,
            description: "Array of 2–5 vendor slugs (e.g. ['aws','azure','gcp'])",
          },
        },
        required: ["vendors"],
      },
    },
    {
      name: "fips_search_fedramp",
      description: `Search all ${FEDRAMP.products.length} official FedRAMP Marketplace products (normalized from GitHub Marketplace data.json).`,
      inputSchema: {
        type: "object",
        properties: {
          q: { type: "string", description: "CSP, CSO, or FedRAMP ID search term" },
          status: { type: "string", description: "e.g. FedRAMP Authorized, FedRAMP Ready, FedRAMP In Process" },
          impact_level: { type: "string", description: "e.g. High, Moderate, Low, LI-SaaS, 20x Moderate, 20x Low" },
          limit: { type: "number", description: "Max results to return (1–50, default 20)" },
        },
      },
    },
    {
      name: "fips_audit_vendor_csv",
      description:
        "Ingest a Vanta, Drata, Secureframe, or spreadsheet Vendor CSV (Vendor,Domain,Category) and return auditor-grade FedRAMP, FIPS 140-3, HIPAA BAA verdicts, automated compliance trap flags, deterministic diff history, and an Ed25519 attestation receipt.",
      inputSchema: {
        type: "object",
        properties: {
          csv: { type: "string", description: "Raw CSV text with Vendor,Domain,Category columns (up to 64 KB via MCP; use POST /api/v1/grc-import for larger CSVs up to 256 KB / 250 rows)" },
          framework: { type: "string", description: "Optional target compliance framework label" },
        },
        required: ["csv"],
      },
    },
  ];
}

export async function callFipsMcpTool(
  name: string,
  args: Record<string, unknown> = {},
  env: Record<string, string | undefined> = {}
): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
  const wrap = (payload: unknown, isError = false) => ({
    content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true } : {}),
  });

  if (name === "fips_query_vendors") {
    const slug = typeof args.slug === "string" ? args.slug.trim().toLowerCase() : "";
    const compact = Boolean(args.compact);
    if (slug) {
      const v = VENDOR_BY_SLUG.get(slug);
      if (!v) {
        return wrap(
          { error: `Unknown vendor slug "${slug}"`, did_you_mean: suggestVendors(slug) },
          true
        );
      }
      return wrap({ vendor: compact ? compactVendor(v) : v, verified_at: VERIFIED_AT });
    }
    const q = typeof args.q === "string" ? args.q.trim() : undefined;
    const out = solveVendors({ q });
    return wrap({
      count: out.matches.length,
      verified_at: VERIFIED_AT,
      results: compact ? out.matches.map(compactVendor) : out.matches,
    });
  }

  if (name === "fips_solve_requirements") {
    const params = new URLSearchParams();
    for (const [k, val] of Object.entries(args)) {
      if (k === "compact") continue;
      if (typeof val === "string" && val.trim()) {
        params.set(k, val.trim());
      } else if (typeof val === "boolean") {
        params.set(k, val ? "true" : "false");
      }
    }
    const { filters, error } = validateSolverParams(params, { endpoint: "/api/v1/solve" });
    if (error) return wrap(error, true);
    const out = solveVendors(filters);
    const compact = Boolean(args.compact);
    return wrap({
      ...out,
      matches: compact ? out.matches.map(compactVendor) : out.matches,
    });
  }

  if (name === "fips_compare_vendors") {
    const raw = Array.isArray(args.vendors)
      ? args.vendors.filter((x): x is string => typeof x === "string").map((s) => s.trim().toLowerCase())
      : [];
    const uniq = Array.from(new Set(raw));
    if (uniq.length < 2 || uniq.length > 5) {
      return wrap(
        { error: "Provide between 2 and 5 unique vendor slugs.", example: ["aws", "azure", "gcp"] },
        true
      );
    }
    const missing = uniq.filter((s) => !VENDOR_BY_SLUG.has(s));
    if (missing.length > 0) {
      return wrap(
        {
          error: `Unknown vendor slug(s): ${missing.join(", ")}`,
          did_you_mean: Object.fromEntries(missing.map((m) => [m, suggestVendors(m)])),
        },
        true
      );
    }
    const cmp = buildCompareDelta(uniq);
    return wrap({
      vendors: cmp.vendors.map((v) => ({ slug: v.slug, vendor: v.vendor })),
      delta_rows: cmp.rows.filter((r) => r.differs),
      identical_rows: cmp.rows.filter((r) => !r.differs),
      verified_at: cmp.verified_at,
      source_urls: cmp.source_urls,
    });
  }

  if (name === "fips_search_fedramp") {
    const q = typeof args.q === "string" ? args.q.trim().toLowerCase() : "";
    const status = typeof args.status === "string" ? args.status.trim().toLowerCase() : "";
    const impact = typeof args.impact_level === "string" ? args.impact_level.trim().toLowerCase() : "";
    const limitRaw = typeof args.limit === "number" ? Math.floor(args.limit) : 20;
    const limit = Math.max(1, Math.min(50, limitRaw));
    const filtered = FEDRAMP.products.filter((p) => {
      if (q && !`${p.id} ${p.csp} ${p.cso} ${p.slug}`.toLowerCase().includes(q)) return false;
      if (status && p.status.toLowerCase() !== status) return false;
      if (impact && p.impact_level.toLowerCase() !== impact) return false;
      return true;
    });
    return wrap({
      total_matches: filtered.length,
      returned: Math.min(limit, filtered.length),
      snapshot_verified_at: FEDRAMP.meta.verified_at,
      results: filtered.slice(0, limit),
    });
  }

  if (name === "fips_audit_vendor_csv") {
    const csv = typeof args.csv === "string" ? args.csv : "";
    if (!csv.trim()) {
      return wrap({ error: "Provide a non-empty 'csv' string (Vendor,Domain,Category)." }, true);
    }
    const framework =
      typeof args.framework === "string" && args.framework.trim()
        ? args.framework.trim().slice(0, 80)
        : "FedRAMP + FIPS 140-3 + HIPAA";
    const report = await runGrcCsvAudit(csv, framework, {
      origin: env.FIPS_ORIGIN || DEFAULT_ORIGIN,
      verifiedAt: VERIFIED_AT,
      vendors: VENDORS,
      vendorBySlug: VENDOR_BY_SLUG,
      fedrampProducts: FEDRAMP.products,
      fedrampById: FEDRAMP_BY_ID,
      env,
    });
    return wrap(report);
  }

  return wrap(
    {
      error: `Unknown tool "${name}"`,
      available_tools: getFipsMcpTools().map((t) => t.name),
    },
    true
  );
}

function renderNotFound(origin: string, pathname: string, suggestionLinks?: string[]): Response {
  const suggestionsHtml =
    suggestionLinks && suggestionLinks.length
      ? `<p>Did you mean: ${suggestionLinks
          .map((s) => `<a href="${escapeHtml(s)}">${escapeHtml(s)}</a>`)
          .join(" · ")}</p>`
      : "";
  const body = `<h1>404 — Not Found</h1>
<p>No compliance record exists at <code>${escapeHtml(pathname)}</code>.</p>
${suggestionsHtml}
<p><a class="btn" href="/solver">Open Compliance Solver</a> <a class="btn btn-ghost" href="/fedramp">Search ${FEDRAMP.products.length} FedRAMP Products</a></p>`;
  return htmlResponse(
    renderShell({
      title: "404 Not Found — SpecVerify FIPS",
      description: "The requested compliance record was not found.",
      canonicalUrl: `${origin}/`,
      body,
      robots: "noindex, nofollow",
    }),
    404,
    "no-store",
    { "X-Robots-Tag": "noindex, nofollow" }
  );
}

function enrichFipsError(
  err: Record<string, unknown>,
  endpoint: string,
  origin: string,
  defaultCode: string,
  defaultHint: string
): Record<string, unknown> {
  const exampleUrl =
    endpoint === "/api/v1/query"
      ? `${origin}/api/v1/query?slug=aws&fields=slug,vendor,fips_140_3_status`
      : `${origin}/api/v1/solve?fedramp=high&fips=validated&format=compact`;
  const rawRetry = typeof err.retry_url === "string" ? err.retry_url : exampleUrl;
  const fullRetry = rawRetry.startsWith("http") ? rawRetry : `${origin}${rawRetry}`;
  return {
    code: defaultCode,
    ...err,
    retry_url: fullRetry,
    example_url: exampleUrl,
    hint: typeof err.hint === "string" ? err.hint : defaultHint,
  };
}

export function buildFipsLlmsFullTxt(origin: string): string {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const header = [
    `# SpecVerify FIPS & Enterprise SaaS Compliance Index — Complete Corpus`,
    ``,
    `> Verified: ${VERIFIED_AT} | Curated SaaS/AI Vendors: ${VENDORS.length} | Official FedRAMP Marketplace Products: ${FEDRAMP.products.length} (snapshot ${FEDRAMP.meta.verified_at}) | License: CC-BY-4.0`,
    `> Critical Deadline: NIST CMVP moved FIPS 140-2 modules to the Historical List on ${FIPS_META.fips_140_2_historical_date}.`,
    `> Informational reference only; not legal, regulatory, or cryptographic certification advice. Always verify current certificates directly on NIST CMVP and FedRAMP Marketplace.`,
    ``,
    `## Machine Endpoints`,
    `- **Query API:** ${cleanOrigin}/api/v1/query`,
    `- **Requirement Solver (with Ed25519 attestation):** ${cleanOrigin}/api/v1/solve`,
    `- **Multi-Vendor Delta Compare:** POST ${cleanOrigin}/api/v1/compare`,
    `- **Bulk Vendor CSV Audit (Vanta / Drata / Spreadsheet):** ${cleanOrigin}/grc-import (and POST ${cleanOrigin}/api/v1/grc-import)`,
    `- **Print-Ready Audit Dossier (1st Free, $49 Repeat):** ${cleanOrigin}/dossier/free?vendors=aws,snowflake`,
    `- **Nightly FedRAMP Diff Ledger API:** ${cleanOrigin}/api/v1/diff`,
    `- **Streamable HTTP MCP:** POST ${cleanOrigin}/mcp`,
    `- **MCP Manifest:** ${cleanOrigin}/.well-known/mcp.json`,
    `- **A2A Agent Card:** ${cleanOrigin}/.well-known/agent-card.json`,
    `- **Public Ed25519 JWKS:** ${cleanOrigin}/.well-known/specverify-jwks.json`,
    `- **OpenAPI 3.1:** ${cleanOrigin}/openapi.json`,
    ``,
    `## FedRAMP Marketplace Summary (${FEDRAMP.products.length} Official Products)`,
    `- **FedRAMP Authorized:** ${FIPS_META.fedramp_authorized}`,
    `- **FedRAMP Ready:** ${FIPS_META.fedramp_ready}`,
    `- **In Process (FedRAMP / Agency):** ${FIPS_META.fedramp_in_process}`,
    `- **Browse Full ${FEDRAMP.products.length}-Product Directory:** ${cleanOrigin}/fedramp`,
    ``,
    `---`,
    ``,
  ].join("\n");

  const vendorCorpus = VENDORS.map((v) => vendorToMarkdown(v)).join("\n\n---\n\n");
  return `${header}${vendorCorpus}\n`;
}

function handleApiCompare(
  slugs: string[],
  retryBase: string,
  origin: string,
  cacheControl = CACHE_CONTROL_PUBLIC
): Response {
  const sampleSlugs = VENDORS.slice(0, 10).map((v) => v.slug);
  const exampleUrl = `${origin}/api/v1/compare?vendors=aws,azure,gcp`;
  const fullRetryBase = retryBase.startsWith("http") ? retryBase : `${origin}${retryBase}`;
  if (slugs.length > 20 || slugs.some((s) => s.length > 100)) {
    return jsonResponse(
      {
        error: "Compare input exceeds allowed bounds (max 20 raw items, 100 chars per slug).",
        code: "INPUT_BOUNDS_EXCEEDED",
        valid_params: ["vendors"],
        valid_slugs_sample: sampleSlugs,
        did_you_mean: ["aws", "azure", "gcp"],
        retry_url: `${fullRetryBase}?vendors=aws,azure,gcp`,
        example_url: exampleUrl,
        hint: 'Provide between 2 and 5 unique vendor slugs via POST {"vendors":["aws","azure"]} or GET ?vendors=aws,azure.',
      },
      400,
      "no-store"
    );
  }
  const clean = Array.from(
    new Set(slugs.map((s) => s.trim().toLowerCase()).filter(Boolean))
  );
  if (clean.length < 2 || clean.length > 5) {
    return jsonResponse(
      {
        error: "Compare requires between 2 and 5 unique vendor slugs.",
        code: "INVALID_VENDOR_COUNT",
        received: clean,
        valid_params: ["vendors"],
        valid_slugs_sample: sampleSlugs,
        did_you_mean: ["aws", "azure", "gcp"],
        retry_url: `${fullRetryBase}?vendors=aws,azure,gcp`,
        example_url: exampleUrl,
        hint: 'Pass 2 to 5 unique vendor slugs from valid_slugs_sample, e.g. ?vendors=aws,azure,gcp.',
      },
      400,
      "no-store"
    );
  }
  const missing = clean.filter((s) => !VENDOR_BY_SLUG.has(s));
  if (missing.length > 0) {
    const first = missing[0] ?? "";
    const fixed = clean.map((s) => (VENDOR_BY_SLUG.has(s) ? s : suggestVendors(s, 1)[0] ?? "aws"));
    return jsonResponse(
      {
        error: `Unknown vendor slug(s): ${missing.join(", ")}`,
        code: "UNKNOWN_VENDOR_SLUG",
        invalid_values: missing,
        valid_params: ["vendors"],
        valid_slugs_sample: sampleSlugs,
        did_you_mean: Object.fromEntries(missing.map((m) => [m, suggestVendors(m)])),
        sample_retry_vendor: suggestVendors(first, 1)[0] ?? "aws",
        retry_url: `${fullRetryBase}?vendors=${encodeURIComponent(fixed.join(","))}`,
        example_url: exampleUrl,
        hint: "Use canonical vendor slugs from did_you_mean or valid_slugs_sample.",
      },
      400,
      "no-store"
    );
  }
  const cmp = buildCompareDelta(clean);
  return jsonResponse(
    {
      vendors: cmp.vendors.map((v) => ({ slug: v.slug, vendor: v.vendor })),
      delta_only: cmp.rows.filter((r) => r.differs),
      identical_fields: cmp.rows.filter((r) => !r.differs).map((r) => r.field),
      all_rows: cmp.rows,
      verified_at: cmp.verified_at,
      source_urls: cmp.source_urls,
    },
    200,
    cacheControl
  );
}

function projectVendors(
  list: SaasVendor[],
  compact: boolean,
  fields?: string[]
): Array<Record<string, unknown>> | SaasVendor[] {
  const base = compact ? list.map(compactVendor) : list;
  if (!fields) return base;
  const allowed = compact ? VENDOR_COMPACT_FIELDS : VENDOR_FULL_FIELDS;
  return base.map((item) => pickAllowedFields(item, fields, allowed));
}

export async function handleFipsRequest(
  request: Request,
  url: URL,
  env: Record<string, string | undefined>
): Promise<Response> {
  const origin = getOrigin(env, url);
  const rawPath = url.pathname;
  const trimmedPath = rawPath.length > 1 ? rawPath.replace(/\/+$/, "") : rawPath;
  const isLocal = isLocalHostname(url.hostname);
  const fmt = preferredFormat(request, url);

  // Normalize top-level .md mirrors (e.g. /index.md, /vendors.md, /fedramp.md, /solver.md, /compare.md, /about.md)
  const isTopMd =
    trimmedPath === "/index.md" ||
    (/^\/(vendors|fedramp|solver|compare|about|privacy|terms|contact)\.md$/.test(trimmedPath));
  const pathname =
    trimmedPath === "/index.md"
      ? "/"
      : isTopMd
        ? trimmedPath.slice(0, -3)
        : trimmedPath;
  const effectiveFmt = isTopMd ? "md" : fmt;

  // Delegate canonical trap guides (/traps, /traps/*) and FedRAMP diff ledger (/changelog, /rss.xml, /api/v1/diff)
  const trapRes = handleFipsTrapRequest(request, url);
  if (trapRes) return trapRes;

  const changelogRes = handleFipsChangelogRequest(request, url);
  if (changelogRes) return changelogRes;

  // Bulk Vendor CSV Importer (Vanta / Drata / Spreadsheet -> Auditor-Grade Evidence Packet)
  if (
    trimmedPath === "/grc-import" ||
    trimmedPath === "/grc-import.md" ||
    trimmedPath === "/api/v1/grc-import"
  ) {
    return handleFipsGrcImportRequest(request, url, {
      origin,
      verifiedAt: VERIFIED_AT,
      vendors: VENDORS,
      vendorBySlug: VENDOR_BY_SLUG,
      fedrampProducts: FEDRAMP.products,
      fedrampById: FEDRAMP_BY_ID,
      env,
    });
  }

  // Freemium print-ready Audit Dossier + $49 Stripe Checkout routes
  if (
    pathname === "/dossier/free" ||
    pathname === "/dossier/deliver" ||
    pathname === "/api/checkout" ||
    pathname === "/webhooks/stripe"
  ) {
    const dossierCtx = {
      origin,
      verifiedAt: VERIFIED_AT,
      vendors: VENDORS,
      vendorBySlug: VENDOR_BY_SLUG,
      fedrampById: FEDRAMP_BY_ID,
      env,
    };
    if (pathname === "/dossier/free") {
      return handleFipsFreeDossierRequest(request, url, dossierCtx);
    }
    if (pathname === "/dossier/deliver") {
      return handleFipsDeliverDossierRequest(request, url, dossierCtx);
    }
    if (pathname === "/api/checkout") {
      return handleFipsCheckoutPost(request, dossierCtx);
    }
    return handleFipsStripeWebhook(request, dossierCtx);
  }

  // API: /api/v1/query
  if (pathname === "/api/v1/query") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse(
        {
          error: "Method not allowed. Use GET.",
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["GET", "HEAD"],
          valid_params: ["slug", "q", "category", "fedramp", "fips", "hipaa", "govramp", "govcloud_ok", "fields", "format"],
          example_url: `${origin}/api/v1/query?slug=aws&fields=slug,vendor,fips_140_3_status`,
          hint: "Send HTTP GET or HEAD to /api/v1/query with optional filter parameters.",
        },
        405,
        "no-store",
        { Allow: "GET, HEAD" }
      );
    }
    const { filters, fields, compact, error } = validateSolverParams(url.searchParams, {
      endpoint: "/api/v1/query",
      allowHostParam: isLocal,
      allowSlug: true,
    });
    if (error) {
      return jsonResponse(
        enrichFipsError(
          error,
          "/api/v1/query",
          origin,
          "INVALID_QUERY_PARAM",
          "Check valid_params and retry_url, or query /openapi.json for full parameter schemas."
        ),
        400,
        "no-store"
      );
    }
    const slug = url.searchParams.get("slug")?.trim().toLowerCase();
    if (slug) {
      if (slug.length > 100) {
        return jsonResponse(
          {
            error: "Vendor slug exceeds maximum length of 100 characters.",
            code: "INVALID_VENDOR_SLUG",
            valid_params: ["slug", "q", "category", "fedramp", "fips", "hipaa", "govramp", "govcloud_ok", "fields", "format"],
            valid_slugs_sample: VENDORS.slice(0, 10).map((v) => v.slug),
            did_you_mean: ["aws", "azure", "gcp"],
            retry_url: `${origin}/api/v1/query?slug=aws`,
            example_url: `${origin}/api/v1/query?slug=aws`,
            hint: "Pass a short canonical vendor slug (<= 100 characters), e.g. ?slug=aws.",
          },
          400,
          "no-store"
        );
      }
      const v = VENDOR_BY_SLUG.get(slug);
      if (!v) {
        const sug = suggestVendors(slug);
        return jsonResponse(
          {
            error: `Unknown vendor slug "${slug}"`,
            code: "UNKNOWN_VENDOR_SLUG",
            invalid_values: [slug],
            valid_params: ["slug", "q", "category", "fedramp", "fips", "hipaa", "govramp", "govcloud_ok", "fields", "format"],
            valid_slugs_sample: VENDORS.slice(0, 10).map((v) => v.slug),
            did_you_mean: sug,
            retry_url: `${origin}/api/v1/query?slug=${encodeURIComponent(sug[0] ?? "aws")}`,
            example_url: `${origin}/api/v1/query?slug=aws`,
            hint: "Use one of the canonical vendor slugs from did_you_mean or search via ?q=<keyword>.",
          },
          400,
          "no-store"
        );
      }
      const record = compact ? compactVendor(v) : v;
      const projected = fields
        ? pickAllowedFields(record, fields, compact ? VENDOR_COMPACT_FIELDS : VENDOR_FULL_FIELDS)
        : record;
      return jsonResponse(
        {
          verified_at: v.verified_at,
          source_urls: v.source_urls,
          vendor: projected,
        },
        200,
        CACHE_CONTROL_PUBLIC
      );
    }
    const out = solveVendors(filters);
    return jsonResponse(
      {
        count: out.matches.length,
        verified_at: out.verified_at,
        source_urls: out.source_urls,
        query: out.query,
        results: projectVendors(out.matches, compact, fields),
      },
      200,
      CACHE_CONTROL_PUBLIC
    );
  }

  // API: /api/v1/solve
  if (pathname === "/api/v1/solve") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse(
        {
          error: "Method not allowed. Use GET.",
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["GET", "HEAD"],
          valid_params: ["q", "category", "fedramp", "fips", "hipaa", "govramp", "govcloud_ok", "fields", "format"],
          example_url: `${origin}/api/v1/solve?fedramp=high&fips=validated&format=compact`,
          hint: "Send HTTP GET or HEAD to /api/v1/solve with compliance filter query parameters.",
        },
        405,
        "no-store",
        { Allow: "GET, HEAD" }
      );
    }
    const { filters, fields, compact, error } = validateSolverParams(url.searchParams, {
      endpoint: "/api/v1/solve",
      allowHostParam: isLocal,
    });
    if (error) {
      return jsonResponse(
        enrichFipsError(
          error,
          "/api/v1/solve",
          origin,
          "INVALID_SOLVE_PARAM",
          "Check valid_params and allowed_values, or follow retry_url / example_url."
        ),
        400,
        "no-store"
      );
    }
    const out = solveVendors(filters);
    const datasetSha256 = await getCachedDatasetSha256("fips-bundle", {
      fedramp_sha256: getLatestFedrampSha256(),
      vendors: VENDORS,
    });
    const filterSummary = Object.entries(out.query)
      .filter(([, v]) => v !== undefined && v !== "" && v !== "any")
      .map(([k, v]) => `${k}=${String(v)}`)
      .join(", ");
    const att = await createAttestation({
      domain: "fips.specverify.dev",
      endpoint: "/api/v1/solve",
      verifiedAt: out.verified_at,
      datasetSha256,
      queryInput: out.query,
      verdictData: {
        match_slugs: out.matches.map((m) => m.slug),
        disqualified_slugs: out.disqualified_with_reason.map((d) => d.slug),
        verified_at: out.verified_at,
      },
      querySummary: filterSummary || "all vendors (unfiltered)",
      verdictSummary: `${out.matches.length} matched (${out.matches
        .slice(0, 5)
        .map((m) => m.slug)
        .join(", ")}${out.matches.length > 5 ? ", …" : ""}); ${out.disqualified_with_reason.length} disqualified`,
      primarySourceUrls: out.source_urls,
      env,
    });
    return jsonResponse(
      {
        query: out.query,
        match_count: out.matches.length,
        disqualified_count: out.disqualified_with_reason.length,
        matches: projectVendors(out.matches, compact, fields),
        disqualified_with_reason: out.disqualified_with_reason,
        verified_at: out.verified_at,
        source_urls: out.source_urls,
        attestation: compact ? att.compact : att.attestation,
      },
      200,
      CACHE_CONTROL_PUBLIC
    );
  }

  // API: POST or GET /api/v1/compare
  if (pathname === "/api/v1/compare") {
    const sampleSlugs = VENDORS.slice(0, 10).map((v) => v.slug);
    const compareExampleUrl = `${origin}/api/v1/compare?vendors=aws,azure,gcp`;
    if (request.method === "POST") {
      const parsed = await readBoundedJson(request, 16384);
      if (!parsed.ok) {
        return jsonResponse(
          {
            error:
              parsed.reason === "too_large"
                ? "Request body exceeds 16 KB maximum size."
                : 'Invalid JSON body. Expected {"vendors": ["aws", "azure"]}.',
            code: parsed.reason === "too_large" ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST_BODY",
            valid_params: ["vendors"],
            valid_slugs_sample: sampleSlugs,
            did_you_mean: ["aws", "azure", "gcp"],
            retry_url: compareExampleUrl,
            example_url: compareExampleUrl,
            hint: 'Send Content-Type: application/json with {"vendors": ["aws", "azure"]} or use GET ?vendors=aws,azure.',
          },
          400,
          "no-store"
        );
      }
      const body = parsed.data;
      if (!body || typeof body !== "object" || Array.isArray(body) || !Object.hasOwn(body, "vendors")) {
        return jsonResponse(
          {
            error: 'Invalid JSON body. Expected object with "vendors" array of 2 to 5 slugs.',
            code: "INVALID_REQUEST_BODY",
            valid_params: ["vendors"],
            valid_slugs_sample: sampleSlugs,
            did_you_mean: ["aws", "azure", "gcp"],
            retry_url: compareExampleUrl,
            example_url: compareExampleUrl,
            hint: 'Include a top-level "vendors" array with 2 to 5 canonical slugs from valid_slugs_sample.',
          },
          400,
          "no-store"
        );
      }
      const rawVendors = (body as { vendors: unknown }).vendors;
      if (!Array.isArray(rawVendors) || rawVendors.some((x) => typeof x !== "string")) {
        return jsonResponse(
          {
            error: '"vendors" must be an array of 2 to 5 string slugs.',
            code: "INVALID_REQUEST_BODY",
            valid_params: ["vendors"],
            valid_slugs_sample: sampleSlugs,
            did_you_mean: ["aws", "azure", "gcp"],
            retry_url: compareExampleUrl,
            example_url: compareExampleUrl,
            hint: 'Pass 2 to 5 string vendor slugs, e.g. {"vendors": ["aws", "azure"]}.',
          },
          400,
          "no-store"
        );
      }
      return handleApiCompare(rawVendors as string[], "/api/v1/compare", origin, "no-store");
    }
    if (request.method === "GET") {
      const validCompareParams = new Set(["vendors", "v", "format"]);
      const unknown = Array.from(url.searchParams.keys()).filter(
        (k) => !(validCompareParams.has(k.toLowerCase()) || (isLocal && k.toLowerCase() === "host"))
      );
      if (unknown.length > 0) {
        return jsonResponse(
          {
            error: `Unrecognized query parameter(s): ${unknown.join(", ")}`,
            code: "UNKNOWN_QUERY_PARAM",
            unknown_params: unknown,
            valid_params: ["vendors", "v"],
            valid_slugs_sample: sampleSlugs,
            did_you_mean: ["vendors"],
            retry_url: compareExampleUrl,
            example_url: compareExampleUrl,
            hint: "Use ?vendors=aws,azure,gcp (2 to 5 comma-separated slugs).",
          },
          400,
          "no-store"
        );
      }
      const list = [
        ...(url.searchParams.get("vendors") || "").split(","),
        ...url.searchParams.getAll("v"),
      ].filter((s) => s.trim().length > 0);
      return handleApiCompare(list, "/api/v1/compare", origin, CACHE_CONTROL_PUBLIC);
    }
    return jsonResponse(
      {
        error: "Method not allowed. Use POST or GET.",
        code: "METHOD_NOT_ALLOWED",
        allowed_methods: ["GET", "POST"],
        valid_params: ["vendors"],
        example_url: compareExampleUrl,
        hint: 'Use POST /api/v1/compare with {"vendors":["aws","azure"]} or GET /api/v1/compare?vendors=aws,azure.',
      },
      405,
      "no-store",
      { Allow: "GET, POST" }
    );
  }

  // Homepage /
  if (pathname === "/") {
    if (effectiveFmt === "md") return markdownResponse(homeToMarkdown(), 200, isTopMd ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED);
    if (effectiveFmt === "json") {
      return jsonResponse({
        meta: FIPS_META,
        vendors: VENDORS,
        fedramp_status_counts: FEDRAMP_STATUS_COUNTS,
        fedramp_impact_counts: FEDRAMP_IMPACT_COUNTS,
      });
    }
    const highCount = FEDRAMP_IMPACT_COUNTS["High"] ?? 0;
    const modCount = FEDRAMP_IMPACT_COUNTS["Moderate"] ?? 0;
    const twentyXCount =
      (FEDRAMP_IMPACT_COUNTS["20x Moderate"] ?? 0) + (FEDRAMP_IMPACT_COUNTS["20x Low"] ?? 0);
    const body = `<h1>Enterprise SaaS &amp; Crypto Compliance Oracle</h1>
<div class="atomic">
  <p><strong>Atomic Answer (${VERIFIED_AT}):</strong> On <strong>September 21, 2026</strong>, NIST CMVP moved all remaining active <strong>FIPS 140-2</strong> certificates to the Historical list. Legacy systems may keep running Historical modules, but <strong>new federal procurements require active FIPS 140-3 validations</strong>. Compare <strong>${VENDORS.length} primary-source-verified enterprise SaaS, Cloud &amp; AI vendors</strong> across FedRAMP, GovRAMP, FIPS 140-3, and HIPAA BAA tier gates — backed by all <strong>${FEDRAMP.products.length} official FedRAMP Marketplace products</strong>.</p>
</div>
<div class="alert">
  <strong>Post-Sept 21, 2026 NIST FIPS 140-2 Historical Sunset:</strong> Do not accept "FIPS 140-2 compliant" marketing copy on new RFPs. Ask vendors for their <em>active</em> CMVP FIPS 140-3 certificate number and confirm whether FIPS mode applies to the commercial tenant or only an isolated GovCloud boundary.
</div>
<div class="stats">
  <div class="stat"><div class="num">${FEDRAMP.products.length}</div><div class="lbl">Official FedRAMP Products</div></div>
  <div class="stat"><div class="num">${FIPS_META.fedramp_authorized}</div><div class="lbl">FedRAMP Authorized</div></div>
  <div class="stat"><div class="num">${highCount}</div><div class="lbl">High Impact Authorized</div></div>
  <div class="stat"><div class="num">${modCount}</div><div class="lbl">Moderate Impact</div></div>
  <div class="stat"><div class="num">${twentyXCount}</div><div class="lbl">FedRAMP 20x Track</div></div>
  <div class="stat"><div class="num">${VENDORS.length}</div><div class="lbl">Deep-Verified Vendors</div></div>
</div>
<h2>Filter Vendors by Compliance Gate (0 KB JS)</h2>
${renderFilterForm("/solver", {})}
<h2 id="vendors">Verified Enterprise SaaS, Cloud &amp; AI Matrix</h2>
<p class="meta">Click any vendor for full compliance traps, linked official FedRAMP Marketplace IDs, Sept 21, 2026 sunset risk analysis, and primary-source URLs. <a href="/compare">Compare side-by-side →</a></p>
${renderVendorTable(VENDORS)}
${renderDossierCta()}`;
    return htmlResponse(
      renderShell({
        title: "SpecVerify FIPS — FedRAMP, FIPS 140-3 (Post-Sept-2026) & HIPAA BAA Index",
        description: `Verified late-2026 compliance oracle for ${VENDORS.length} enterprise SaaS/Cloud/AI vendors and all ${FEDRAMP.products.length} official FedRAMP Marketplace products.`,
        canonicalUrl: `${origin}/`,
        body,
        mdAltUrl: `${origin}/index.md`,
      })
    );
  }

  // /vendors
  if (pathname === "/vendors") {
    if (effectiveFmt === "md") return markdownResponse(homeToMarkdown(), 200, isTopMd ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED);
    if (effectiveFmt === "json") return jsonResponse({ count: VENDORS.length, verified_at: VERIFIED_AT, vendors: VENDORS });
    const body = `<div class="crumb"><a href="/">Home</a> / Vendors</div>
<h1>${VENDORS.length} Verified Enterprise SaaS, Cloud &amp; AI Vendors</h1>
<p class="meta">Last verified ${VERIFIED_AT} against NIST CMVP, official FedRAMP Marketplace JSON (${FEDRAMP.products.length} products), GovRAMP/StateRAMP, and vendor HIPAA BAA documentation.</p>
${renderFilterForm("/solver", {})}
${renderVendorTable(VENDORS)}
${renderDossierCta()}`;
    return htmlResponse(
      renderShell({
        title: "Verified Enterprise Vendors — SpecVerify FIPS",
        description: "Complete matrix of 27 major enterprise SaaS, Cloud, and AI vendors checked for FedRAMP, FIPS 140-3, GovRAMP, and HIPAA BAA tier requirements.",
        canonicalUrl: `${origin}/vendors`,
        activeNav: "vendors",
        body,
      })
    );
  }

  // /vendor/<slug> and /vendor/<slug>.md
  const vendorMatch = pathname.match(/^\/vendor\/([a-z0-9-]+)(\.md)?$/);
  if (vendorMatch) {
    const slug = vendorMatch[1] ?? "";
    const isMdSuffix = Boolean(vendorMatch[2]);
    const v = VENDOR_BY_SLUG.get(slug);
    if (!v) {
      const sug = suggestVendors(slug).map((s) => `/vendor/${s}`);
      if (isMdSuffix || fmt === "md") {
        return markdownResponse(
          `# 404 Vendor Not Found\n\nNo vendor matches \`${slug}\`. Did you mean: ${suggestVendors(slug).join(", ")}?`,
          404,
          "no-store"
        );
      }
      if (fmt === "json") {
        const sug = suggestVendors(slug);
        return jsonResponse(
          {
            error: `Unknown vendor "${slug}"`,
            code: "NOT_FOUND",
            did_you_mean: sug,
            valid_slugs_sample: VENDORS.slice(0, 10).map((x) => x.slug),
            retry_url: `${origin}/vendor/${encodeURIComponent(sug[0] ?? "aws")}`,
            example_url: `${origin}/vendor/aws`,
            hint: "Request a valid vendor slug from did_you_mean or query /api/v1/query.",
          },
          404,
          "no-store"
        );
      }
      return renderNotFound(origin, pathname, sug);
    }
    if (isMdSuffix || fmt === "md") return markdownResponse(vendorToMarkdown(v), 200, isMdSuffix ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED);
    if (fmt === "json") return jsonResponse(v);

    const linkedProducts = v.fedramp_marketplace_ids
      .map((id) => FEDRAMP_BY_ID.get(id))
      .filter((p): p is FedrampProduct => Boolean(p));
    const linkedHtml = linkedProducts.length
      ? `<div class="tbl-wrap"><table>
<thead><tr><th>FedRAMP ID</th><th>Offering</th><th>Status</th><th>Impact</th><th>Auth Date</th><th>Reuses</th></tr></thead>
<tbody>${linkedProducts
          .map(
            (p) => `<tr>
  <td><code>${escapeHtml(p.id)}</code></td>
  <td><a href="/fedramp/${escapeHtml(p.slug)}">${escapeHtml(p.csp)} — ${escapeHtml(p.cso)}</a></td>
  <td>${escapeHtml(p.status)}</td>
  <td>${escapeHtml(p.impact_level)}</td>
  <td>${escapeHtml(p.auth_date)}</td>
  <td>${p.reuses}</td>
</tr>`
          )
          .join("")}</tbody>
</table></div>`
      : `<p class="meta">No direct listing matched for ${escapeHtml(v.vendor)} in the ${FEDRAMP.products.length}-product official FedRAMP Marketplace JSON snapshot (${FEDRAMP.meta.verified_at}).</p>`;

    const body = `<div class="crumb"><a href="/">Home</a> / <a href="/vendors">Vendors</a> / ${escapeHtml(v.vendor)}</div>
<h1>${escapeHtml(v.vendor)}</h1>
<div class="atomic">
  <p><strong>Atomic Summary (${escapeHtml(v.verified_at)}):</strong> ${escapeHtml(v.vendor)} (${escapeHtml(v.category)}) holds FedRAMP status <strong>${escapeHtml(v.fedramp_status)}</strong> (${escapeHtml(v.fedramp_impact)}), GovCloud isolation required: <strong>${v.fedramp_govcloud_required ? "Yes" : "No"}</strong>, FIPS 140-3 posture: <strong>${escapeHtml(fipsLabel(v.fips_140_3_status))}</strong>, and HIPAA BAA availability: <strong>${v.hipaa_baa_available ? `Yes — ${escapeHtml(v.hipaa_baa_min_tier)}` : `No — ${escapeHtml(v.hipaa_baa_min_tier)}`}</strong>.</p>
</div>
<div class="grid-2">
  <div class="card">
    <h2 style="margin-top:0">Compliance Profile</h2>
    <dl class="kv">
      <dt>Category</dt><dd>${escapeHtml(v.category)}</dd>
      <dt>FedRAMP Status</dt><dd>${fedrampBadge(v.fedramp_status, v.fedramp_impact)} ${escapeHtml(v.fedramp_status)}</dd>
      <dt>FedRAMP Impact</dt><dd>${escapeHtml(v.fedramp_impact)}</dd>
      <dt>GovCloud Required</dt><dd>${v.fedramp_govcloud_required ? "Yes (isolated boundary)" : "No"}</dd>
      <dt>FIPS 140-3 Status</dt><dd>${fipsBadge(v.fips_140_3_status)}</dd>
      <dt>GovRAMP Status</dt><dd>${escapeHtml(v.govramp_status)}</dd>
      <dt>HIPAA BAA</dt><dd>${hipaaBadge(v.hipaa_baa_available)}</dd>
      <dt>HIPAA Min Tier</dt><dd>${escapeHtml(v.hipaa_baa_min_tier)}</dd>
      <dt>Verified Date</dt><dd>${escapeHtml(v.verified_at)}</dd>
    </dl>
  </div>
  <div class="card">
    <h2 style="margin-top:0">Sept 21, 2026 FIPS 140-2 Sunset Risk</h2>
    <p>${sunsetBadge(v.fips_140_2_sunset_risk)}</p>
    <p>${escapeHtml(v.fips_140_2_sunset_note)}</p>
    <div class="btn-row" style="margin-top:12px">
      <a class="btn btn-ghost" href="/compare?vendors=${escapeHtml(v.slug)},aws,azure">Compare vs AWS &amp; Azure</a>
      <a class="btn btn-ghost" href="/vendor/${escapeHtml(v.slug)}.md">Markdown Mirror</a>
    </div>
  </div>
</div>
<h2>Procurement &amp; Compliance Traps</h2>
<div class="card"><ul class="traps">${v.compliance_traps.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ul></div>
<h2>Linked Official FedRAMP Marketplace Records</h2>
${linkedHtml}
<h2>Primary Sources</h2>
<div class="card"><ul>${v.source_urls.map((u) => `<li><a href="${escapeHtml(u)}" rel="noopener noreferrer" target="_blank">${escapeHtml(u)}</a></li>`).join("")}</ul></div>
${renderDossierCta(v.slug)}`;
    return htmlResponse(
      renderShell({
        title: `${v.vendor} — FedRAMP, FIPS 140-3 & HIPAA BAA Status`,
        description: `Verified compliance facts for ${v.vendor}: FedRAMP ${v.fedramp_impact}, FIPS 140-3 (${v.fips_140_3_status}), GovRAMP, HIPAA BAA minimum tier, and procurement traps.`,
        canonicalUrl: `${origin}/vendor/${v.slug}`,
        activeNav: "vendors",
        body,
        mdAltUrl: `${origin}/vendor/${v.slug}.md`,
      })
    );
  }

  // /fedramp directory
  if (pathname === "/fedramp") {
    const q = (url.searchParams.get("q") || "").trim();
    const statusFilter = (url.searchParams.get("status") || "").trim();
    const impactFilter = (url.searchParams.get("impact") || "").trim();
    const modelFilter = (url.searchParams.get("model") || "").trim();
    const pageRaw = Number.parseInt(url.searchParams.get("page") || "1", 10);
    const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? pageRaw : 1;
    const perPage = 50;

    const filtered = FEDRAMP.products.filter((p) => {
      if (q && !`${p.id} ${p.csp} ${p.cso} ${p.deployment_model}`.toLowerCase().includes(q.toLowerCase())) {
        return false;
      }
      if (statusFilter && statusFilter !== "any" && p.status !== statusFilter) return false;
      if (impactFilter && impactFilter !== "any" && p.impact_level !== impactFilter) return false;
      if (modelFilter && modelFilter !== "any" && !p.service_model.includes(modelFilter)) return false;
      return true;
    });

    if (effectiveFmt === "json") {
      return jsonResponse({
        meta: FEDRAMP.meta,
        total_matches: filtered.length,
        page,
        per_page: perPage,
        results: filtered.slice((page - 1) * perPage, page * perPage),
      });
    }
    if (effectiveFmt === "md") {
      const slice = filtered.slice((page - 1) * perPage, page * perPage);
      const lines = [
        `# Official FedRAMP Marketplace Index (${filtered.length} matches of ${FEDRAMP.products.length})`,
        ``,
        `Snapshot: ${FEDRAMP.meta.verified_at} · Source: ${FEDRAMP.meta.source_url}`,
        ``,
        `| ID | CSP / CSO | Status | Impact | Auth Date | Reuses |`,
        `| --- | --- | --- | --- | --- | --- |`,
        ...slice.map(
          (p) =>
            `| ${p.id} | [${p.csp} — ${p.cso}](/fedramp/${p.slug}.md) | ${p.status} | ${p.impact_level} | ${p.auth_date} | ${p.reuses} |`
        ),
      ];
      return markdownResponse(lines.join("\n"));
    }

    const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
    const safePage = Math.min(page, totalPages);
    const slice = filtered.slice((safePage - 1) * perPage, safePage * perPage);
    const buildPageUrl = (n: number) => {
      const p = new URLSearchParams();
      if (q) p.set("q", q);
      if (statusFilter && statusFilter !== "any") p.set("status", statusFilter);
      if (impactFilter && impactFilter !== "any") p.set("impact", impactFilter);
      if (modelFilter && modelFilter !== "any") p.set("model", modelFilter);
      p.set("page", String(n));
      return `/fedramp?${p.toString()}`;
    };

    const statusOpts = ALL_FEDRAMP_STATUSES.map(
      (s) =>
        `<option value="${escapeHtml(s)}"${statusFilter === s ? " selected" : ""}>${escapeHtml(s)} (${FEDRAMP_STATUS_COUNTS[s] ?? 0})</option>`
    ).join("");
    const impactOpts = ALL_FEDRAMP_IMPACTS.map(
      (i) =>
        `<option value="${escapeHtml(i)}"${impactFilter === i ? " selected" : ""}>${escapeHtml(i)} (${FEDRAMP_IMPACT_COUNTS[i] ?? 0})</option>`
    ).join("");

    const rowsHtml = slice
      .map((p) => {
        const cur = VENDOR_BY_FEDRAMP_ID.get(p.id);
        return `<tr>
  <td><code>${escapeHtml(p.id)}</code></td>
  <td><strong><a href="/fedramp/${escapeHtml(p.slug)}">${escapeHtml(p.csp)}</a></strong><div class="meta">${escapeHtml(p.cso)}${cur ? ` · <a href="/vendor/${escapeHtml(cur.slug)}">Curated FIPS/HIPAA Profile</a>` : ""}</div></td>
  <td>${escapeHtml(p.status)}</td>
  <td><span class="badge ${p.impact_level === "High" ? "b-ok" : "b-info"}">${escapeHtml(p.impact_level)}</span></td>
  <td>${escapeHtml(p.service_model.join(", ") || "—")}</td>
  <td>${escapeHtml(p.auth_date)}</td>
  <td>${p.reuses}</td>
</tr>`;
      })
      .join("");

    const pagerHtml = `<div class="pager">
  ${safePage > 1 ? `<a class="btn btn-ghost" href="${escapeHtml(buildPageUrl(safePage - 1))}">← Prev</a>` : ""}
  <span class="meta">Page ${safePage} of ${totalPages} (${filtered.length} products)</span>
  ${safePage < totalPages ? `<a class="btn btn-ghost" href="${escapeHtml(buildPageUrl(safePage + 1))}">Next →</a>` : ""}
</div>`;

    const body = `<div class="crumb"><a href="/">Home</a> / FedRAMP Marketplace</div>
<h1>Official FedRAMP Marketplace Directory (${FEDRAMP.products.length} Products)</h1>
<p class="meta">Normalized directly from official FedRAMP GitHub Marketplace <code>data.json</code> (verified ${FEDRAMP.meta.verified_at}).</p>
<form class="filters" method="GET" action="/fedramp">
  <div>
    <label for="fr-q">Search CSP / CSO / ID</label>
    <input id="fr-q" type="search" name="q" value="${escapeHtml(q)}" placeholder="e.g. ServiceNow, F1603047866">
  </div>
  <div>
    <label for="fr-status">Status</label>
    <select id="fr-status" name="status"><option value="any">All Statuses</option>${statusOpts}</select>
  </div>
  <div>
    <label for="fr-impact">Impact Level</label>
    <select id="fr-impact" name="impact"><option value="any">All Levels</option>${impactOpts}</select>
  </div>
  <div>
    <label for="fr-model">Service Model</label>
    <select id="fr-model" name="model">
      <option value="any"${(!modelFilter || modelFilter === "any") ? " selected" : ""}>All Models</option>
      <option value="SaaS"${modelFilter === "SaaS" ? " selected" : ""}>SaaS</option>
      <option value="PaaS"${modelFilter === "PaaS" ? " selected" : ""}>PaaS</option>
      <option value="IaaS"${modelFilter === "IaaS" ? " selected" : ""}>IaaS</option>
    </select>
  </div>
  <div class="btn-row">
    <button type="submit">Search</button>
    <a class="btn btn-ghost" href="/fedramp">Reset</a>
  </div>
</form>
${pagerHtml}
<div class="tbl-wrap"><table>
<thead><tr><th>ID</th><th>CSP / CSO</th><th>Status</th><th>Impact</th><th>Model</th><th>Auth Date</th><th>Reuses</th></tr></thead>
<tbody>${rowsHtml || '<tr><td colspan="7">No FedRAMP products matched your search.</td></tr>'}</tbody>
</table></div>
${pagerHtml}`;
    return htmlResponse(
      renderShell({
        title: `Official FedRAMP Marketplace Index (${FEDRAMP.products.length} Products) — SpecVerify FIPS`,
        description: `Browse and search all ${FEDRAMP.products.length} official FedRAMP Marketplace products by status, impact level, and service model.`,
        canonicalUrl: `${origin}/fedramp`,
        activeNav: "fedramp",
        body,
      })
    );
  }

  // /fedramp/<slug> and /fedramp/<slug>.md
  const fedMatch = pathname.match(/^\/fedramp\/([a-z0-9-]+)(\.md)?$/);
  if (fedMatch) {
    const slug = fedMatch[1] ?? "";
    const isMdSuffix = Boolean(fedMatch[2]);
    const p = FEDRAMP_BY_SLUG.get(slug);
    if (!p) {
      if (isMdSuffix || fmt === "md") {
        return markdownResponse(`# 404 FedRAMP Product Not Found\n\nNo product matches \`${slug}\`.`, 404, "no-store");
      }
      if (fmt === "json") {
        return jsonResponse(
          {
            error: `Unknown FedRAMP product "${slug}"`,
            code: "NOT_FOUND",
            valid_endpoints: ["/api/v1/query", "/api/v1/solve", "/api/v1/compare", "/api/v1/diff"],
            retry_url: `${origin}/api/v1/query?q=${encodeURIComponent(slug)}`,
            example_url: `${origin}/api/v1/query?fedramp=high`,
            hint: `Search across all ${FEDRAMP.products.length} FedRAMP products via /api/v1/query?q=<keyword> or browse /fedramp.`,
          },
          404,
          "no-store"
        );
      }
      return renderNotFound(origin, pathname, ["/fedramp"]);
    }
    if (isMdSuffix || fmt === "md") return markdownResponse(fedrampProductToMarkdown(p), 200, isMdSuffix ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED);
    if (fmt === "json") return jsonResponse(p);
    const curated = VENDOR_BY_FEDRAMP_ID.get(p.id);
    const body = `<div class="crumb"><a href="/">Home</a> / <a href="/fedramp">FedRAMP</a> / ${escapeHtml(p.id)}</div>
<h1>${escapeHtml(p.csp)} — ${escapeHtml(p.cso)}</h1>
<div class="atomic">
  <p><strong>Official FedRAMP Record (${escapeHtml(p.id)}):</strong> <strong>${escapeHtml(p.status)}</strong> at impact level <strong>${escapeHtml(p.impact_level)}</strong>. Deployment model: ${escapeHtml(p.deployment_model)}. Service model: ${escapeHtml(p.service_model.join(", ") || "Unspecified")}. Authorizations: ${p.authorizations}, Reuses: ${p.reuses}.</p>
</div>
<div class="card">
  <dl class="kv">
    <dt>FedRAMP ID</dt><dd><code>${escapeHtml(p.id)}</code></dd>
    <dt>CSP</dt><dd>${escapeHtml(p.csp)}</dd>
    <dt>CSO</dt><dd>${escapeHtml(p.cso)}</dd>
    <dt>Status</dt><dd>${escapeHtml(p.status)}</dd>
    <dt>Impact Level</dt><dd>${escapeHtml(p.impact_level)}</dd>
    <dt>Service Model</dt><dd>${escapeHtml(p.service_model.join(", ") || "Unspecified")}</dd>
    <dt>Deployment Model</dt><dd>${escapeHtml(p.deployment_model)}</dd>
    <dt>Authorization Date</dt><dd>${escapeHtml(p.auth_date)}</dd>
    <dt>Ready Date</dt><dd>${escapeHtml(p.ready_date)}</dd>
    <dt>Agency Authorizations</dt><dd>${p.authorizations}</dd>
    <dt>Reuses</dt><dd>${p.reuses}</dd>
    <dt>Official Listing</dt><dd><a href="${escapeHtml(p.marketplace_url)}" rel="noopener noreferrer" target="_blank">${escapeHtml(p.marketplace_url)}</a></dd>
    ${curated ? `<dt>Curated Analysis</dt><dd><a href="/vendor/${escapeHtml(curated.slug)}">${escapeHtml(curated.vendor)} — FIPS 140-3 &amp; HIPAA BAA Profile →</a></dd>` : ""}
  </dl>
</div>
<div class="btn-row">
  <a class="btn btn-ghost" href="/fedramp">← Back to ${FEDRAMP.products.length} FedRAMP Products</a>
  <a class="btn btn-ghost" href="/fedramp/${escapeHtml(p.slug)}.md">Markdown Mirror</a>
</div>
${renderDossierCta(curated?.slug)}`;
    return htmlResponse(
      renderShell({
        title: `${p.csp} — ${p.cso} (${p.id}) | FedRAMP ${p.impact_level}`,
        description: `Official FedRAMP Marketplace record for ${p.csp} ${p.cso} (${p.id}): ${p.status}, ${p.impact_level}, ${p.authorizations} authorizations, ${p.reuses} reuses.`,
        canonicalUrl: `${origin}/fedramp/${p.slug}`,
        activeNav: "fedramp",
        body,
        mdAltUrl: `${origin}/fedramp/${p.slug}.md`,
      })
    );
  }

  // /solver
  if (pathname === "/solver") {
    const { filters, error } = validateSolverParams(url.searchParams, {
      endpoint: "/solver",
      allowHostParam: isLocal,
      isPage: true,
    });
    if (error && effectiveFmt === "json") return jsonResponse(error, 400, "no-store");
    const out = solveVendors(error ? {} : filters);
    if (effectiveFmt === "json") return jsonResponse(out);
    if (effectiveFmt === "md") {
      const lines = [
        `# Compliance Solver Results`,
        ``,
        `- Matches: **${out.matches.length}**`,
        `- Disqualified: **${out.disqualified_with_reason.length}**`,
        ``,
        `## Matches`,
        ...out.matches.map(
          (v) =>
            `- **${v.vendor}** (\`${v.slug}\`): ${v.fedramp_impact} | FIPS 140-3: ${v.fips_140_3_status} | HIPAA BAA: ${v.hipaa_baa_available ? "Yes" : "No"}`
        ),
        ``,
        `## Disqualified With Reason`,
        ...out.disqualified_with_reason.map((d) => `- **${d.vendor}**: ${d.reasons.join("; ")}`),
      ];
      return markdownResponse(lines.join("\n"));
    }
    const disqRows = out.disqualified_with_reason
      .map(
        (d) =>
          `<tr><td><a href="/vendor/${escapeHtml(d.slug)}">${escapeHtml(d.vendor)}</a></td><td>${escapeHtml(d.reasons.join(" · "))}</td></tr>`
      )
      .join("");
    const errBox = error
      ? `<div class="alert"><strong>Invalid parameter:</strong> ${escapeHtml(String(error.error ?? ""))} — showing unfiltered results.</div>`
      : "";
    const apiQs = url.searchParams.toString();
    const body = `<div class="crumb"><a href="/">Home</a> / Solver</div>
<h1>Procurement &amp; CISO Compliance Solver</h1>
<p>Pure HTML, zero-JS requirement filter. Returns exact <strong>matches</strong> and explicit <strong>disqualifications with reasons</strong> across ${VENDORS.length} verified vendors.</p>
${errBox}
${renderFilterForm("/solver", error ? {} : filters)}
<p class="meta">Deterministic JSON API: <a href="/api/v1/solve${apiQs ? `?${escapeHtml(apiQs)}` : ""}"><code>/api/v1/solve${apiQs ? `?${escapeHtml(apiQs)}` : ""}</code></a></p>
<h2>Matching Vendors (${out.matches.length})</h2>
${renderVendorTable(out.matches)}
<h2>Disqualified With Reason (${out.disqualified_with_reason.length})</h2>
<div class="tbl-wrap"><table>
<thead><tr><th>Vendor</th><th>Disqualification Reason(s)</th></tr></thead>
<tbody>${disqRows || '<tr><td colspan="2">Zero vendors disqualified by current filters.</td></tr>'}</tbody>
</table></div>
${renderDossierCta()}`;
    return htmlResponse(
      renderShell({
        title: "Compliance Solver — FedRAMP, FIPS 140-3 & HIPAA BAA Filter",
        description: "Zero-JS procurement compliance solver returning matching vendors and exact disqualification reasons.",
        canonicalUrl: `${origin}/solver`,
        activeNav: "solver",
        body,
      })
    );
  }

  // /compare
  if (pathname === "/compare") {
    const rawList = [
      ...(url.searchParams.get("vendors") || "").split(","),
      ...url.searchParams.getAll("v"),
    ]
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const validSelected = Array.from(new Set(rawList)).filter((s) => VENDOR_BY_SLUG.has(s));
    const selected = validSelected.length >= 2 ? validSelected.slice(0, 5) : ["aws", "azure", "gcp"];
    const cmp = buildCompareDelta(selected);
    if (effectiveFmt === "json") return jsonResponse(cmp);
    if (effectiveFmt === "md") {
      const lines = [
        `# Vendor Compliance Comparison (${cmp.vendors.map((v) => v.vendor).join(" vs ")})`,
        ``,
        `| Dimension | ${cmp.vendors.map((v) => v.vendor).join(" | ")} |`,
        `| --- | ${cmp.vendors.map(() => "---").join(" | ")} |`,
        ...cmp.rows.map(
          (r) => `| ${r.label}${r.differs ? " (Delta)" : ""} | ${cmp.vendors.map((v) => r.values[v.slug] ?? "").join(" | ")} |`
        ),
      ];
      return markdownResponse(lines.join("\n"));
    }
    const checkboxes = VENDORS.map(
      (v) =>
        `<label><input type="checkbox" name="v" value="${escapeHtml(v.slug)}"${selected.includes(v.slug) ? " checked" : ""}> ${escapeHtml(v.vendor)}</label>`
    ).join("");
    const headerCells = cmp.vendors
      .map((v) => `<th><a href="/vendor/${escapeHtml(v.slug)}">${escapeHtml(v.vendor)}</a></th>`)
      .join("");
    const bodyRows = cmp.rows
      .map(
        (r) => `<tr${r.differs ? ' class="delta"' : ""}>
  <th>${escapeHtml(r.label)}${r.differs ? ' <span class="badge b-warn">Delta</span>' : ""}</th>
  ${cmp.vendors.map((v) => `<td>${escapeHtml(r.values[v.slug] ?? "")}</td>`).join("")}
</tr>`
      )
      .join("");
    const body = `<div class="crumb"><a href="/">Home</a> / Compare</div>
<h1>Side-by-Side Vendor Compliance Comparison</h1>
<p>Select <strong>2 to 5 vendors</strong> to highlight compliance deltas across FedRAMP, GovCloud isolation, FIPS 140-3, post-Sept-2026 sunset risk, GovRAMP, and HIPAA BAA minimum tiers.</p>
<form class="card" method="GET" action="/compare">
  <div class="checkbox-grid">${checkboxes}</div>
  <div class="btn-row">
    <button type="submit">Compare Selected</button>
    <a class="btn btn-ghost" href="/compare?vendors=openai,anthropic,gcp">AI: OpenAI vs Anthropic vs GCP</a>
    <a class="btn btn-ghost" href="/compare?vendors=snowflake,databricks,mongodb-atlas">Data: Snowflake vs Databricks vs MongoDB</a>
    <a class="btn btn-ghost" href="/compare?vendors=dropbox,box">Storage: Dropbox vs Box</a>
  </div>
</form>
<div class="tbl-wrap"><table>
<thead><tr><th>Compliance Dimension</th>${headerCells}</tr></thead>
<tbody>${bodyRows}</tbody>
</table></div>
<p class="meta">Programmatic delta-only API: <code>POST /api/v1/compare</code> with <code>{"vendors": ${escapeHtml(JSON.stringify(selected))}}</code></p>
${renderDossierCta(selected)}`;
    return htmlResponse(
      renderShell({
        title: `Compare ${cmp.vendors.map((v) => v.vendor).join(" vs ")} — SpecVerify FIPS`,
        description: "Side-by-side FedRAMP, FIPS 140-3, GovRAMP, and HIPAA BAA delta comparison for enterprise SaaS and cloud vendors.",
        canonicalUrl: `${origin}/compare`,
        activeNav: "compare",
        body,
      })
    );
  }

  // /dossier-request (Honest $0 Demand Validation — POST only for submissions, zero GET PII, zero unstored waitlist promises)
  if (pathname === "/dossier-request") {
    let vendorParam = (url.searchParams.get("vendor") || "").trim().toLowerCase().slice(0, 100);
    let org = "";
    let notes = "";
    let honeypot = "";
    const isPost = request.method === "POST";

    if (isPost) {
      const rawBody = await readBoundedText(request, 16384);
      if (!rawBody.ok) {
        return jsonResponse({ error: "Request body exceeds 16 KB limit." }, 400, "no-store");
      }
      const ct = (request.headers.get("Content-Type") || "").toLowerCase();
      if (ct.includes("application/json")) {
        try {
          const parsed = JSON.parse(rawBody.text) as Record<string, unknown>;
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            if (typeof parsed.vendor === "string") vendorParam = parsed.vendor.trim().toLowerCase().slice(0, 100);
            if (typeof parsed.org === "string") org = parsed.org.trim().slice(0, 200);
            if (typeof parsed.notes === "string") notes = parsed.notes.trim().slice(0, 1000);
            if (typeof parsed.website === "string") honeypot = parsed.website.trim().slice(0, 200);
          }
        } catch {
          return jsonResponse({ error: "Malformed JSON body." }, 400, "no-store");
        }
      } else if (ct.includes("application/x-www-form-urlencoded")) {
        const form = new URLSearchParams(rawBody.text);
        if (form.get("vendor")) vendorParam = (form.get("vendor") || "").trim().toLowerCase().slice(0, 100);
        if (form.get("org")) org = (form.get("org") || "").trim().slice(0, 200);
        if (form.get("notes")) notes = (form.get("notes") || "").trim().slice(0, 1000);
        if (form.get("website")) honeypot = (form.get("website") || "").trim().slice(0, 200);
      }
    }
    const matchedVendor = VENDOR_BY_SLUG.get(vendorParam);
    const safeVendorSlug = matchedVendor?.slug || "general";

    // Emit structured JSON log for Cloudflare Workers Observability (zero raw email/org/notes PII; skip bots hitting honeypot)
    if (!honeypot) {
      console.log(
        JSON.stringify({
          event: isPost ? "dossier_painted_door_submit" : "dossier_painted_door_view",
          site: "fips.specverify.dev",
          method: request.method,
          submitted: isPost,
          vendor: safeVendorSlug,
          has_org: Boolean(org),
          has_notes: Boolean(notes),
          traffic_class: classifyTraffic(request),
          ts: new Date().toISOString(),
        })
      );
    }

    let confirmHtml = "";
    if (isPost) {
      confirmHtml = `<div class="atomic" style="border-left-color:#059669">
  <p><strong>Early-Access Demand Logged — $0 Charged.</strong> We recorded anonymized demand for the <em>$49 Timestamped Primary-Source Vendor Security &amp; FIPS 140-3 Due-Diligence PDF</em>${matchedVendor ? ` (${escapeHtml(matchedVendor.vendor)})` : ""}. No payment was collected and no email address was stored. Want a direct notification when PDF dossiers launch or need a custom packet sooner? Email <a href="mailto:editorial@specverify.dev?subject=FIPS%20Dossier%20Early%20Access">editorial@specverify.dev</a>.</p>
</div>`;
    }

    const vendorOpts = VENDORS.map(
      (v) =>
        `<option value="${escapeHtml(v.slug)}"${matchedVendor?.slug === v.slug ? " selected" : ""}>${escapeHtml(v.vendor)}</option>`
    ).join("");

    const body = `<div class="crumb"><a href="/">Home</a> / Early Access Dossier Request</div>
<h1>$49 Timestamped Primary-Source Vendor Security &amp; FIPS 140-3 Due-Diligence PDF <span class="badge b-info">Early Access · $0 Today</span></h1>
<p><strong>Honest disclosure:</strong> Use this form for <strong>custom enterprise packets or $0 early-access demand tracking</strong> (zero payment is collected on this page and no email address is stored in a database). Want an instant print-ready packet right now? Try our <a href="/dossier/free">1st Free Sample Audit Dossier</a> or <a href="/grc-import">Bulk Vendor CSV Auditor</a>. For direct custom inquiries, email <a href="mailto:editorial@specverify.dev?subject=FIPS%20Dossier%20Early%20Access">editorial@specverify.dev</a>.</p>
${confirmHtml}
<form class="card" method="POST" action="/dossier-request" style="max-width:620px">
  <div style="position:absolute;left:-9999px;opacity:0" aria-hidden="true">
    <label for="dr-website">Website</label>
    <input id="dr-website" type="text" name="website" tabindex="-1" autocomplete="off">
  </div>
  <div style="margin-bottom:12px">
    <label for="dr-vendor">Primary Vendor of Interest</label>
    <select id="dr-vendor" name="vendor"><option value="general">General / Multi-Vendor Stack</option>${vendorOpts}</select>
  </div>
  <div style="margin-bottom:12px">
    <label for="dr-org">Organization Type (optional)</label>
    <input id="dr-org" type="text" name="org" value="${escapeHtml(org)}" placeholder="e.g. Health system, FedRAMP 3PAO, Defense contractor">
  </div>
  <div style="margin-bottom:12px">
    <label for="dr-notes">Specific Audit Questions (optional)</label>
    <textarea id="dr-notes" name="notes" rows="3" placeholder="e.g. Active CMVP FIPS 140-3 cert check, GovRAMP reciprocity, HIPAA BAA add-on">${escapeHtml(notes)}</textarea>
  </div>
  <button type="submit">Register $0 Early-Access Interest</button>
</form>
<p class="meta">Need a direct reply? Email <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a>. All core vendor compliance lookups, the ${FEDRAMP.products.length}-product FedRAMP Marketplace index, solver, and JSON/MCP APIs remain completely free and open.</p>`;
    return htmlResponse(
      renderShell({
        title: "Early-Access Due-Diligence PDF Request ($0) — SpecVerify FIPS",
        description: "Honest early-access demand check for a $49 timestamped vendor security and FIPS 140-3 due-diligence PDF. Zero payment collected.",
        canonicalUrl: `${origin}/dossier-request`,
        body,
        robots: "noindex, nofollow",
      }),
      200,
      "no-store",
      { "X-Robots-Tag": "noindex, nofollow" }
    );
  }

  // Editorial trust pages
  if (pathname === "/about") {
    if (effectiveFmt === "md") {
      return markdownResponse(
        `# About SpecVerify FIPS\n\nPrimary-source enterprise compliance index covering ${VENDORS.length} SaaS/Cloud/AI vendors and ${FEDRAMP.products.length} official FedRAMP Marketplace products (verified ${VERIFIED_AT}).\n\nSee ${origin}/about\n`
      );
    }
    const body = `<div class="crumb"><a href="/">Home</a> / About</div>
<h1>About SpecVerify FIPS</h1>
<div class="atomic">
  <p>SpecVerify FIPS (part of <strong>SpecVerify Media</strong>) publishes primary-source-verified enterprise compliance data across <strong>FedRAMP</strong>, <strong>GovRAMP</strong> (formerly StateRAMP), <strong>NIST CMVP FIPS 140-3</strong> post-Sept-21-2026 cryptographic transitions, and <strong>HIPAA BAA minimum tier gates</strong>.</p>
</div>
<h2>Verification Methodology</h2>
<div class="card">
  <ul>
    <li><strong>FedRAMP Marketplace Dataset:</strong> Directly normalized from the official FedRAMP GitHub Marketplace <code>data.json</code> (${FEDRAMP.products.length} products, snapshot ${FEDRAMP.meta.verified_at}).</li>
    <li><strong>NIST CMVP FIPS 140-3 Rule:</strong> Distinguishes active FIPS 140-3 validations from GovCloud-isolated boundaries, unvalidated "FIPS mode" marketing claims, and legacy FIPS 140-2 modules moved to Historical status on September 21, 2026.</li>
    <li><strong>HIPAA BAA Tier Gates:</strong> Captures minimum contract tiers and exclusions (e.g., Snowflake Business Critical, Databricks Compliance Security Profile, Figma no-BAA AUP restriction).</li>
    <li><strong>Zero Fabrication Policy:</strong> Where a vendor does not publish an explicit standalone CMVP FIPS 140-3 certificate or shows a Marketplace snapshot discrepancy, we mark it <code>unverified</code> and cite the exact trap.</li>
  </ul>
</div>
<p>Explore the full SpecVerify oracle family at <a href="https://specverify.dev">specverify.dev</a>.</p>`;
    return htmlResponse(
      renderShell({
        title: "About & Methodology — SpecVerify FIPS",
        description: "Primary-source verification methodology for FedRAMP, FIPS 140-3, GovRAMP, and HIPAA BAA vendor profiles.",
        canonicalUrl: `${origin}/about`,
        activeNav: "about",
        body,
      })
    );
  }

  if (pathname === "/privacy") {
    if (effectiveFmt === "md") {
      return markdownResponse(`# Privacy Policy — SpecVerify FIPS\n\nZero client-side JS, zero advertising cookies, operational edge telemetry only. Updated ${VERIFIED_AT}.\n`);
    }
    const body = `<div class="crumb"><a href="/">Home</a> / Privacy</div>
<h1>Privacy Policy</h1>
<div class="card">
  <p>SpecVerify FIPS serves static server-rendered compliance pages with <strong>zero client-side advertising trackers, zero third-party cookies, and zero client JavaScript</strong>.</p>
  <p>Standard edge request telemetry (timestamp, path, HTTP status, traffic class) is processed via Cloudflare Workers Observability solely for reliability and abuse shielding. Voluntary submissions to <code>/dossier-request</code> log aggregate demand metadata (vendor slug and timestamp) without storing email addresses or payment details. Generating a free sample dossier at <code>/dossier/free</code> sets a single functional, HttpOnly first-party cookie (<code>sv_fips_free_used</code>, 30-day TTL) to track sample usage — zero advertising or cross-site tracking cookies are used. Optional paid dossier purchases are processed directly by Stripe Checkout (<code>stripe.com</code>). CSV files uploaded or pasted into <code>/grc-import</code> or <code>/api/v1/grc-import</code> are evaluated in-memory and never stored on disk or logged.</p>
  <p>Last updated: ${VERIFIED_AT}.</p>
</div>`;
    return htmlResponse(
      renderShell({
        title: "Privacy Policy — SpecVerify FIPS",
        description: "Privacy practices for fips.specverify.dev (SpecVerify Media).",
        canonicalUrl: `${origin}/privacy`,
        body,
      })
    );
  }

  if (pathname === "/terms") {
    if (effectiveFmt === "md") {
      return markdownResponse(`# Terms of Use — SpecVerify FIPS\n\nInformational reference data only; not legal, security, or audit advice. Updated ${VERIFIED_AT}.\n`);
    }
    const body = `<div class="crumb"><a href="/">Home</a> / Terms</div>
<h1>Terms of Use</h1>
<div class="card">
  <p><strong>Not Legal, Security, or Audit Advice:</strong> SpecVerify FIPS provides informational reference data compiled from public primary sources as of the stated <code>verified_at</code> date. Cloud authorizations, CMVP certificate statuses, and vendor HIPAA BAA terms change over time.</p>
  <p>Always confirm live status directly with the official FedRAMP Marketplace, NIST CMVP, GovRAMP registry, and executed vendor contract addenda before making regulated procurement or ATO decisions.</p>
  <p>Last updated: ${VERIFIED_AT}.</p>
</div>`;
    return htmlResponse(
      renderShell({
        title: "Terms of Use — SpecVerify FIPS",
        description: "Terms of use and informational disclaimer for fips.specverify.dev.",
        canonicalUrl: `${origin}/terms`,
        body,
      })
    );
  }

  if (pathname === "/contact") {
    if (effectiveFmt === "md") {
      return markdownResponse(`# Contact — SpecVerify FIPS\n\nReport primary-source compliance corrections to editorial@specverify.dev with official source URLs.\n`, 200, isTopMd ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED);
    }
    const body = `<div class="crumb"><a href="/">Home</a> / Contact</div>
<h1>Contact &amp; Corrections</h1>
<div class="card">
  <p>Spot a newly issued NIST CMVP FIPS 140-3 certificate, FedRAMP 20x authorization, or updated HIPAA BAA minimum tier? Include the primary-source URL (e.g., <code>csrc.nist.gov</code>, <code>marketplace.fedramp.gov</code>, or official vendor trust doc) when reporting a correction.</p>
  <p>Email: <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a><br>Publisher: SpecVerify Media · <a href="https://specverify.dev">specverify.dev</a></p>
</div>`;
    return htmlResponse(
      renderShell({
        title: "Contact — SpecVerify FIPS",
        description: "Report primary-source compliance corrections or reach SpecVerify Media.",
        canonicalUrl: `${origin}/contact`,
        activeNav: "contact",
        body,
      })
    );
  }

  if (pathname.startsWith("/api/") || effectiveFmt === "json") {
    return jsonResponse(
      {
        error: `No compliance endpoint or resource exists at '${pathname}'.`,
        code: "NOT_FOUND",
        path: pathname,
        valid_endpoints: [
          "/api/v1/query",
          "/api/v1/solve",
          "/api/v1/compare",
          "/api/v1/diff",
          "/mcp",
          "/.well-known/mcp.json",
          "/.well-known/agent-card.json",
          "/llms.txt",
          "/llms-full.txt",
          "/openapi.json",
        ],
        did_you_mean: ["/api/v1/query", "/api/v1/solve", "/api/v1/compare", "/api/v1/diff"],
        retry_url: `${origin}/api/v1/solve?fedramp=high&fips=validated&format=compact`,
        example_url: `${origin}/api/v1/query?slug=aws`,
        hint: "Use one of valid_endpoints on fips.specverify.dev, or inspect /openapi.json.",
      },
      404,
      "no-store"
    );
  }

  return renderNotFound(origin, pathname, ["/", "/vendors", "/fedramp", "/solver", "/compare"]);
}

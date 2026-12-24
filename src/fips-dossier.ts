import { createAttestation, getCachedDatasetSha256 } from "./attestation";
import { getFipsChangelogData } from "./changelog";
import type { Env } from "./discovery";
import type { FedrampProduct, SaasVendor } from "./fips";
import { escapeHtml, readBoundedText, securityHeaders } from "./security";

export const FIPS_DOSSIER_PRICE_USD = 49;
export const FIPS_DOSSIER_PRICE_CENTS = 4900;

const FREE_COOKIE_NAME = "sv_fips_free_used";
const FREE_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
const STRIPE_API_BASE = "https://api.stripe.com/v1";
const MAX_CHECKOUT_BODY_BYTES = 8 * 1024;
const MAX_WEBHOOK_BODY_BYTES = 64 * 1024;
const WEBHOOK_TOLERANCE_SECONDS = 300;
const MAX_STACK_VENDORS = 10;
const DEFAULT_COOKIE_SIGNING_FALLBACK = "fips-specverify-free-cookie-v1";

export type TrafficClass = "verified_human" | "suspect_scraper" | "known_bot";

export interface FipsDossierContext {
  origin: string;
  verifiedAt: string;
  vendors: SaasVendor[];
  vendorBySlug: Map<string, SaasVendor>;
  fedrampById: Map<string, FedrampProduct>;
  env: Env;
  fetchFn?: typeof fetch;
}

const KNOWN_BOT_UA_RE =
  /\b(bot|crawler|spider|slurp|bingpreview|facebookexternalhit|whatsapp|telegrambot|slackbot|discordbot|applebot|googlebot|oai-searchbot|chatgpt-user|claudebot|perplexitybot|gptbot|bytespider|ahrefsbot|semrushbot|mj12bot|dotbot|petalbot)\b/i;

const DATACENTER_ASN_RE =
  /\b(amazon|aws|google\s*(cloud|llc)|microsoft|azure|digitalocean|hetzner|ovh|linode|akamai|vultr|oracle\s*cloud|alibaba|tencent|cloudflare|fastly|leaseweb|choopa|m247|datacamp|scaleway)\b/i;

export function classifyTraffic(request: Request): TrafficClass {
  const ua = (request.headers.get("User-Agent") || "").trim();
  if (!ua || KNOWN_BOT_UA_RE.test(ua)) {
    return "known_bot";
  }

  const cf = (request as Request & { cf?: { asOrganization?: string } }).cf;
  const asOrg = typeof cf?.asOrganization === "string" ? cf.asOrganization : "";
  const isDatacenter = asOrg.length > 0 && DATACENTER_ASN_RE.test(asOrg);

  const secFetchUser = request.headers.get("Sec-Fetch-User");
  const secFetchMode = request.headers.get("Sec-Fetch-Mode");
  const looksInteractiveBrowser = secFetchUser === "?1" || secFetchMode === "navigate";

  if (isDatacenter && !looksInteractiveBrowser) {
    return "suspect_scraper";
  }
  if (/^(curl|wget|python-requests|python-urllib|httpx|aiohttp|go-http-client|node|undici|axios|postman|insomnia)\b/i.test(ua)) {
    return "suspect_scraper";
  }
  if (looksInteractiveBrowser && !isDatacenter) {
    return "verified_human";
  }
  return isDatacenter ? "suspect_scraper" : "verified_human";
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export async function signFipsFreeCookieToken(
  secret: string,
  issuedAtSeconds = Math.floor(Date.now() / 1000)
): Promise<string> {
  const payload = `v1.${issuedAtSeconds}`;
  const sig = await hmacSha256Hex(secret, payload);
  return `${payload}.${sig}`;
}

export async function verifyFipsFreeCookieToken(
  token: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000)
): Promise<boolean> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return false;
  const ts = Number.parseInt(parts[1] ?? "", 10);
  if (!Number.isFinite(ts) || ts <= 0) return false;
  if (ts > nowSeconds + 60 || nowSeconds - ts > FREE_TTL_SECONDS) return false;
  const expected = await hmacSha256Hex(secret, `${parts[0]}.${parts[1]}`);
  return timingSafeEqualHex(expected, parts[2] ?? "");
}

function readCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const segment of cookieHeader.split(";")) {
    const idx = segment.indexOf("=");
    if (idx === -1) continue;
    const k = segment.slice(0, idx).trim();
    if (k === name) {
      return segment.slice(idx + 1).trim();
    }
  }
  return null;
}

export async function verifyStripeWebhookSignature(
  rawBody: string,
  sigHeader: string | null,
  webhookSecret: string,
  nowSeconds = Math.floor(Date.now() / 1000)
): Promise<boolean> {
  if (!sigHeader) return false;
  let timestamp: number | null = null;
  const v1Sigs: string[] = [];

  for (const part of sigHeader.split(",")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === "t") {
      const parsed = Number.parseInt(val, 10);
      if (Number.isFinite(parsed)) timestamp = parsed;
    } else if (key === "v1" && val.length > 0) {
      v1Sigs.push(val.toLowerCase());
    }
  }

  if (timestamp === null || v1Sigs.length === 0) return false;
  if (Math.abs(nowSeconds - timestamp) > WEBHOOK_TOLERANCE_SECONDS) return false;

  const expected = await hmacSha256Hex(webhookSecret, `${timestamp}.${rawBody}`);
  return v1Sigs.some((sig) => timingSafeEqualHex(expected, sig));
}

function noStoreHtmlResponse(
  html: string,
  status: number,
  extraHeaders?: Record<string, string>,
  allowStripeFormAction = false
): Response {
  const headers = securityHeaders("text/html; charset=utf-8", "no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  if (allowStripeFormAction) {
    headers.set(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; font-src 'self'; base-uri 'self'; form-action 'self' https://checkout.stripe.com; frame-ancestors 'none'"
    );
  }
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(html, { status, headers });
}

function noStoreJsonResponse(body: unknown, status: number): Response {
  const headers = securityHeaders("application/json; charset=utf-8", "no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  return new Response(JSON.stringify(body, null, 2), { status, headers });
}

function parseVendorSlugs(
  rawList: string | null | undefined,
  vendorBySlug: Map<string, SaasVendor>
): SaasVendor[] {
  if (!rawList) return [];
  const seen = new Set<string>();
  const out: SaasVendor[] = [];
  for (const part of rawList.split(",")) {
    const slug = part.trim().toLowerCase().slice(0, 64);
    if (!slug || seen.has(slug)) continue;
    const matched = vendorBySlug.get(slug);
    if (matched) {
      seen.add(slug);
      out.push(matched);
      if (out.length >= MAX_STACK_VENDORS) break;
    }
  }
  return out;
}

function fipsLabel(status: SaasVendor["fips_140_3_status"]): { text: string; cls: string } {
  switch (status) {
    case "validated":
      return { text: "FIPS 140-3 Validated", cls: "b-ok" };
    case "govcloud_only":
      return { text: "GovCloud / Dedicated Only", cls: "b-warn" };
    case "fips_mode_unvalidated":
      return { text: "FIPS Mode / Legacy 140-2", cls: "b-warn" };
    case "none":
      return { text: "No FIPS 140-3", cls: "b-bad" };
    default:
      return { text: "Unverified", cls: "b-muted" };
  }
}

const DOSSIER_PRINT_CSS = `
:root{--bg:#f8fafc;--surface:#ffffff;--ink:#0f172a;--muted:#475569;--line:#cbd5e1;--accent:#0369a1;--ok:#065f46;--ok-bg:#d1fae5;--warn:#92400e;--warn-bg:#fef3c7;--bad:#991b1b;--bad-bg:#fee2e2}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--ink);font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.5;font-size:14px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.sheet{max-width:960px;margin:20px auto;background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:28px 32px}
.top-bar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding-bottom:16px;border-bottom:2px solid #0f172a;margin-bottom:20px}
.brand{font-weight:800;font-size:17px;letter-spacing:-0.01em;color:#0f172a}
.brand small{display:block;font-weight:500;font-size:12px;color:var(--muted)}
.tier-pill{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.tier-free{background:#e0f2fe;color:#075985}
.tier-paid{background:#d1fae5;color:#065f46}
h1{font-size:24px;line-height:1.2;margin:0 0 8px;letter-spacing:-0.02em}
h2{font-size:17px;margin:24px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:16px 0 6px}
p{margin:0 0 10px}
.summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0}
.metric{border:1px solid var(--line);border-radius:8px;padding:12px 14px;background:#f8fafc}
.metric .num{font-size:20px;font-weight:700;line-height:1.15}
.metric .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-top:4px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}
.b-ok{background:var(--ok-bg);color:var(--ok)}
.b-warn{background:var(--warn-bg);color:var(--warn)}
.b-bad{background:var(--bad-bg);color:var(--bad)}
.b-muted{background:#e2e8f0;color:#334155}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}
th,td{text-align:left;padding:8px 10px;border:1px solid var(--line);vertical-align:top}
th{background:#f1f5f9;font-size:11.5px;text-transform:uppercase;letter-spacing:.03em}
.vendor-block{border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:14px 0;page-break-inside:avoid}
.trap-list{margin:8px 0 0 18px;padding:0}
.trap-list li{margin-bottom:5px}
.receipt{background:#f8fafc;border:1px solid #94a3b8;border-left:4px solid #0369a1;border-radius:8px;padding:14px 16px;margin:18px 0;font-size:12.5px;page-break-inside:avoid}
.receipt code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;word-break:break-all}
.disclaimer{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:12px 16px;margin:20px 0 0;font-size:12px;color:#78350f}
.no-print{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:0 auto 12px;max-width:960px;padding:12px 20px 0}
.btn{display:inline-block;padding:8px 14px;border-radius:7px;font-weight:600;font-size:13px;background:#0369a1;color:#fff;border:1px solid #0369a1;cursor:pointer}
.btn:hover{text-decoration:none;background:#075985}
.btn-ghost{background:#fff;color:#0f172a;border-color:#cbd5e1}
.btn-ghost:hover{background:#f1f5f9}
.print-tip{font-size:12.5px;color:var(--muted)}
@media print{
  body{background:#fff}
  .no-print{display:none!important}
  .sheet{margin:0;border:none;border-radius:0;padding:0;max-width:none}
  a{color:#0f172a;text-decoration:none}
}
`;

function renderDossierErrorHtml(
  title: string,
  message: string,
  origin: string,
  status: number,
  ctaHref = "/dossier-request",
  ctaLabel = "Continue to Early-Access Dossier Request"
): Response {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)} — SpecVerify FIPS</title>
<style>${DOSSIER_PRINT_CSS}</style>
</head>
<body>
<div class="sheet" style="max-width:660px">
  <div class="top-bar">
    <div class="brand">SpecVerify FIPS<small>Primary-Source Enterprise Compliance Dossier</small></div>
    <a class="btn btn-ghost" href="${escapeHtml(origin)}/">Back to Index</a>
  </div>
  <h1>${escapeHtml(title)}</h1>
  <p>${escapeHtml(message)}</p>
  <p style="margin-top:18px"><a class="btn" href="${escapeHtml(ctaHref)}">${escapeHtml(ctaLabel)}</a></p>
  <div class="disclaimer">
    Need assistance or a custom enterprise packet? Email <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a>. All core vendor lookups, FedRAMP Marketplace search, and JSON/MCP APIs remain free.
  </div>
</div>
</body>
</html>`;
  return noStoreHtmlResponse(html, status);
}

function renderUpgradeGateHtml(opts: {
  selectedVendors: SaasVendor[];
  allVendors: SaasVendor[];
  origin: string;
  stripeEnabled: boolean;
}): Response {
  const { selectedVendors, allVendors, origin, stripeEnabled } = opts;
  const vendorSlugsCsv = selectedVendors.map((v) => v.slug).join(",");
  const vendorNames = selectedVendors.map((v) => v.vendor).join(", ");
  const fallbackHref = `/dossier-request${selectedVendors[0] ? `?vendor=${encodeURIComponent(selectedVendors[0].slug)}` : ""}`;

  const actionHtml = stripeEnabled
    ? `<form method="POST" action="/api/checkout" style="margin:18px 0">
  <input type="hidden" name="vendors" value="${escapeHtml(vendorSlugsCsv)}">
  <button class="btn" type="submit">Purchase $${FIPS_DOSSIER_PRICE_USD} Audit-Ready Dossier (Stripe Checkout)</button>
  <a class="btn btn-ghost" href="${escapeHtml(origin)}/compare?vendors=${encodeURIComponent(vendorSlugsCsv)}">Compare Free Online</a>
</form>
<p class="print-tip">One-time $${FIPS_DOSSIER_PRICE_USD} payment via Stripe Checkout with invoice receipt enabled and promotion codes supported. Delivered immediately with an Ed25519 cryptographic attestation receipt.</p>`
    : `<div class="receipt" style="border-left-color:#d97706">
  <p><strong>Paid Stripe Checkout Launching Soon ($0 Charged Today).</strong> You have already used your 1st free sample Audit Dossier on this browser. Direct $${FIPS_DOSSIER_PRICE_USD} Stripe Checkout is being finalized — log your target vendor stack on our honest $0 early-access page or email <a href="mailto:editorial@specverify.dev?subject=FIPS%20Audit%20Dossier">editorial@specverify.dev</a> for an immediate custom packet.</p>
  <p style="margin-top:10px"><a class="btn" href="${escapeHtml(fallbackHref)}">Log $0 Early-Access Request</a> <a class="btn btn-ghost" href="${escapeHtml(origin)}/compare?vendors=${encodeURIComponent(vendorSlugsCsv)}">Compare Free Online</a></p>
</div>`;

  const otherOpts = allVendors
    .map(
      (v) =>
        `<option value="${escapeHtml(v.slug)}"${selectedVendors[0]?.slug === v.slug ? " selected" : ""}>${escapeHtml(v.vendor)} (${escapeHtml(v.category)})</option>`
    )
    .join("");

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>$${FIPS_DOSSIER_PRICE_USD} Vendor Security &amp; FIPS 140-3 Audit Dossier — SpecVerify FIPS</title>
<style>${DOSSIER_PRINT_CSS}</style>
</head>
<body>
<div class="sheet" style="max-width:740px">
  <div class="top-bar">
    <div class="brand">SpecVerify FIPS<small>Audit-Ready Vendor Security &amp; FIPS 140-3 Due-Diligence Dossier</small></div>
    <span class="tier-pill tier-paid">$${FIPS_DOSSIER_PRICE_USD} One-Time</span>
  </div>
  <h1>Your 1st Free Sample Dossier Has Been Used</h1>
  <p>Generate a fresh, print-ready, Ed25519-attested Vendor Security &amp; FIPS 140-3 Due-Diligence Dossier for <strong>${escapeHtml(vendorNames)}</strong> (up to ${MAX_STACK_VENDORS} vendors per packet).</p>
  <ul class="trap-list">
    <li><strong>Post-Sept 21, 2026 FIPS 140-2 Sunset Analysis:</strong> CMVP FIPS 140-3 validation status, Historical-list exposure, and endpoint/driver caveats.</li>
    <li><strong>FedRAMP &amp; GovRAMP Boundary Check:</strong> Official FedRAMP Marketplace IDs, authorization/reuse counts, and commercial vs. GovCloud SKU traps.</li>
    <li><strong>HIPAA BAA Plan-Tier Gates:</strong> Verified minimum contract tiers and AI/zero-data-retention exclusions.</li>
    <li><strong>Ed25519 Cryptographic Attestation Receipt:</strong> Tamper-evident verification link at <code>specverify.dev/verify/...</code> bound to the exact dataset SHA-256.</li>
  </ul>
  ${actionHtml}
  ${
    stripeEnabled
      ? `<form method="POST" action="/api/checkout" style="margin-top:20px;padding-top:16px;border-top:1px solid var(--line)">
    <label for="pick-vendor" style="display:block;font-weight:600;font-size:12.5px;margin-bottom:6px">Or choose a different primary vendor:</label>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <select id="pick-vendor" name="vendor" style="padding:8px 10px;border:1px solid #cbd5e1;border-radius:6px;font:inherit">${otherOpts}</select>
      <button class="btn btn-ghost" type="submit">Checkout for Selected Vendor ($${FIPS_DOSSIER_PRICE_USD})</button>
    </div>
  </form>`
      : ""
  }
  <div class="disclaimer">
    <strong>Zero-paywall core promise:</strong> All individual vendor pages, the 652-product FedRAMP Marketplace index, requirement solver, comparison tool, and JSON/MCP APIs remain 100% free and open. Dossiers are informational primary-source packets — not legal advice, 3PAO assessments, or NIST CMVP lab certifications.
  </div>
</div>
</body>
</html>`;
  return noStoreHtmlResponse(html, 200, undefined, stripeEnabled);
}

async function renderPrintReadyFipsDossierHtml(opts: {
  selectedVendors: SaasVendor[];
  ctx: FipsDossierContext;
  tier: "free" | "paid";
  sessionId?: string | null;
  orgLabel?: string | null;
}): Promise<string> {
  const { selectedVendors, ctx, tier, sessionId, orgLabel } = opts;
  const vendorSlugs = selectedVendors.map((v) => v.slug);
  const datasetSha = await getCachedDatasetSha256("fips-saas-v1", ctx.vendors);

  const primarySources = Array.from(
    new Set(selectedVendors.flatMap((v) => v.source_urls).slice(0, 12))
  );

  const fipsValidatedCount = selectedVendors.filter((v) => v.fips_140_3_status === "validated").length;
  const sunsetRiskCount = selectedVendors.filter((v) => v.fips_140_2_sunset_risk).length;
  const govcloudReqCount = selectedVendors.filter((v) => v.fedramp_govcloud_required).length;
  const hipaaCount = selectedVendors.filter((v) => v.hipaa_baa_available).length;

  const { attestation } = await createAttestation({
    domain: "fips.specverify.dev",
    endpoint: tier === "paid" ? "/dossier/deliver" : "/dossier/free",
    verifiedAt: ctx.verifiedAt,
    datasetSha256: datasetSha,
    queryInput: { tier, vendors: vendorSlugs },
    verdictData: selectedVendors.map((v) => ({
      slug: v.slug,
      fedramp_status: v.fedramp_status,
      fedramp_impact: v.fedramp_impact,
      fips_140_3_status: v.fips_140_3_status,
      fips_140_2_sunset_risk: v.fips_140_2_sunset_risk,
      hipaa_baa_available: v.hipaa_baa_available,
      hipaa_baa_min_tier: v.hipaa_baa_min_tier,
    })),
    querySummary: `FIPS/FedRAMP/HIPAA Audit Dossier (${tier}): ${vendorSlugs.join(", ")}`,
    verdictSummary: `${selectedVendors.length} vendor(s): ${fipsValidatedCount} FIPS 140-3 validated, ${sunsetRiskCount} FIPS 140-2 sunset risk, ${govcloudReqCount} GovCloud SKU required, ${hipaaCount} HIPAA BAA eligible`,
    primarySourceUrls: primarySources,
    env: ctx.env,
  });

  const summaryRows = selectedVendors
    .map((v) => {
      const fl = fipsLabel(v.fips_140_3_status);
      return `<tr>
  <td><strong>${escapeHtml(v.vendor)}</strong><br><small style="color:var(--muted)">${escapeHtml(v.category)}</small></td>
  <td>${escapeHtml(v.fedramp_status)}<br><small>${escapeHtml(v.fedramp_impact)}${v.fedramp_govcloud_required ? " · GovCloud SKU req." : ""}</small></td>
  <td><span class="badge ${fl.cls}">${escapeHtml(fl.text)}</span>${v.fips_140_2_sunset_risk ? `<br><span class="badge b-bad" style="margin-top:4px">140-2 Sunset Risk</span>` : ""}</td>
  <td>${escapeHtml(v.govramp_status)}</td>
  <td>${v.hipaa_baa_available ? `<span class="badge b-ok">Yes</span>` : `<span class="badge b-bad">No</span>`}<br><small>${escapeHtml(v.hipaa_baa_min_tier)}</small></td>
</tr>`;
    })
    .join("");

  const vendorBlocks = selectedVendors
    .map((v) => {
      const fl = fipsLabel(v.fips_140_3_status);
      const fedrampProducts = v.fedramp_marketplace_ids
        .map((id) => ctx.fedrampById.get(id))
        .filter((p): p is FedrampProduct => Boolean(p));

      const fedrampHtml =
        fedrampProducts.length > 0
          ? `<table><thead><tr><th>Marketplace ID</th><th>CSO / Offering</th><th>Status</th><th>Impact</th><th>Reuses</th></tr></thead><tbody>${fedrampProducts
              .map(
                (p) =>
                  `<tr><td><code>${escapeHtml(p.id)}</code></td><td>${escapeHtml(p.cso)}</td><td>${escapeHtml(p.status)}</td><td>${escapeHtml(p.impact_level)}</td><td>${p.reuses}</td></tr>`
              )
              .join("")}</tbody></table>`
          : `<p style="color:var(--muted);font-size:13px">No linked FedRAMP Marketplace package IDs in current federal catalog.</p>`;

      const trapsHtml = v.compliance_traps
        .map((t) => `<li>${escapeHtml(t)}</li>`)
        .join("");

      const sourcesHtml = v.source_urls
        .map((u) => `<li><a href="${escapeHtml(u)}" rel="noopener noreferrer">${escapeHtml(u)}</a></li>`)
        .join("");

      return `<section class="vendor-block">
  <h3>${escapeHtml(v.vendor)} <span class="badge ${fl.cls}">${escapeHtml(fl.text)}</span></h3>
  <p><strong>Post-Sept 21, 2026 FIPS 140-2 Sunset Assessment:</strong> ${escapeHtml(v.fips_140_2_sunset_note)}</p>
  <p><strong>HIPAA BAA Eligibility &amp; Plan Gate:</strong> ${v.hipaa_baa_available ? "Available" : "Not Offered"} — ${escapeHtml(v.hipaa_baa_min_tier)} | <strong>GovRAMP:</strong> ${escapeHtml(v.govramp_status)}</p>
  <p><strong>Procurement &amp; Audit Traps to Redline:</strong></p>
  <ul class="trap-list">${trapsHtml}</ul>
  <p style="margin-top:12px"><strong>Linked FedRAMP Marketplace Records:</strong></p>
  ${fedrampHtml}
  <p style="margin-top:10px"><strong>Primary-Source Citations (Verified ${escapeHtml(v.verified_at)}):</strong></p>
  <ul class="trap-list" style="font-size:12px">${sourcesHtml}</ul>
</section>`;
    })
    .join("");

  const titleLabel =
    selectedVendors.length === 1
      ? `${selectedVendors[0]!.vendor} — FIPS 140-3, FedRAMP & HIPAA Due-Diligence Dossier`
      : `${selectedVendors.length}-Vendor Stack FIPS 140-3, FedRAMP & HIPAA Due-Diligence Dossier`;

  const tierPill =
    tier === "paid"
      ? `<span class="tier-pill tier-paid">Paid Audit Dossier · $${FIPS_DOSSIER_PRICE_USD}</span>`
      : `<span class="tier-pill tier-free">Free Sample Dossier (1 of 1)</span>`;

  const changelog = getFipsChangelogData();
  const latestDiff = changelog.entries[0];
  const diffRemovals = latestDiff?.removed.length ?? 0;
  const diffStatusChanges = latestDiff?.status_changed.length ?? 0;
  const diffMonitored = latestDiff?.total_products ?? 652;
  const diffDate = latestDiff?.date ?? changelog.meta.updated_at;
  const diffSha = latestDiff?.dataset_sha256 ?? changelog.meta.latest_dataset_sha256;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(titleLabel)} — SpecVerify FIPS</title>
<style>${DOSSIER_PRINT_CSS}</style>
</head>
<body>
<div class="no-print">
  <a class="btn btn-ghost" href="${escapeHtml(ctx.origin)}/">← Back to SpecVerify FIPS</a>
  <a class="btn btn-ghost" href="${escapeHtml(ctx.origin)}/compare?vendors=${encodeURIComponent(vendorSlugs.join(","))}">Interactive Comparison</a>
  <span class="print-tip">Print-ready packet (0 KB JS): press <strong>Cmd+P / Ctrl+P</strong> → <strong>Save as PDF</strong> to archive for your RFP, SSP, or Vendor Risk Assessment.</span>
</div>
<article class="sheet">
  <div class="top-bar">
    <div class="brand">SpecVerify FIPS<small>Primary-Source Enterprise SaaS &amp; Cryptography Due-Diligence Packet</small></div>
    ${tierPill}
  </div>
  <h1>${escapeHtml(titleLabel)}</h1>
  <p style="color:var(--muted);font-size:13px">
    Dataset Verified: <strong>${escapeHtml(ctx.verifiedAt)}</strong> ·
    Issued: <strong>${escapeHtml(attestation.issued_at)}</strong>
    ${orgLabel ? ` · Prepared for: <strong>${escapeHtml(orgLabel)}</strong>` : ""}
    ${sessionId ? ` · Stripe Receipt Ref: <code>${escapeHtml(sessionId)}</code>` : ""}
  </p>

  <div class="summary-grid">
    <div class="metric"><div class="num">${selectedVendors.length}</div><div class="lbl">Vendors Audited</div></div>
    <div class="metric"><div class="num">${fipsValidatedCount} / ${selectedVendors.length}</div><div class="lbl">Active FIPS 140-3</div></div>
    <div class="metric"><div class="num">${sunsetRiskCount}</div><div class="lbl">140-2 Sunset Exposure</div></div>
    <div class="metric"><div class="num">${govcloudReqCount}</div><div class="lbl">GovCloud SKU Required</div></div>
    <div class="metric"><div class="num">${hipaaCount} / ${selectedVendors.length}</div><div class="lbl">HIPAA BAA Eligible</div></div>
  </div>

  <h2>1. Executive Compliance Matrix</h2>
  <table>
    <thead>
      <tr>
        <th>Vendor</th>
        <th>FedRAMP Posture</th>
        <th>FIPS 140-3 (Post-Sept 21, 2026)</th>
        <th>GovRAMP</th>
        <th>HIPAA BAA</th>
      </tr>
    </thead>
    <tbody>${summaryRows}</tbody>
  </table>

  <h2>2. Vendor-by-Vendor Primary-Source Evidence &amp; Redline Traps</h2>
  ${vendorBlocks}

  <h2>3. Deterministic Diff History &amp; Cryptographic Attestation</h2>
  <div class="receipt" style="border-left-color:#059669;margin-bottom:12px">
    <p style="margin-bottom:0"><strong>Continuous Monitoring Ledger:</strong> Monitored against official FedRAMP Marketplace (<strong>${diffMonitored} products</strong>); <strong>${diffRemovals}</strong> authorization removals and <strong>${diffStatusChanges}</strong> status changes since last snapshot (<strong>${escapeHtml(diffDate)}</strong>). Catalog SHA-256: <code>${escapeHtml(diffSha.slice(0, 16))}…</code> · <a href="${escapeHtml(ctx.origin)}/changelog">Full Changelog</a> · <a href="${escapeHtml(ctx.origin)}/rss.xml">RSS Feed</a></p>
  </div>
  <div class="receipt">
    <p><strong>Attestation ID:</strong> <code>${escapeHtml(attestation.id)}</code> · <strong>Algorithm:</strong> <code>${escapeHtml(attestation.alg)}</code> (<code>${escapeHtml(attestation.mode)}</code>)</p>
    <p><strong>Dataset SHA-256:</strong> <code>${escapeHtml(attestation.dataset_sha256)}</code></p>
    <p><strong>Verdict SHA-256:</strong> <code>${escapeHtml(attestation.verdict_sha256)}</code></p>
    <p><strong>Independent Public Verification:</strong> <a href="${escapeHtml(attestation.verify_url)}">${escapeHtml(attestation.verify_url)}</a></p>
    <p style="margin-bottom:0"><strong>Public JWKS:</strong> <a href="${escapeHtml(attestation.jwks_url)}">${escapeHtml(attestation.jwks_url)}</a></p>
  </div>

  <div class="disclaimer">
    <strong>Mandatory Compliance &amp; Non-Reliance Disclosure:</strong> This dossier is an informational primary-source reference compiled from public NIST CMVP, FedRAMP Marketplace, GovRAMP, and vendor trust documentation as of ${escapeHtml(ctx.verifiedAt)}. It does <strong>not</strong> constitute legal advice, a FedRAMP 3PAO security assessment, a NIST CMVP laboratory validation, or a vendor Business Associate Agreement (BAA). Confirm active certificate numbers, SKU boundaries, and signed BAA/FedRAMP addenda directly with each vendor and qualified counsel before procurement or production deployment. Contact: <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a>.
  </div>
</article>
</body>
</html>`;
}

export async function handleFipsFreeDossierRequest(
  request: Request,
  url: URL,
  ctx: FipsDossierContext
): Promise<Response> {
  if (request.method === "HEAD") {
    const headers = securityHeaders("text/html; charset=utf-8", "no-store");
    headers.set("X-Robots-Tag", "noindex, nofollow");
    return new Response(null, { status: 200, headers });
  }
  if (request.method !== "GET") {
    return noStoreJsonResponse({ error: "Method not allowed. Use GET.", code: "METHOD_NOT_ALLOWED" }, 405);
  }

  const rawVendors = url.searchParams.get("vendors") || url.searchParams.get("vendor") || "aws";
  const selectedVendors = parseVendorSlugs(rawVendors, ctx.vendorBySlug);
  if (selectedVendors.length === 0) {
    return renderDossierErrorHtml(
      "Unknown Vendor Selection",
      "Please choose one or more supported enterprise vendors from the SpecVerify FIPS index to generate a due-diligence dossier.",
      ctx.origin,
      400,
      `${ctx.origin}/vendors`,
      "Browse Verified Vendors"
    );
  }

  const orgLabel = (url.searchParams.get("org") || "").trim().slice(0, 120) || null;
  const cookieSecret = ctx.env.DOSSIER_COOKIE_SECRET?.trim() || DEFAULT_COOKIE_SIGNING_FALLBACK;
  const existingCookie = readCookieValue(request.headers.get("Cookie"), FREE_COOKIE_NAME);
  const alreadyUsedFree = existingCookie
    ? await verifyFipsFreeCookieToken(existingCookie, cookieSecret)
    : false;
  const stripeEnabled = Boolean(ctx.env.STRIPE_SECRET_KEY?.trim());
  const trafficClass = classifyTraffic(request);

  console.log(
    JSON.stringify({
      event: alreadyUsedFree ? "fips_dossier_upgrade_gate_view" : "fips_dossier_free_generated",
      site: "fips.specverify.dev",
      vendors: selectedVendors.map((v) => v.slug),
      vendor_count: selectedVendors.length,
      stripe_enabled: stripeEnabled,
      traffic_class: trafficClass,
      ts: new Date().toISOString(),
    })
  );

  if (alreadyUsedFree) {
    return renderUpgradeGateHtml({
      selectedVendors,
      allVendors: ctx.vendors,
      origin: ctx.origin,
      stripeEnabled,
    });
  }

  const freshToken = await signFipsFreeCookieToken(cookieSecret);
  const cookieHeader = `${FREE_COOKIE_NAME}=${freshToken}; Path=/; Max-Age=${FREE_TTL_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
  const html = await renderPrintReadyFipsDossierHtml({
    selectedVendors,
    ctx,
    tier: "free",
    orgLabel,
  });

  return noStoreHtmlResponse(html, 200, { "Set-Cookie": cookieHeader });
}

export async function handleFipsCheckoutPost(
  request: Request,
  ctx: FipsDossierContext
): Promise<Response> {
  if (request.method !== "POST") {
    return noStoreJsonResponse({ error: "Method not allowed. Use POST.", code: "METHOD_NOT_ALLOWED" }, 405);
  }

  const prefersJson = (request.headers.get("Accept") || "").toLowerCase().includes("application/json");
  const raw = await readBoundedText(request, MAX_CHECKOUT_BODY_BYTES);
  if (!raw.ok) {
    return noStoreJsonResponse({ error: "Request body exceeds 8 KB limit.", code: "PAYLOAD_TOO_LARGE" }, 413);
  }

  let rawVendors = "";
  let orgLabel = "";
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw.text) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        if (Array.isArray(parsed.vendors)) {
          rawVendors = parsed.vendors.filter((x): x is string => typeof x === "string").join(",");
        } else if (typeof parsed.vendors === "string") {
          rawVendors = parsed.vendors;
        } else if (typeof parsed.vendor === "string") {
          rawVendors = parsed.vendor;
        }
        if (typeof parsed.org === "string") orgLabel = parsed.org.trim().slice(0, 120);
      }
    } catch {
      return noStoreJsonResponse({ error: "Malformed JSON body.", code: "INVALID_BODY" }, 400);
    }
  } else {
    const params = new URLSearchParams(raw.text);
    rawVendors = params.get("vendors") || params.get("vendor") || "";
    orgLabel = (params.get("org") || "").trim().slice(0, 120);
  }

  const selectedVendors = parseVendorSlugs(rawVendors, ctx.vendorBySlug);
  if (selectedVendors.length === 0) {
    if (prefersJson) {
      return noStoreJsonResponse(
        { error: "At least one valid vendor slug is required.", code: "INVALID_VENDOR" },
        400
      );
    }
    return renderDossierErrorHtml(
      "Invalid Vendor Selection",
      "Please select at least one valid enterprise vendor before starting checkout.",
      ctx.origin,
      400,
      `${ctx.origin}/vendors`,
      "Browse Verified Vendors"
    );
  }

  const vendorSlugsCsv = selectedVendors.map((v) => v.slug).join(",");
  const fallbackUrl = `${ctx.origin}/dossier-request?vendor=${encodeURIComponent(selectedVendors[0]!.slug)}`;
  const stripeKey = ctx.env.STRIPE_SECRET_KEY?.trim();
  const trafficClass = classifyTraffic(request);

  console.log(
    JSON.stringify({
      event: stripeKey ? "fips_checkout_initiated" : "fips_checkout_fallback_no_stripe",
      site: "fips.specverify.dev",
      vendors: selectedVendors.map((v) => v.slug),
      vendor_count: selectedVendors.length,
      traffic_class: trafficClass,
      ts: new Date().toISOString(),
    })
  );

  if (!stripeKey) {
    if (prefersJson) {
      return noStoreJsonResponse(
        {
          ok: false,
          code: "STRIPE_NOT_CONFIGURED",
          fallback_url: fallbackUrl,
          price_usd: FIPS_DOSSIER_PRICE_USD,
          message: "Stripe Checkout is not configured yet; use the $0 early-access dossier request route.",
        },
        503
      );
    }
    const headers = securityHeaders("text/plain; charset=utf-8", "no-store");
    headers.set("Location", fallbackUrl);
    return new Response(null, { status: 303, headers });
  }

  const vendorLabel =
    selectedVendors.length === 1
      ? selectedVendors[0]!.vendor
      : `${selectedVendors[0]!.vendor} + ${selectedVendors.length - 1} more`;

  const form = new URLSearchParams();
  form.set("mode", "payment");
  form.set("invoice_creation[enabled]", "true");
  form.set("allow_promotion_codes", "true");
  form.set("line_items[0][price_data][currency]", "usd");
  form.set("line_items[0][price_data][unit_amount]", String(FIPS_DOSSIER_PRICE_CENTS));
  form.set(
    "line_items[0][price_data][product_data][name]",
    `SpecVerify FIPS 140-3 & FedRAMP Audit Dossier — ${vendorLabel}`
  );
  form.set(
    "line_items[0][price_data][product_data][description]",
    `Timestamped primary-source vendor security, CMVP FIPS 140-3, FedRAMP, and HIPAA BAA due-diligence dossier with Ed25519 attestation receipt (${selectedVendors.length} vendor(s))`
  );
  form.set("line_items[0][quantity]", "1");
  form.set("metadata[product]", "fips_dossier_v1");
  form.set("metadata[vendors]", vendorSlugsCsv);
  if (orgLabel) {
    form.set("metadata[org]", orgLabel);
  }
  form.set("success_url", `${ctx.origin}/dossier/deliver?session_id={CHECKOUT_SESSION_ID}`);
  form.set("cancel_url", `${ctx.origin}/dossier/free?vendors=${encodeURIComponent(vendorSlugsCsv)}`);

  const fetchImpl = ctx.fetchFn ?? fetch;
  const stripeRes = await fetchImpl(`${STRIPE_API_BASE}/checkout/sessions`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${stripeKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  if (!stripeRes.ok) {
    if (prefersJson) {
      return noStoreJsonResponse(
        {
          ok: false,
          code: "STRIPE_SESSION_ERROR",
          status: stripeRes.status,
          fallback_url: fallbackUrl,
        },
        502
      );
    }
    return renderDossierErrorHtml(
      "Checkout Temporarily Unavailable",
      "Unable to initialize Stripe Checkout right now. You may log a $0 early-access request instead.",
      ctx.origin,
      502,
      fallbackUrl,
      "Continue to $0 Early-Access Request"
    );
  }

  const session = (await stripeRes.json()) as { id?: string; url?: string };
  if (typeof session.url !== "string" || !session.url.startsWith("https://")) {
    return noStoreJsonResponse(
      { ok: false, code: "STRIPE_INVALID_RESPONSE", fallback_url: fallbackUrl },
      502
    );
  }

  if (prefersJson) {
    return noStoreJsonResponse(
      {
        ok: true,
        session_id: session.id ?? null,
        url: session.url,
        price_usd: FIPS_DOSSIER_PRICE_USD,
        vendors: selectedVendors.map((v) => v.slug),
      },
      200
    );
  }

  const headers = securityHeaders("text/plain; charset=utf-8", "no-store");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; base-uri 'self'; form-action 'self' https://checkout.stripe.com; frame-ancestors 'none'"
  );
  headers.set("Location", session.url);
  return new Response(null, { status: 303, headers });
}

export async function handleFipsDeliverDossierRequest(
  request: Request,
  url: URL,
  ctx: FipsDossierContext
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return noStoreJsonResponse({ error: "Method not allowed. Use GET.", code: "METHOD_NOT_ALLOWED" }, 405);
  }

  const sessionId = (url.searchParams.get("session_id") || "").trim();
  if (!/^[a-zA-Z0-9_-]{8,128}$/.test(sessionId)) {
    return renderDossierErrorHtml(
      "Missing Checkout Session",
      "A valid Stripe session_id query parameter is required to deliver a paid Audit Dossier.",
      ctx.origin,
      400
    );
  }

  const stripeKey = ctx.env.STRIPE_SECRET_KEY?.trim();
  if (!stripeKey) {
    return renderDossierErrorHtml(
      "Stripe Delivery Not Configured",
      "Paid dossier verification requires Stripe configuration on this deployment.",
      ctx.origin,
      503
    );
  }

  const fetchImpl = ctx.fetchFn ?? fetch;
  const stripeRes = await fetchImpl(
    `${STRIPE_API_BASE}/checkout/sessions/${encodeURIComponent(sessionId)}`,
    {
      method: "GET",
      headers: { Authorization: `Bearer ${stripeKey}` },
    }
  );

  if (!stripeRes.ok) {
    return renderDossierErrorHtml(
      "Checkout Session Not Found",
      "We could not verify that Stripe Checkout session. Please check your receipt link or contact editorial@specverify.dev.",
      ctx.origin,
      404
    );
  }

  const session = (await stripeRes.json()) as {
    id?: string;
    mode?: string;
    status?: string;
    payment_status?: string;
    amount_subtotal?: number;
    amount_total?: number;
    currency?: string;
    metadata?: { product?: string; vendors?: string; vendor?: string; org?: string };
  };

  const billedSubtotal =
    typeof session.amount_subtotal === "number" ? session.amount_subtotal : session.amount_total;
  const idOk = typeof session.id === "string" && session.id.startsWith("cs_");
  const modeOk = !session.mode || session.mode === "payment";
  const productOk = session.metadata?.product === "fips_dossier_v1";
  const currencyOk = (session.currency || "").toLowerCase() === "usd";
  const amountOk = billedSubtotal === FIPS_DOSSIER_PRICE_CENTS;
  const paidOk =
    session.payment_status === "paid" ||
    (session.payment_status === "no_payment_required" && session.status === "complete");

  if (!idOk || !modeOk || !productOk || !currencyOk || !amountOk || !paidOk) {
    return renderDossierErrorHtml(
      "Payment Not Completed",
      "This Stripe Checkout session has not been paid in full for a SpecVerify FIPS Audit Dossier.",
      ctx.origin,
      402
    );
  }

  const rawVendors = session.metadata?.vendors || session.metadata?.vendor || "";
  const selectedVendors = parseVendorSlugs(rawVendors, ctx.vendorBySlug);
  if (selectedVendors.length === 0) {
    return renderDossierErrorHtml(
      "Invalid Dossier Metadata",
      "This Stripe Checkout session did not contain valid vendor metadata. Contact editorial@specverify.dev with your session ID.",
      ctx.origin,
      400
    );
  }
  const finalVendors = selectedVendors;
  const orgLabel = (session.metadata?.org || "").trim().slice(0, 120) || null;

  console.log(
    JSON.stringify({
      event: "fips_dossier_paid_delivered",
      site: "fips.specverify.dev",
      vendors: finalVendors.map((v) => v.slug),
      vendor_count: finalVendors.length,
      payment_status: session.payment_status,
      ts: new Date().toISOString(),
    })
  );

  const html = await renderPrintReadyFipsDossierHtml({
    selectedVendors: finalVendors,
    ctx,
    tier: "paid",
    sessionId: session.id || sessionId,
    orgLabel,
  });

  return noStoreHtmlResponse(html, 200);
}

export async function handleFipsStripeWebhook(
  request: Request,
  ctx: FipsDossierContext
): Promise<Response> {
  if (request.method !== "POST") {
    return noStoreJsonResponse({ error: "Method not allowed. Use POST.", code: "METHOD_NOT_ALLOWED" }, 405);
  }

  const webhookSecret = ctx.env.STRIPE_WEBHOOK_SECRET?.trim();
  if (!webhookSecret) {
    return noStoreJsonResponse({ error: "Webhook secret not configured.", code: "WEBHOOK_NOT_CONFIGURED" }, 503);
  }

  const raw = await readBoundedText(request, MAX_WEBHOOK_BODY_BYTES);
  if (!raw.ok) {
    return noStoreJsonResponse({ error: "Webhook payload exceeds 64 KB limit.", code: "PAYLOAD_TOO_LARGE" }, 413);
  }

  const sigHeader = request.headers.get("Stripe-Signature");
  const valid = await verifyStripeWebhookSignature(raw.text, sigHeader, webhookSecret);
  if (!valid) {
    return noStoreJsonResponse({ error: "Invalid Stripe signature.", code: "INVALID_SIGNATURE" }, 400);
  }

  let eventType = "unknown";
  let vendorCount = 0;
  try {
    const parsed = JSON.parse(raw.text) as {
      type?: string;
      data?: { object?: { metadata?: { vendors?: string } } };
    };
    if (typeof parsed.type === "string") eventType = parsed.type;
    const csv = parsed.data?.object?.metadata?.vendors;
    if (typeof csv === "string" && csv.trim()) {
      vendorCount = csv.split(",").filter(Boolean).length;
    }
  } catch {
    return noStoreJsonResponse({ error: "Malformed JSON webhook body.", code: "INVALID_BODY" }, 400);
  }

  console.log(
    JSON.stringify({
      event: "fips_stripe_webhook_received",
      site: "fips.specverify.dev",
      event_type: eventType,
      vendor_count: vendorCount,
      ts: new Date().toISOString(),
    })
  );

  return noStoreJsonResponse({ received: true, event_type: eventType }, 200);
}

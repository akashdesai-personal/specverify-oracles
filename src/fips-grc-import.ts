import { type AttestationBlock, createAttestation, getCachedDatasetSha256 } from "./attestation";
import { getFipsChangelogData } from "./changelog";
import type { Env } from "./discovery";
import type { FedrampProduct, SaasVendor } from "./fips";
import { classifyTraffic } from "./fips-dossier";
import { CACHE_CONTROL_NEGOTIATED, escapeHtml, readBoundedText, securityHeaders } from "./security";

const MAX_CSV_BODY_BYTES = 256 * 1024; // 256 KiB
const MAX_CSV_ROWS = 250;

export type ComplianceTrapCode =
  | "FEDRAMP_NOT_AUTHORIZED"
  | "NO_FEDRAMP_AUTHORIZATION"
  | "FIPS_140_2_SUNSET_RISK"
  | "FIPS_140_3_UNVERIFIED"
  | "GOVCLOUD_BOUNDARY_REQUIRED"
  | "HIPAA_BAA_TIER_GATE"
  | "FIPS_140_3_MANUAL_CHECK"
  | "UNVERIFIED_NOT_IN_INDEX";

export interface ComplianceTrapFlag {
  code: ComplianceTrapCode;
  severity: "HIGH" | "MEDIUM" | "INFO";
  detail: string;
}

export interface GrcCsvInputRow {
  row_number: number;
  vendor: string;
  domain: string;
  category: string;
}

export interface GrcAuditedVendorRow {
  row_number: number;
  input_vendor: string;
  input_domain: string;
  input_category: string;
  match_tier: "curated_saas" | "fedramp_marketplace" | "unmatched";
  matched_name: string | null;
  matched_slug: string | null;
  fedramp_status: string;
  fedramp_impact: string;
  fedramp_marketplace_ids: string[];
  fedramp_marketplace_urls: string[];
  fips_140_3_status: string;
  fips_140_2_sunset_risk: boolean | null;
  fips_140_2_sunset_note: string;
  govramp_status: string;
  hipaa_baa_available: boolean | null;
  hipaa_baa_min_tier: string;
  boundary_caveat: string;
  trap_flags: ComplianceTrapFlag[];
  primary_source_urls: string[];
  audit_verdict: "PASS" | "CONDITIONAL_TRAPS" | "FAIL_GAPS" | "UNVERIFIED";
  verified_at: string;
}

export interface GrcDiffHistorySummary {
  monitored_products: number;
  authorized_count: number;
  in_process_count: number;
  ready_count: number;
  last_snapshot_date: string;
  checked_at_utc: string;
  revocations_or_removals_since_last_review: number;
  status_changes_since_last_review: number;
  dataset_sha256: string;
  changelog_url: string;
  rss_url: string;
  summary_statement: string;
}

export interface GrcAuditReport {
  generated_at_utc: string;
  dataset_verified_at: string;
  framework: string;
  total_rows: number;
  truncated: boolean;
  summary: {
    curated_matched: number;
    fedramp_catalog_matched: number;
    unmatched: number;
    pass_count: number;
    conditional_traps_count: number;
    fail_gaps_count: number;
    high_severity_traps_total: number;
    fips_140_2_sunset_flagged: number;
    govcloud_boundary_flagged: number;
    fedramp_not_authorized_flagged: number;
  };
  diff_history: GrcDiffHistorySummary;
  attestation: AttestationBlock;
  results: GrcAuditedVendorRow[];
}

export interface GrcImportContext {
  origin: string;
  verifiedAt: string;
  vendors: SaasVendor[];
  vendorBySlug: Map<string, SaasVendor>;
  fedrampProducts: FedrampProduct[];
  fedrampById: Map<string, FedrampProduct>;
  env: Env;
}

const DOMAIN_TO_SLUG = new Map<string, string>([
  ["aws.amazon.com", "aws"],
  ["amazonaws.com", "aws"],
  ["azure.microsoft.com", "azure"],
  ["azure.com", "azure"],
  ["cloud.google.com", "gcp"],
  ["googleapis.com", "gcp"],
  ["cloudflare.com", "cloudflare"],
  ["snowflake.com", "snowflake"],
  ["snowflakecomputing.com", "snowflake"],
  ["databricks.com", "databricks"],
  ["slack.com", "slack"],
  ["zoom.us", "zoom"],
  ["zoom.com", "zoom"],
  ["zoomgov.com", "zoom"],
  ["openai.com", "openai"],
  ["chatgpt.com", "openai"],
  ["anthropic.com", "anthropic"],
  ["claude.ai", "anthropic"],
  ["github.com", "github"],
  ["gitlab.com", "gitlab"],
  ["atlassian.com", "atlassian"],
  ["atlassian.net", "atlassian"],
  ["datadoghq.com", "datadog"],
  ["datadoghq.eu", "datadog"],
  ["ddog-gov.com", "datadog"],
  ["okta.com", "okta"],
  ["salesforce.com", "salesforce"],
  ["force.com", "salesforce"],
  ["mongodb.com", "mongodb-atlas"],
  ["supabase.com", "supabase"],
  ["supabase.io", "supabase"],
  ["vercel.com", "vercel"],
  ["notion.so", "notion"],
  ["notion.com", "notion"],
  ["figma.com", "figma"],
  ["linear.app", "linear"],
  ["hubspot.com", "hubspot"],
  ["twilio.com", "twilio"],
  ["dropbox.com", "dropbox"],
  ["servicenow.com", "servicenow"],
  ["service-now.com", "servicenow"],
  ["box.com", "box"],
]);

const NAME_ALIAS_TO_SLUG = new Map<string, string>([
  ["aws", "aws"],
  ["amazon web services", "aws"],
  ["amazon web services (aws)", "aws"],
  ["aws govcloud", "aws"],
  ["azure", "azure"],
  ["microsoft azure", "azure"],
  ["gcp", "gcp"],
  ["google cloud", "gcp"],
  ["google cloud platform", "gcp"],
  ["google cloud platform (gcp)", "gcp"],
  ["cloudflare", "cloudflare"],
  ["snowflake", "snowflake"],
  ["databricks", "databricks"],
  ["slack", "slack"],
  ["govslack", "slack"],
  ["zoom", "zoom"],
  ["zoom video communications", "zoom"],
  ["zoom for government", "zoom"],
  ["openai", "openai"],
  ["chatgpt", "openai"],
  ["chatgpt enterprise", "openai"],
  ["anthropic", "anthropic"],
  ["claude", "anthropic"],
  ["github", "github"],
  ["github enterprise", "github"],
  ["gitlab", "gitlab"],
  ["atlassian", "atlassian"],
  ["jira", "atlassian"],
  ["confluence", "atlassian"],
  ["datadog", "datadog"],
  ["okta", "okta"],
  ["salesforce", "salesforce"],
  ["mongodb", "mongodb-atlas"],
  ["mongodb atlas", "mongodb-atlas"],
  ["supabase", "supabase"],
  ["vercel", "vercel"],
  ["notion", "notion"],
  ["figma", "figma"],
  ["linear", "linear"],
  ["hubspot", "hubspot"],
  ["twilio", "twilio"],
  ["dropbox", "dropbox"],
  ["servicenow", "servicenow"],
  ["box", "box"],
]);

export const SAMPLE_VANTA_CSV = `Vendor,Domain,Category
Amazon Web Services,aws.amazon.com,Cloud Infrastructure
Snowflake,snowflake.com,Data Warehouse
Datadog,datadoghq.com,Observability
Okta,okta.com,Identity & Access
Anthropic,anthropic.com,AI / LLM
Vercel,vercel.com,Frontend Hosting
CrowdStrike,crowdstrike.com,Endpoint Security
Acme Internal Tool,acme-internal.example,Custom Software`;

export function buildDiffHistorySummary(origin: string): GrcDiffHistorySummary {
  const data = getFipsChangelogData();
  const latest = data.entries[0];
  const monitoredProducts = latest?.total_products ?? 652;
  const authorizedCount = latest?.authorized_count ?? 0;
  const inProcessCount = latest?.in_process_count ?? 0;
  const readyCount = latest?.ready_count ?? 0;
  const lastDate = latest?.date ?? data.meta.updated_at;
  const checkedAt = latest?.checked_at ?? `${lastDate}T00:00:00Z`;
  const removals = latest?.removed.length ?? 0;
  const statusChanges = latest?.status_changed.length ?? 0;
  const sha = latest?.dataset_sha256 ?? data.meta.latest_dataset_sha256;

  return {
    monitored_products: monitoredProducts,
    authorized_count: authorizedCount,
    in_process_count: inProcessCount,
    ready_count: readyCount,
    last_snapshot_date: lastDate,
    checked_at_utc: checkedAt,
    revocations_or_removals_since_last_review: removals,
    status_changes_since_last_review: statusChanges,
    dataset_sha256: sha,
    changelog_url: `${origin}/changelog`,
    rss_url: `${origin}/rss.xml`,
    summary_statement: `Monitored against official FedRAMP Marketplace (${monitoredProducts} products); ${removals} authorization removals and ${statusChanges} status changes since last snapshot (${lastDate}).`,
  };
}

function normalizeDomain(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (!s) return "";
  s = s.replace(/^https?:\/\//, "");
  s = s.split("/")[0] || "";
  s = s.split("?")[0] || "";
  s = s.split("#")[0] || "";
  s = s.split(":")[0] || "";
  s = s.replace(/^www\./, "");
  return s;
}

function normalizeName(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/,?\s*\b(inc\.?|llc\.?|corp\.?|corporation|ltd\.?|co\.?|technologies|systems|software)\b/g, "")
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

/**
 * RFC 4180 CSV parser supporting quoted fields, escaped quotes, and CRLF/LF.
 */
export function parseCsvMatrix(csvText: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  const clean = csvText.replace(/^\uFEFF/, "");
  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field.trim());
      field = "";
    } else if (ch === "\n") {
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = "";
    } else if (ch === "\r") {
      if (clean[i + 1] === "\n") {
        i += 1;
      }
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) {
    rows.push(row);
  }
  return rows;
}

export function parseVantaDrataCsv(csvText: string): {
  rows: GrcCsvInputRow[];
  truncated: boolean;
  detectedColumns: { vendorCol: number; domainCol: number; categoryCol: number };
} {
  const matrix = parseCsvMatrix(csvText);
  if (matrix.length === 0) {
    return { rows: [], truncated: false, detectedColumns: { vendorCol: 0, domainCol: 1, categoryCol: 2 } };
  }

  const firstRowLower = matrix[0]!.map((h) => h.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim());
  const vendorHeaderSet = new Set([
    "vendor",
    "vendor name",
    "name",
    "company",
    "service",
    "product",
    "supplier",
    "provider",
    "application",
    "tool",
  ]);
  const domainHeaderSet = new Set([
    "domain",
    "website",
    "url",
    "homepage",
    "host",
    "vendor url",
    "vendor domain",
    "site",
  ]);
  const categoryHeaderSet = new Set([
    "category",
    "type",
    "department",
    "tier",
    "risk tier",
    "classification",
  ]);

  let vendorCol = firstRowLower.findIndex((h) => vendorHeaderSet.has(h));
  let domainCol = firstRowLower.findIndex((h) => domainHeaderSet.has(h));
  let categoryCol = firstRowLower.findIndex((h) => categoryHeaderSet.has(h));

  const hasHeader = vendorCol !== -1 || domainCol !== -1 || categoryCol !== -1;
  if (vendorCol === -1) vendorCol = 0;
  if (domainCol === -1 && !hasHeader) domainCol = 1;
  if (categoryCol === -1 && !hasHeader) categoryCol = 2;

  const dataRows = hasHeader ? matrix.slice(1) : matrix;
  const truncated = dataRows.length > MAX_CSV_ROWS;
  const slice = dataRows.slice(0, MAX_CSV_ROWS);

  const parsed: GrcCsvInputRow[] = [];
  for (let i = 0; i < slice.length; i += 1) {
    const r = slice[i]!;
    const vendor = (r[vendorCol] || "").trim().slice(0, 140);
    const domain = domainCol >= 0 ? (r[domainCol] || "").trim().slice(0, 180) : "";
    const category = categoryCol >= 0 ? (r[categoryCol] || "").trim().slice(0, 100) : "";
    if (!vendor && !domain) continue;
    parsed.push({
      row_number: i + 1,
      vendor: vendor || domain,
      domain,
      category,
    });
  }

  return {
    rows: parsed,
    truncated,
    detectedColumns: { vendorCol, domainCol, categoryCol },
  };
}

function matchCuratedVendor(
  row: GrcCsvInputRow,
  ctx: GrcImportContext
): SaasVendor | null {
  const dom = normalizeDomain(row.domain);
  if (dom) {
    const exactDomSlug = DOMAIN_TO_SLUG.get(dom);
    if (exactDomSlug) {
      return ctx.vendorBySlug.get(exactDomSlug) ?? null;
    }
    const parts = dom.split(".");
    for (let i = 1; i < parts.length - 1; i += 1) {
      const candidate = parts.slice(i).join(".");
      const parentSlug = DOMAIN_TO_SLUG.get(candidate);
      if (parentSlug) {
        return ctx.vendorBySlug.get(parentSlug) ?? null;
      }
    }
  }

  const rawLower = row.vendor.trim().toLowerCase();
  if (ctx.vendorBySlug.has(rawLower)) {
    return ctx.vendorBySlug.get(rawLower)!;
  }
  const rawAlias = NAME_ALIAS_TO_SLUG.get(rawLower);
  if (rawAlias) {
    return ctx.vendorBySlug.get(rawAlias) ?? null;
  }

  const norm = normalizeName(row.vendor);
  const normAlias = NAME_ALIAS_TO_SLUG.get(norm);
  if (normAlias) {
    return ctx.vendorBySlug.get(normAlias) ?? null;
  }

  if (norm.length >= 4) {
    for (const v of ctx.vendors) {
      if (normalizeName(v.vendor) === norm) {
        return v;
      }
    }
  }
  return null;
}

const GENERIC_NON_VENDOR_WORDS = new Set([
  "cloud",
  "platform",
  "security",
  "service",
  "services",
  "enterprise",
  "government",
  "federal",
  "data",
  "analytics",
  "network",
  "storage",
  "server",
  "email",
  "office",
  "suite",
  "portal",
  "management",
  "solution",
  "solutions",
  "global",
  "digital",
  "public",
  "private",
]);

function matchFedrampCatalog(
  row: GrcCsvInputRow,
  fedrampProducts: FedrampProduct[]
): FedrampProduct[] {
  const norm = normalizeName(row.vendor);
  if (!norm || norm.length < 4 || GENERIC_NON_VENDOR_WORDS.has(norm)) return [];

  const exactCsp = fedrampProducts.filter((p) => normalizeName(p.csp) === norm);
  if (exactCsp.length > 0) return exactCsp;

  const exactCso = fedrampProducts.filter((p) => normalizeName(p.cso) === norm);
  if (exactCso.length > 0) return exactCso;

  if (norm.length < 5) return [];
  const wordRe = new RegExp(`(^|\\s)${norm.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(\\s|$)`);
  const partial = fedrampProducts.filter(
    (p) => wordRe.test(normalizeName(p.csp)) || wordRe.test(normalizeName(p.cso))
  );
  return partial.slice(0, 5);
}

function evaluateCuratedVendor(
  row: GrcCsvInputRow,
  v: SaasVendor,
  ctx: GrcImportContext
): GrcAuditedVendorRow {
  const traps: ComplianceTrapFlag[] = [];
  const fedStatusLower = v.fedramp_status.toLowerCase();
  const isExplicitlyNotAuthorized = /\bnot\s+authorized\b|\bnone\b/i.test(fedStatusLower);
  const isAuthorized = !isExplicitlyNotAuthorized && /\bauthorized\b/i.test(fedStatusLower);
  const isPartnerOr20x = /partner-hosted|20x/i.test(fedStatusLower);

  if (isExplicitlyNotAuthorized) {
    traps.push({
      code: "NO_FEDRAMP_AUTHORIZATION",
      severity: "HIGH",
      detail: `No active FedRAMP authorization (${v.fedramp_status}).`,
    });
  } else if (!isAuthorized && (fedStatusLower.includes("ready") || fedStatusLower.includes("in process"))) {
    traps.push({
      code: "FEDRAMP_NOT_AUTHORIZED",
      severity: "HIGH",
      detail: `Status is "${v.fedramp_status}" — NOT FedRAMP Authorized. Auditors reject Ready / In Process as an active authorization.`,
    });
  } else if (!isAuthorized && isPartnerOr20x) {
    traps.push({
      code: "FEDRAMP_NOT_AUTHORIZED",
      severity: "MEDIUM",
      detail: `Status is "${v.fedramp_status}" — verify direct FedRAMP Marketplace package or partner boundary inheritance.`,
    });
  } else if (!isAuthorized) {
    traps.push({
      code: "NO_FEDRAMP_AUTHORIZATION",
      severity: "HIGH",
      detail: `No active FedRAMP authorization (${v.fedramp_status}).`,
    });
  }

  if (v.fips_140_3_status === "unverified") {
    traps.push({
      code: "FIPS_140_3_UNVERIFIED",
      severity: "MEDIUM",
      detail: v.fips_140_2_sunset_note,
    });
  } else if (
    v.fips_140_3_status === "fips_mode_unvalidated" ||
    v.fips_140_3_status === "none" ||
    (v.fips_140_2_sunset_risk && v.fips_140_3_status !== "validated")
  ) {
    traps.push({
      code: "FIPS_140_2_SUNSET_RISK",
      severity: "HIGH",
      detail: v.fips_140_2_sunset_note,
    });
  }

  if (v.fedramp_govcloud_required || v.fips_140_3_status === "govcloud_only") {
    traps.push({
      code: "GOVCLOUD_BOUNDARY_REQUIRED",
      severity: "MEDIUM",
      detail: "GovCloud / Dedicated federal SKU required — confirm commercial tenant is NOT in scope for federal/FIPS boundary.",
    });
  }

  if (!v.hipaa_baa_available) {
    traps.push({
      code: "HIPAA_BAA_TIER_GATE",
      severity: "MEDIUM",
      detail: `HIPAA BAA not offered (${v.hipaa_baa_min_tier}).`,
    });
  } else if (/\b(enterprise|business critical|add-on|custom)\b/i.test(v.hipaa_baa_min_tier)) {
    traps.push({
      code: "HIPAA_BAA_TIER_GATE",
      severity: "INFO",
      detail: `HIPAA BAA gated to ${v.hipaa_baa_min_tier} — confirm signed BAA covers all in-scope features.`,
    });
  }

  const fedrampUrls = v.fedramp_marketplace_ids.map(
    (id) => ctx.fedrampById.get(id)?.marketplace_url || `https://marketplace.fedramp.gov/products/${encodeURIComponent(id)}`
  );

  const boundaryCaveat = v.fedramp_govcloud_required
    ? `GovCloud / Dedicated SKU only — confirm tenant boundary (${v.fedramp_impact}).`
    : v.fips_140_3_status === "validated"
      ? `Confirm FIPS endpoints/drivers explicitly enabled; verify ${v.fedramp_impact} boundary.`
      : `Commercial SaaS boundary; ${v.fedramp_status} (${v.fedramp_impact}).`;

  const hasHigh = traps.some((t) => t.severity === "HIGH");
  const hasMedium = traps.some((t) => t.severity === "MEDIUM");
  const verdict: GrcAuditedVendorRow["audit_verdict"] = hasHigh
    ? "FAIL_GAPS"
    : hasMedium
      ? "CONDITIONAL_TRAPS"
      : "PASS";

  return {
    row_number: row.row_number,
    input_vendor: row.vendor,
    input_domain: row.domain,
    input_category: row.category,
    match_tier: "curated_saas",
    matched_name: v.vendor,
    matched_slug: v.slug,
    fedramp_status: v.fedramp_status,
    fedramp_impact: v.fedramp_impact,
    fedramp_marketplace_ids: v.fedramp_marketplace_ids,
    fedramp_marketplace_urls: fedrampUrls,
    fips_140_3_status: v.fips_140_3_status,
    fips_140_2_sunset_risk: v.fips_140_2_sunset_risk,
    fips_140_2_sunset_note: v.fips_140_2_sunset_note,
    govramp_status: v.govramp_status,
    hipaa_baa_available: v.hipaa_baa_available,
    hipaa_baa_min_tier: v.hipaa_baa_min_tier,
    boundary_caveat: boundaryCaveat,
    trap_flags: traps,
    primary_source_urls: Array.from(new Set([...fedrampUrls, ...v.source_urls])),
    audit_verdict: verdict,
    verified_at: v.verified_at,
  };
}

function evaluateFedrampCatalogVendor(
  row: GrcCsvInputRow,
  matches: FedrampProduct[],
  verifiedAt: string
): GrcAuditedVendorRow {
  const authorized = matches.filter((m) => m.status === "FedRAMP Authorized");
  const primary = authorized[0] ?? matches[0]!;
  const traps: ComplianceTrapFlag[] = [];

  if (authorized.length === 0) {
    traps.push({
      code: "FEDRAMP_NOT_AUTHORIZED",
      severity: "HIGH",
      detail: `FedRAMP Marketplace lists "${primary.status}" (${primary.id}) — NOT FedRAMP Authorized.`,
    });
  }

  if (/gov|federal|community/i.test(`${primary.cso} ${primary.deployment_model}`)) {
    traps.push({
      code: "GOVCLOUD_BOUNDARY_REQUIRED",
      severity: "MEDIUM",
      detail: `Authorization applies to "${primary.cso}" (${primary.deployment_model}) — confirm tenant boundary matches authorized CSO.`,
    });
  }

  traps.push({
    code: "FIPS_140_3_MANUAL_CHECK",
    severity: "INFO",
    detail: "Matched in official FedRAMP Marketplace catalog; confirm vendor's active NIST CMVP FIPS 140-3 certificate # directly.",
  });

  const hasHigh = traps.some((t) => t.severity === "HIGH");
  const hasMedium = traps.some((t) => t.severity === "MEDIUM");

  return {
    row_number: row.row_number,
    input_vendor: row.vendor,
    input_domain: row.domain,
    input_category: row.category,
    match_tier: "fedramp_marketplace",
    matched_name: `${primary.csp} — ${primary.cso}`,
    matched_slug: primary.slug,
    fedramp_status: primary.status,
    fedramp_impact: primary.impact_level,
    fedramp_marketplace_ids: matches.map((m) => m.id),
    fedramp_marketplace_urls: matches.map((m) => m.marketplace_url),
    fips_140_3_status: "unverified_in_curated_set",
    fips_140_2_sunset_risk: null,
    fips_140_2_sunset_note: "Verify active NIST CMVP FIPS 140-3 certificate directly in vendor SSP / trust portal.",
    govramp_status: "Not Checked (FedRAMP Catalog Match)",
    hipaa_baa_available: null,
    hipaa_baa_min_tier: "Confirm directly with vendor",
    boundary_caveat: `Confirm tenant resides inside authorized CSO "${primary.cso}" (${primary.deployment_model}).`,
    trap_flags: traps,
    primary_source_urls: matches.map((m) => m.marketplace_url),
    audit_verdict: hasHigh ? "FAIL_GAPS" : hasMedium ? "CONDITIONAL_TRAPS" : "PASS",
    verified_at: verifiedAt,
  };
}

export async function runGrcCsvAudit(
  csvText: string,
  framework: string,
  ctx: GrcImportContext
): Promise<GrcAuditReport> {
  const { rows, truncated } = parseVantaDrataCsv(csvText);
  const results: GrcAuditedVendorRow[] = [];

  for (const row of rows) {
    const curated = matchCuratedVendor(row, ctx);
    if (curated) {
      results.push(evaluateCuratedVendor(row, curated, ctx));
      continue;
    }
    const fedrampMatches = matchFedrampCatalog(row, ctx.fedrampProducts);
    if (fedrampMatches.length > 0) {
      results.push(evaluateFedrampCatalogVendor(row, fedrampMatches, ctx.verifiedAt));
      continue;
    }
    results.push({
      row_number: row.row_number,
      input_vendor: row.vendor,
      input_domain: row.domain,
      input_category: row.category,
      match_tier: "unmatched",
      matched_name: null,
      matched_slug: null,
      fedramp_status: "Not Found in FedRAMP Marketplace",
      fedramp_impact: "None",
      fedramp_marketplace_ids: [],
      fedramp_marketplace_urls: [],
      fips_140_3_status: "unverified",
      fips_140_2_sunset_risk: null,
      fips_140_2_sunset_note: "No record in SpecVerify curated index or FedRAMP Marketplace — manual verification required.",
      govramp_status: "Unverified",
      hipaa_baa_available: null,
      hipaa_baa_min_tier: "Unverified",
      boundary_caveat: "Not found in FedRAMP Marketplace or curated FIPS 140-3 index; obtain vendor SOC 2 / CMVP evidence directly.",
      trap_flags: [
        {
          code: "UNVERIFIED_NOT_IN_INDEX",
          severity: "MEDIUM",
          detail: "No FedRAMP Marketplace package or curated FIPS 140-3 record found — manual vendor trust-center verification required.",
        },
      ],
      primary_source_urls: ["https://marketplace.fedramp.gov/products"],
      audit_verdict: "UNVERIFIED",
      verified_at: ctx.verifiedAt,
    });
  }

  const diffHistory = buildDiffHistorySummary(ctx.origin);
  const datasetSha = await getCachedDatasetSha256("fips-saas-v1", ctx.vendors);
  const allSources = Array.from(new Set(results.flatMap((r) => r.primary_source_urls))).slice(0, 15);

  const summary = {
    curated_matched: results.filter((r) => r.match_tier === "curated_saas").length,
    fedramp_catalog_matched: results.filter((r) => r.match_tier === "fedramp_marketplace").length,
    unmatched: results.filter((r) => r.match_tier === "unmatched").length,
    pass_count: results.filter((r) => r.audit_verdict === "PASS").length,
    conditional_traps_count: results.filter((r) => r.audit_verdict === "CONDITIONAL_TRAPS").length,
    fail_gaps_count: results.filter((r) => r.audit_verdict === "FAIL_GAPS").length,
    high_severity_traps_total: results.reduce(
      (acc, r) => acc + r.trap_flags.filter((f) => f.severity === "HIGH").length,
      0
    ),
    fips_140_2_sunset_flagged: results.filter((r) =>
      r.trap_flags.some((f) => f.code === "FIPS_140_2_SUNSET_RISK")
    ).length,
    govcloud_boundary_flagged: results.filter((r) =>
      r.trap_flags.some((f) => f.code === "GOVCLOUD_BOUNDARY_REQUIRED")
    ).length,
    fedramp_not_authorized_flagged: results.filter((r) =>
      r.trap_flags.some((f) => f.code === "FEDRAMP_NOT_AUTHORIZED" || f.code === "NO_FEDRAMP_AUTHORIZATION")
    ).length,
  };

  const { attestation } = await createAttestation({
    domain: "fips.specverify.dev",
    endpoint: "/api/v1/grc-import",
    verifiedAt: ctx.verifiedAt,
    datasetSha256: datasetSha,
    queryInput: {
      framework,
      row_count: results.length,
      matched_slugs: results.map((r) => r.matched_slug || "unmatched"),
    },
    verdictData: results.map((r) => ({
      vendor: r.matched_slug || r.input_vendor,
      verdict: r.audit_verdict,
      traps: r.trap_flags.map((t) => t.code),
      fedramp_ids: r.fedramp_marketplace_ids,
    })),
    querySummary: `GRC Vendor CSV Audit (${framework}): ${results.length} vendors`,
    verdictSummary: `${summary.pass_count} PASS, ${summary.conditional_traps_count} CONDITIONAL, ${summary.fail_gaps_count} FAIL/GAPS, ${summary.unmatched} UNVERIFIED (${summary.high_severity_traps_total} high-severity traps)`,
    primarySourceUrls: allSources,
    env: ctx.env,
  });

  return {
    generated_at_utc: attestation.issued_at,
    dataset_verified_at: ctx.verifiedAt,
    framework,
    total_rows: results.length,
    truncated,
    summary,
    diff_history: diffHistory,
    attestation,
    results,
  };
}

function escapeCsvCell(value: string): string {
  let safe = value;
  // Defuse spreadsheet formula injection (CSV injection)
  if (/^[=+\-@\t\r]/.test(safe)) {
    safe = `'${safe}`;
  }
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function renderEnrichedGrcCsv(report: GrcAuditReport): string {
  const headers = [
    "Vendor",
    "Domain",
    "Category",
    "SpecVerify Match Tier",
    "Audit Verdict",
    "FedRAMP Status",
    "FedRAMP Impact",
    "FedRAMP Marketplace IDs",
    "FIPS 140-3 Status",
    "FIPS 140-2 Sunset Risk",
    "HIPAA BAA Available",
    "HIPAA BAA Min Tier",
    "Compliance Trap Flags",
    "Boundary Caveat",
    "Primary Source URL",
    "Diff Monitoring Summary",
    "Attestation SHA-256",
    "Attestation Verify URL",
    "Verified UTC",
  ];

  const lines: string[] = [headers.map(escapeCsvCell).join(",")];
  for (const r of report.results) {
    const trapCodes = r.trap_flags.map((t) => `${t.code} (${t.severity})`).join("; ");
    const row = [
      r.input_vendor,
      r.input_domain,
      r.input_category,
      r.match_tier,
      r.audit_verdict,
      r.fedramp_status,
      r.fedramp_impact,
      r.fedramp_marketplace_ids.join("; "),
      r.fips_140_3_status,
      r.fips_140_2_sunset_risk === null ? "unverified" : r.fips_140_2_sunset_risk ? "YES" : "NO",
      r.hipaa_baa_available === null ? "unverified" : r.hipaa_baa_available ? "YES" : "NO",
      r.hipaa_baa_min_tier,
      trapCodes || "NONE",
      r.boundary_caveat,
      r.primary_source_urls[0] || "",
      report.diff_history.summary_statement,
      report.attestation.verdict_sha256,
      report.attestation.verify_url,
      report.generated_at_utc,
    ];
    lines.push(row.map(escapeCsvCell).join(","));
  }
  return `${lines.join("\n")}\n`;
}

const GRC_CSS = `
:root{--bg:#f8fafc;--surface:#ffffff;--ink:#0f172a;--muted:#475569;--line:#cbd5e1;--accent:#0369a1;--ok:#065f46;--ok-bg:#d1fae5;--warn:#92400e;--warn-bg:#fef3c7;--bad:#991b1b;--bad-bg:#fee2e2}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--ink);font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.5;font-size:14.5px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header.site{background:#0f172a;color:#f8fafc;border-bottom:1px solid #1e293b}
header.site .wrap{max-width:1120px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;gap:14px;padding:14px 20px;flex-wrap:wrap}
.brand{color:#fff;font-weight:700;font-size:16px}
.brand small{display:block;font-size:11.5px;font-weight:500;color:#94a3b8}
nav.primary{display:flex;gap:16px;flex-wrap:wrap;font-size:13.5px}
nav.primary a{color:#cbd5e1;font-weight:500}nav.primary a:hover,nav.primary a.active{color:#38bdf8;text-decoration:none}
main{max-width:1120px;margin:0 auto;padding:24px 20px 56px}
h1{font-size:clamp(24px,3vw,32px);line-height:1.18;margin:0 0 10px;letter-spacing:-0.02em}
h2{font-size:19px;margin:24px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:16px 0}
.atomic{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:10px;padding:14px 18px;margin:14px 0}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:10px;margin:16px 0}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.stat .num{font-size:22px;font-weight:700;line-height:1.15}
.stat .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-top:4px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap;margin:1px 2px 1px 0}
.b-ok{background:var(--ok-bg);color:var(--ok)}
.b-warn{background:var(--warn-bg);color:var(--warn)}
.b-bad{background:var(--bad-bg);color:var(--bad)}
.b-muted{background:#e2e8f0;color:#334155}
.tbl-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--surface);margin:14px 0}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f1f5f9;font-size:11.5px;text-transform:uppercase;letter-spacing:.03em;color:#334155}
tr:last-child td{border-bottom:none}
label{display:block;font-size:12.5px;font-weight:600;color:#334155;margin-bottom:5px}
textarea,select,input[type=file]{width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:6px;font:inherit;background:#fff}
textarea{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;line-height:1.45}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:12px 0}
.btn-row{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;align-items:center}
.btn{display:inline-block;padding:9px 15px;border-radius:7px;font-weight:600;font-size:13.5px;background:#0369a1;color:#fff;border:1px solid #0369a1;cursor:pointer}
.btn:hover{text-decoration:none;background:#075985}
.btn-ghost{background:#fff;color:#0f172a;border-color:#cbd5e1}
.btn-ghost:hover{background:#f1f5f9}
.receipt{background:#f8fafc;border:1px solid #94a3b8;border-left:4px solid #0369a1;border-radius:8px;padding:14px 16px;margin:16px 0;font-size:12.5px;page-break-inside:avoid}
.receipt code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;word-break:break-all}
.disclaimer{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:12px 16px;margin:18px 0 0;font-size:12px;color:#78350f}
@media print{
  header.site,.no-print{display:none!important}
  body{background:#fff}
  main{max-width:none;padding:0}
  .card,.tbl-wrap{border-color:#94a3b8}
}
`;

function renderGrcShell(opts: {
  title: string;
  description: string;
  canonicalUrl: string;
  body: string;
  robots?: string;
}): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(opts.title)}</title>
<meta name="description" content="${escapeHtml(opts.description)}">
${opts.robots ? `<meta name="robots" content="${escapeHtml(opts.robots)}">` : ""}
<link rel="canonical" href="${escapeHtml(opts.canonicalUrl)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<style>${GRC_CSS}</style>
</head>
<body>
<header class="site">
  <div class="wrap">
    <a class="brand" href="/">SpecVerify FIPS<small>FedRAMP · FIPS 140-3 · HIPAA BAA Evidence Oracle</small></a>
    <nav class="primary">
      <a href="/vendors">Vendors</a>
      <a href="/fedramp">FedRAMP</a>
      <a href="/solver">Solver</a>
      <a href="/compare">Compare</a>
      <a href="/grc-import" class="active">CSV Audit</a>
      <a href="/about">About</a>
      <a href="/contact">Contact</a>
    </nav>
  </div>
</header>
<main>${opts.body}</main>
</body>
</html>`;
}

function renderGrcReportHtml(report: GrcAuditReport, origin: string): string {
  const verdictBadge = (v: GrcAuditedVendorRow["audit_verdict"]) => {
    if (v === "PASS") return `<span class="badge b-ok">PASS</span>`;
    if (v === "FAIL_GAPS") return `<span class="badge b-bad">FAIL / GAPS</span>`;
    if (v === "CONDITIONAL_TRAPS") return `<span class="badge b-warn">CONDITIONAL</span>`;
    return `<span class="badge b-muted">UNVERIFIED</span>`;
  };

  const rowsHtml = report.results
    .map((r) => {
      const trapsHtml =
        r.trap_flags.length > 0
          ? r.trap_flags
              .map((t) => {
                const cls = t.severity === "HIGH" ? "b-bad" : t.severity === "MEDIUM" ? "b-warn" : "b-muted";
                return `<div style="margin-bottom:4px"><span class="badge ${cls}">${escapeHtml(t.code)}</span> <span style="font-size:12px">${escapeHtml(t.detail)}</span></div>`;
              })
              .join("")
          : `<span class="badge b-ok">No traps flagged</span>`;

      const sourcesHtml = r.primary_source_urls
        .slice(0, 3)
        .map((u, idx) => {
          const idLabel = r.fedramp_marketplace_ids[idx] || `Source ${idx + 1}`;
          return `<a href="${escapeHtml(u)}" rel="noopener noreferrer">${escapeHtml(idLabel)}</a>`;
        })
        .join(" · ");

      return `<tr>
  <td><strong>${escapeHtml(r.input_vendor)}</strong>${r.input_domain ? `<br><small style="color:var(--muted)">${escapeHtml(r.input_domain)}</small>` : ""}${r.input_category ? `<br><small style="color:var(--muted)">${escapeHtml(r.input_category)}</small>` : ""}</td>
  <td>${verdictBadge(r.audit_verdict)}<br><small style="color:var(--muted)">${escapeHtml(r.match_tier)}</small></td>
  <td>${escapeHtml(r.fedramp_status)}<br><small>${escapeHtml(r.fedramp_impact)}</small></td>
  <td><strong>${escapeHtml(r.fips_140_3_status)}</strong>${r.fips_140_2_sunset_risk ? `<br><span class="badge b-bad">140-2 Sunset</span>` : ""}</td>
  <td>${trapsHtml}<div style="font-size:11.5px;color:var(--muted);margin-top:4px"><strong>Boundary:</strong> ${escapeHtml(r.boundary_caveat)}</div></td>
  <td style="font-size:12px">${sourcesHtml}<br><small style="color:var(--muted)">Verified ${escapeHtml(r.verified_at)}</small></td>
</tr>`;
    })
    .join("");

  const matchedCuratedSlugs = Array.from(
    new Set(
      report.results
        .filter((r) => r.match_tier === "curated_saas" && r.matched_slug)
        .map((r) => r.matched_slug!)
    )
  ).slice(0, 10);

  const deepDossierLink =
    matchedCuratedSlugs.length > 0
      ? `<a class="btn" href="/dossier/free?vendors=${encodeURIComponent(matchedCuratedSlugs.join(","))}">Open Full Print-Ready Dossier (${matchedCuratedSlugs.length} Curated Vendors · 1st Free)</a>`
      : "";

  return `
<div class="no-print" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px">
  <div><a class="btn btn-ghost" href="/grc-import">← Audit Another CSV</a> ${deepDossierLink}</div>
  <span style="font-size:12.5px;color:var(--muted)">Print-ready Vanta / Drata VRM Evidence Packet: press <strong>Cmd+P / Ctrl+P → Save as PDF</strong> to upload directly into Vanta.</span>
</div>

<h1>Vanta / Drata Vendor Compliance Evidence Packet</h1>
<p style="color:var(--muted);font-size:13px">
  Target Framework: <strong>${escapeHtml(report.framework)}</strong> ·
  Issued UTC: <strong>${escapeHtml(report.generated_at_utc)}</strong> ·
  Dataset Verified: <strong>${escapeHtml(report.dataset_verified_at)}</strong>
  ${report.truncated ? ` · <strong>Note:</strong> Input capped at ${MAX_CSV_ROWS} rows.` : ""}
</p>

<div class="stats">
  <div class="stat"><div class="num">${report.total_rows}</div><div class="lbl">CSV Vendors Audited</div></div>
  <div class="stat"><div class="num">${report.summary.pass_count}</div><div class="lbl">Clean Pass</div></div>
  <div class="stat"><div class="num">${report.summary.conditional_traps_count}</div><div class="lbl">Conditional / Boundary</div></div>
  <div class="stat"><div class="num">${report.summary.fail_gaps_count}</div><div class="lbl">Fail / High Traps</div></div>
  <div class="stat"><div class="num">${report.summary.fips_140_2_sunset_flagged}</div><div class="lbl">FIPS 140-2 Sunset Risk</div></div>
  <div class="stat"><div class="num">${report.summary.govcloud_boundary_flagged}</div><div class="lbl">GovCloud SKU Traps</div></div>
</div>

<div class="atomic">
  <strong>Deterministic Diff History:</strong> ${escapeHtml(report.diff_history.summary_statement)}
  (<a href="${escapeHtml(report.diff_history.changelog_url)}">Full Ledger</a> · <a href="${escapeHtml(report.diff_history.rss_url)}">RSS Feed</a> · Catalog SHA-256: <code>${escapeHtml(report.diff_history.dataset_sha256.slice(0, 16))}…</code>)
</div>

<h2>1. Vendor-by-Vendor Audit Evidence &amp; Compliance Trap Flags</h2>
<div class="tbl-wrap">
  <table>
    <thead>
      <tr>
        <th>Vendor (Vanta/Drata CSV)</th>
        <th>Verdict</th>
        <th>FedRAMP</th>
        <th>FIPS 140-3</th>
        <th>Automated Trap Flags &amp; Boundary Caveat</th>
        <th>Primary-Source Provenance</th>
      </tr>
    </thead>
    <tbody>${rowsHtml}</tbody>
  </table>
</div>

<h2>2. Auditor-Grade Cryptographic Provenance ("Screenshot Replacement")</h2>
<div class="receipt">
  <p><strong>Exact UTC Timestamp:</strong> <code>${escapeHtml(report.generated_at_utc)}</code> · <strong>Attestation ID:</strong> <code>${escapeHtml(report.attestation.id)}</code> (<code>${escapeHtml(report.attestation.alg)}</code>)</p>
  <p><strong>Payload Verdict SHA-256:</strong> <code>${escapeHtml(report.attestation.verdict_sha256)}</code></p>
  <p><strong>Dataset Snapshot SHA-256:</strong> <code>${escapeHtml(report.attestation.dataset_sha256)}</code></p>
  <p style="margin-bottom:0"><strong>Independent Public Verification:</strong> <a href="${escapeHtml(report.attestation.verify_url)}">${escapeHtml(report.attestation.verify_url)}</a> · <strong>JWKS:</strong> <a href="${escapeHtml(report.attestation.jwks_url)}">${escapeHtml(report.attestation.jwks_url)}</a></p>
</div>

<div class="disclaimer">
  <strong>Non-Reliance &amp; Scope Disclosure:</strong> Automated primary-source verification against public FedRAMP Marketplace (${report.diff_history.monitored_products} products) and NIST CMVP / vendor trust documentation as of ${escapeHtml(report.dataset_verified_at)}. Not legal advice, a FedRAMP 3PAO assessment, or a NIST CMVP lab certification. Confirm tenant SKU boundaries (commercial vs. GovCloud) and signed BAA addenda directly with each vendor. Zero CSV contents are stored on disk or logged. Contact: <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a>.
</div>`;
}

export async function handleFipsGrcImportRequest(
  request: Request,
  url: URL,
  ctx: GrcImportContext
): Promise<Response> {
  const pathname = url.pathname.replace(/\/+$/, "") || "/";
  const isApi = pathname === "/api/v1/grc-import";
  const isMd = pathname === "/grc-import.md" || (!isApi && (request.headers.get("Accept") || "").includes("text/markdown"));

  // GET /grc-import or /grc-import.md
  if (!isApi && (request.method === "GET" || request.method === "HEAD")) {
    const diff = buildDiffHistorySummary(ctx.origin);
    if (isMd) {
      const md = `# Vanta / Drata Vendor CSV Compliance Importer (fips.specverify.dev/grc-import)

Ingest a Vanta or Drata Vendor Export CSV (\`Vendor,Domain,Category\`) with zero reformatting and generate an auditor-grade FedRAMP, FIPS 140-3 (post-Sept 21, 2026 sunset), and HIPAA BAA evidence packet with Ed25519 cryptographic attestation.

## Deterministic Diff History
- ${diff.summary_statement}
- Changelog: ${diff.changelog_url}

## Machine API
\`POST ${ctx.origin}/api/v1/grc-import\`
- Content-Type: \`text/csv\` or \`application/json\` (\`{"csv": "Vendor,Domain,Category\\n..."}\`)
- Append \`?format=csv\` to download an enriched Vanta/Drata CSV with trap flags, boundary caveats, primary-source URLs, and SHA-256 attestation hashes.
`;
      return new Response(md, {
        status: 200,
        headers: securityHeaders(
          "text/markdown; charset=utf-8",
          pathname.endsWith(".md") ? "public, max-age=300, s-maxage=3600" : CACHE_CONTROL_NEGOTIATED
        ),
      });
    }

    const body = `<h1>Bulk Vendor CSV Audit (Vanta, Drata &amp; Spreadsheets)</h1>
<div class="atomic">
  <strong>Auditor-grade vendor verification in one upload:</strong> Whether you export from <strong>Vanta</strong>, <strong>Drata</strong>, Secureframe, Sprinto, or a plain Excel/Sheets vendor inventory (<code>Vendor, Domain, Category</code>), this tool verifies every vendor against the <strong>${diff.monitored_products}-product FedRAMP Marketplace</strong> and post-Sept 21, 2026 <strong>NIST CMVP FIPS 140-3</strong> status — flagging <em>Ready / In Process</em> marketing traps, legacy FIPS 140-2 sunset certs, and GovCloud-only boundaries. Zero reformatting, zero data stored.
</div>

<div class="card">
  <strong>Deterministic Monitoring Status:</strong> ${escapeHtml(diff.summary_statement)}
  (<a href="/changelog">View FedRAMP Diff Ledger</a> · <a href="/rss.xml">RSS</a>)
</div>

<form class="card" method="POST" action="/grc-import" enctype="multipart/form-data">
  <div style="margin-bottom:14px">
    <label for="grc-file">Upload Vanta / Drata Vendor Export (.csv) — optional</label>
    <input id="grc-file" type="file" name="csv_file" accept=".csv,text/csv">
  </div>
  <div style="margin-bottom:14px">
    <label for="grc-csv">Or Paste CSV Directly (pre-loaded with a realistic 8-vendor sample — click Generate to test immediately)</label>
    <textarea id="grc-csv" name="csv" rows="10">${escapeHtml(SAMPLE_VANTA_CSV)}</textarea>
  </div>
  <div class="grid-2">
    <div>
      <label for="grc-fw">Target Compliance Framework</label>
      <select id="grc-fw" name="framework">
        <option value="FedRAMP + FIPS 140-3 + HIPAA">FedRAMP + FIPS 140-3 + HIPAA (All Traps)</option>
        <option value="FedRAMP Moderate / High">FedRAMP Moderate / High</option>
        <option value="FIPS 140-3 (Post-Sept 2026)">FIPS 140-3 (Post-Sept 2026 CMVP)</option>
        <option value="HIPAA BAA">HIPAA BAA Vendor Risk</option>
      </select>
    </div>
    <div>
      <label for="grc-out">Output Format</label>
      <select id="grc-out" name="output">
        <option value="html">Auditor-Grade Evidence Packet (Print / Save as PDF for Vanta VRM)</option>
        <option value="csv">Enriched Vanta / Drata CSV Download (with SHA-256 &amp; Trap Flags)</option>
      </select>
    </div>
  </div>
  <div class="btn-row">
    <button class="btn" type="submit">Generate Auditor-Grade Evidence Packet</button>
    <a class="btn btn-ghost" href="/api/v1/grc-import">API Docs (POST /api/v1/grc-import)</a>
  </div>
</form>

<div class="card">
  <h2 style="margin-top:0">What Every Evidence Packet Includes ("Screenshot Replacement")</h2>
  <ol style="margin:8px 0 0 18px;padding:0">
    <li><strong>Exact UTC Timestamp &amp; Ed25519 Cryptographic Receipt:</strong> Independently verifiable at <code>specverify.dev/verify/…</code> with payload &amp; dataset SHA-256 hashes.</li>
    <li><strong>Clickable Primary-Source Provenance:</strong> Direct FedRAMP Marketplace Package IDs (<code>FR…</code>) and NIST CMVP / vendor trust URLs.</li>
    <li><strong>Automated Compliance Trap Flags:</strong> Flags <code>FEDRAMP_NOT_AUTHORIZED</code> (Ready/In Process), <code>NO_FEDRAMP_AUTHORIZATION</code>, <code>FIPS_140_2_SUNSET_RISK</code>, <code>FIPS_140_3_UNVERIFIED</code>, <code>GOVCLOUD_BOUNDARY_REQUIRED</code>, and <code>HIPAA_BAA_TIER_GATE</code>.</li>
    <li><strong>Deterministic Diff History:</strong> Live monitoring cadence &amp; revocation count pulled from <code>fedramp-changelog.json</code>.</li>
  </ol>
</div>`;

    return new Response(
      renderGrcShell({
        title: "Vanta / Drata Vendor CSV Compliance Importer — SpecVerify FIPS",
        description:
          "Upload or paste a Vanta or Drata Vendor Export CSV to generate an auditor-grade FedRAMP, FIPS 140-3, and HIPAA BAA evidence packet with Ed25519 attestation.",
        canonicalUrl: `${ctx.origin}/grc-import`,
        body,
      }),
      {
        status: 200,
        headers: securityHeaders("text/html; charset=utf-8", CACHE_CONTROL_NEGOTIATED),
      }
    );
  }

  // GET /api/v1/grc-import returns self-documenting schema + usage example
  if (isApi && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(
      JSON.stringify(
        {
          endpoint: `${ctx.origin}/api/v1/grc-import`,
          method: "POST",
          description:
            "Ingest a Vanta or Drata Vendor Export CSV (Vendor, Domain, Category) and return auditor-grade FedRAMP, FIPS 140-3, and HIPAA BAA evidence with trap flags, deterministic diff history, and an Ed25519 attestation receipt.",
          accepted_content_types: ["text/csv", "application/json"],
          query_params: {
            format: "json (default) | csv (downloads enriched Vanta/Drata CSV)",
            framework: "Optional target framework label",
          },
          max_body_bytes: MAX_CSV_BODY_BYTES,
          max_rows: MAX_CSV_ROWS,
          example_json_body: {
            framework: "FedRAMP + FIPS 140-3 + HIPAA",
            csv: "Vendor,Domain,Category\nAWS,aws.amazon.com,Cloud\nDatadog,datadoghq.com,Observability\n",
          },
          web_ui: `${ctx.origin}/grc-import`,
        },
        null,
        2
      ),
      {
        status: 200,
        headers: securityHeaders("application/json; charset=utf-8", "public, max-age=300"),
      }
    );
  }

  if (request.method !== "POST") {
    return new Response(
      JSON.stringify({ error: "Method not allowed. Use POST.", code: "METHOD_NOT_ALLOWED" }),
      { status: 405, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
    );
  }

  let csvText = "";
  let framework = (url.searchParams.get("framework") || "FedRAMP + FIPS 140-3 + HIPAA").trim().slice(0, 80);
  let outputMode = (url.searchParams.get("format") || (isApi ? "json" : "html")).trim().toLowerCase();

  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (ct.includes("multipart/form-data")) {
    const contentLength = Number.parseInt(request.headers.get("Content-Length") || "0", 10);
    if (Number.isFinite(contentLength) && contentLength > MAX_CSV_BODY_BYTES + 16384) {
      return new Response(
        JSON.stringify({ error: "Upload exceeds 256 KB limit.", code: "PAYLOAD_TOO_LARGE" }),
        { status: 413, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
      );
    }
    try {
      const fd = await request.formData();
      const uploaded = fd.get("csv_file") as unknown;
      if (
        uploaded &&
        typeof uploaded === "object" &&
        "size" in uploaded &&
        "text" in uploaded &&
        typeof (uploaded as { size: unknown }).size === "number" &&
        typeof (uploaded as { text: unknown }).text === "function" &&
        (uploaded as { size: number }).size > 0
      ) {
        const fileObj = uploaded as { size: number; text: () => Promise<string> };
        if (fileObj.size > MAX_CSV_BODY_BYTES) {
          return new Response(
            JSON.stringify({ error: "CSV file exceeds 256 KB limit.", code: "PAYLOAD_TOO_LARGE" }),
            { status: 413, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
          );
        }
        csvText = await fileObj.text();
      } else {
        const pasted = fd.get("csv");
        if (typeof pasted === "string") {
          if (new TextEncoder().encode(pasted).byteLength > MAX_CSV_BODY_BYTES) {
            return new Response(
              JSON.stringify({ error: "CSV payload exceeds 256 KB limit.", code: "PAYLOAD_TOO_LARGE" }),
              { status: 413, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
            );
          }
          csvText = pasted;
        }
      }
      const fw = fd.get("framework");
      if (typeof fw === "string" && fw.trim()) framework = fw.trim().slice(0, 80);
      const out = fd.get("output");
      if (typeof out === "string" && out.trim()) outputMode = out.trim().toLowerCase();
    } catch {
      return new Response(
        JSON.stringify({ error: "Malformed multipart form upload.", code: "INVALID_BODY" }),
        { status: 400, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
      );
    }
  } else {
    const raw = await readBoundedText(request, MAX_CSV_BODY_BYTES);
    if (!raw.ok) {
      return new Response(
        JSON.stringify({ error: "CSV payload exceeds 256 KB limit.", code: "PAYLOAD_TOO_LARGE" }),
        { status: 413, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
      );
    }
    if (ct.includes("application/json")) {
      try {
        const parsed = JSON.parse(raw.text) as Record<string, unknown>;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          if (typeof parsed.csv === "string") csvText = parsed.csv;
          if (typeof parsed.framework === "string" && parsed.framework.trim()) {
            framework = parsed.framework.trim().slice(0, 80);
          }
          if (typeof parsed.format === "string" && parsed.format.trim()) {
            outputMode = parsed.format.trim().toLowerCase();
          }
        }
      } catch {
        return new Response(
          JSON.stringify({ error: "Malformed JSON body.", code: "INVALID_BODY" }),
          { status: 400, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
        );
      }
    } else if (ct.includes("application/x-www-form-urlencoded")) {
      const params = new URLSearchParams(raw.text);
      csvText = params.get("csv") || "";
      if (params.get("framework")) framework = (params.get("framework") || "").trim().slice(0, 80);
      if (params.get("output")) outputMode = (params.get("output") || "").trim().toLowerCase();
    } else {
      csvText = raw.text;
    }
  }

  if (!csvText.trim()) {
    return new Response(
      JSON.stringify({
        error: "CSV input is empty. Provide Vanta/Drata CSV rows (Vendor,Domain,Category).",
        code: "EMPTY_CSV",
      }),
      { status: 400, headers: securityHeaders("application/json; charset=utf-8", "no-store") }
    );
  }

  const report = await runGrcCsvAudit(csvText, framework, ctx);

  // Zero-PII observability telemetry (counts and traffic class only; never log raw CSV contents)
  console.log(
    JSON.stringify({
      event: "fips_grc_csv_audit",
      site: "fips.specverify.dev",
      endpoint: isApi ? "/api/v1/grc-import" : "/grc-import",
      output_mode: outputMode,
      row_count: report.total_rows,
      curated_matched: report.summary.curated_matched,
      fedramp_matched: report.summary.fedramp_catalog_matched,
      unmatched: report.summary.unmatched,
      high_traps: report.summary.high_severity_traps_total,
      traffic_class: classifyTraffic(request),
      ts: new Date().toISOString(),
    })
  );

  if (outputMode === "csv") {
    const csvOut = renderEnrichedGrcCsv(report);
    const headers = securityHeaders("text/csv; charset=utf-8", "no-store");
    headers.set("X-Robots-Tag", "noindex, nofollow");
    headers.set(
      "Content-Disposition",
      `attachment; filename="specverify-grc-evidence-${ctx.verifiedAt}.csv"`
    );
    return new Response(csvOut, { status: 200, headers });
  }

  if (isApi || outputMode === "json") {
    const headers = securityHeaders("application/json; charset=utf-8", "no-store");
    headers.set("X-Robots-Tag", "noindex, nofollow");
    return new Response(JSON.stringify(report, null, 2), { status: 200, headers });
  }

  const html = renderGrcShell({
    title: `Vanta / Drata Vendor Compliance Evidence Packet (${report.total_rows} Vendors) — SpecVerify FIPS`,
    description: "Auditor-grade FedRAMP, FIPS 140-3, and HIPAA BAA evidence packet generated from Vanta/Drata CSV.",
    canonicalUrl: `${ctx.origin}/grc-import`,
    body: renderGrcReportHtml(report, ctx.origin),
    robots: "noindex, nofollow",
  });
  const headers = securityHeaders("text/html; charset=utf-8", "no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  return new Response(html, { status: 200, headers });
}

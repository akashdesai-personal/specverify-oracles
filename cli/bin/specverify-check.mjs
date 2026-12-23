#!/usr/bin/env node
/**
 * specverify-check — Zero-dependency shift-left compliance & building-code CLI linter.
 *
 * Queries live SpecVerify primary-source oracles (fips.specverify.dev & codes.specverify.dev),
 * prints terminal or GitHub Markdown PR tables with Ed25519 audit verify_url receipts,
 * and exits non-zero when compliance gates fail.
 */
import fs from "node:fs";
import path from "node:path";

const VERSION = "1.0.0";
const DEFAULT_FIPS_API = "https://fips.specverify.dev";
const DEFAULT_CODES_API = "https://codes.specverify.dev";
const REQUEST_TIMEOUT_MS = 15_000;

// Maps npm package prefixes/names and Terraform provider/resource tokens -> SpecVerify vendor slugs
const VENDOR_DETECTION_RULES = [
  { slug: "aws", npm: [/^@aws-sdk\//, /^aws-sdk$/, /^aws-cdk/, /^@aws-amplify\//], tf: [/\bprovider\s+"aws"/, /\bresource\s+"aws_/, /\bsource\s*=\s*"hashicorp\/aws"/] },
  { slug: "azure", npm: [/^@azure\//, /^azure-/], tf: [/\bprovider\s+"azurerm"/, /\bresource\s+"azurerm_/, /\bsource\s*=\s*"hashicorp\/azurerm"/] },
  { slug: "gcp", npm: [/^@google-cloud\//, /^google-auth-library$/], tf: [/\bprovider\s+"google"/, /\bresource\s+"google_/, /\bsource\s*=\s*"hashicorp\/google"/] },
  { slug: "cloudflare", npm: [/^cloudflare$/, /^wrangler$/, /^@cloudflare\//], tf: [/\bprovider\s+"cloudflare"/, /\bresource\s+"cloudflare_/, /\bsource\s*=\s*"cloudflare\/cloudflare"/] },
  { slug: "snowflake", npm: [/^snowflake-sdk$/], tf: [/\bprovider\s+"snowflake"/, /\bresource\s+"snowflake_/, /\bsource\s*=\s*"Snowflake-Labs\/snowflake"/i] },
  { slug: "databricks", npm: [/^@databricks\//, /^databricks-/], tf: [/\bprovider\s+"databricks"/, /\bresource\s+"databricks_/, /\bsource\s*=\s*"databricks\/databricks"/] },
  { slug: "slack", npm: [/^@slack\//], tf: [/\bprovider\s+"slack"/, /\bresource\s+"slack_/] },
  { slug: "zoom", npm: [/^@zoom\//, /^zoom-us$/], tf: [/\bprovider\s+"zoom"/] },
  { slug: "openai", npm: [/^openai$/, /^@ai-sdk\/openai$/], tf: [/\bprovider\s+"openai"/] },
  { slug: "anthropic", npm: [/^@anthropic-ai\//, /^@ai-sdk\/anthropic$/], tf: [/\bprovider\s+"anthropic"/] },
  { slug: "github", npm: [/^@octokit\//, /^@actions\//], tf: [/\bprovider\s+"github"/, /\bresource\s+"github_/, /\bsource\s*=\s*"integrations\/github"/] },
  { slug: "gitlab", npm: [/^@gitbeaker\//, /^gitlab$/], tf: [/\bprovider\s+"gitlab"/, /\bresource\s+"gitlab_/, /\bsource\s*=\s*"gitlabhq\/gitlab"/] },
  { slug: "atlassian", npm: [/^jira\.js$/, /^jira-client$/, /^@atlassian\//], tf: [/\bprovider\s+"atlassian"/, /\bprovider\s+"jira"/] },
  { slug: "datadog", npm: [/^dd-trace$/, /^@datadog\//, /^datadog-/], tf: [/\bprovider\s+"datadog"/, /\bresource\s+"datadog_/, /\bsource\s*=\s*"DataDog\/datadog"/i] },
  { slug: "okta", npm: [/^@okta\//], tf: [/\bprovider\s+"okta"/, /\bresource\s+"okta_/, /\bsource\s*=\s*"okta\/okta"/] },
  { slug: "salesforce", npm: [/^jsforce$/, /^@salesforce\//], tf: [/\bprovider\s+"salesforce"/] },
  { slug: "mongodb-atlas", npm: [/^mongodb$/, /^mongoose$/], tf: [/\bprovider\s+"mongodbatlas"/, /\bresource\s+"mongodbatlas_/, /\bsource\s*=\s*"mongodb\/mongodbatlas"/] },
  { slug: "supabase", npm: [/^@supabase\//, /^supabase$/], tf: [/\bprovider\s+"supabase"/, /\bresource\s+"supabase_/] },
  { slug: "vercel", npm: [/^vercel$/, /^@vercel\//], tf: [/\bprovider\s+"vercel"/, /\bresource\s+"vercel_/, /\bsource\s*=\s*"vercel\/vercel"/] },
  { slug: "notion", npm: [/^@notionhq\//], tf: [/\bprovider\s+"notion"/] },
  { slug: "figma", npm: [/^figma-api$/, /^@figma\//], tf: [/\bprovider\s+"figma"/] },
  { slug: "linear", npm: [/^@linear\//], tf: [/\bprovider\s+"linear"/] },
  { slug: "hubspot", npm: [/^@hubspot\//], tf: [/\bprovider\s+"hubspot"/] },
  { slug: "twilio", npm: [/^twilio$/, /^@twilio\//], tf: [/\bprovider\s+"twilio"/, /\bresource\s+"twilio_/] },
  { slug: "dropbox", npm: [/^dropbox$/], tf: [/\bprovider\s+"dropbox"/] },
  { slug: "servicenow", npm: [/^servicenow/], tf: [/\bprovider\s+"servicenow"/] },
  { slug: "box", npm: [/^box-node-sdk$/, /^box-typescript-sdk-gen$/], tf: [/\bprovider\s+"box"/] },
];

const VENDOR_ALIASES = {
  amazon: "aws",
  "amazon-web-services": "aws",
  "microsoft-azure": "azure",
  google: "gcp",
  "google-cloud": "gcp",
  mongodb: "mongodb-atlas",
  mongo: "mongodb-atlas",
  jira: "atlassian",
  confluence: "atlassian",
  claude: "anthropic",
  chatgpt: "openai",
};

function printHelp() {
  console.log(`specverify-check v${VERSION} — Shift-Left Compliance & Building Code Linter

Usage:
  specverify-check fips [options]
  specverify-check codes [options]

FIPS / FedRAMP / HIPAA Linter Options:
  --vendors <csv>           Comma-separated vendor slugs (e.g. aws,datadog,figma)
  --file <path>             Read vendor list from YAML, JSON, or newline-delimited file
  --scan [dir]              Auto-scan package.json & *.tf Terraform files for known vendors
  --require-fips [mode]     Require NIST FIPS 140-3 (default: validated; or strict|govcloud_ok|no_sunset_risk)
  --require-hipaa           Require HIPAA BAA availability
  --require-fedramp [lvl]   Require FedRAMP (default: required; or high|moderate|low|li-saas|20x)
  --require-govramp         Require GovRAMP (formerly StateRAMP) authorization
  --no-govcloud             Disallow vendors requiring isolated GovCloud-only boundaries
  --format <fmt>            Output format: table (default) | markdown | json
  --api-base <url>          Override FIPS API base URL (default: ${DEFAULT_FIPS_API})

Building Codes / Address Linter Options:
  --address <street>        US street address to resolve via Census + FEMA BCAT + curated AHJs
  --city <slug>             Fallback curated city slug (e.g. miami-dade, san-francisco, chicago)
  --state <abbr>            Fallback 2-letter US state code (e.g. FL, CA, TX)
  --project <type>          residential_solar | commercial_ti | adu | ev_charger | heat_pump
  --require-solarapp        Exit 1 if jurisdiction has not adopted NREL SolarAPP+
  --format <fmt>            Output format: table (default) | markdown | json
  --api-base <url>          Override Codes API base URL (default: ${DEFAULT_CODES_API})

Examples:
  specverify-check fips --vendors aws,datadog,figma --require-fips --require-hipaa
  specverify-check fips --scan . --require-fedramp moderate --format markdown
  specverify-check codes --address "111 NW 1st St, Miami, FL 33128" --project residential_solar
`);
}

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("-")) {
      positionals.push(arg);
      continue;
    }
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      flags.version = true;
      continue;
    }
    const eqIdx = arg.indexOf("=");
    if (eqIdx > 0) {
      const key = arg.slice(2, eqIdx);
      flags[key] = arg.slice(eqIdx + 1);
      continue;
    }
    const key = arg.replace(/^--?/, "");
    const next = argv[i + 1];
    const booleanOnly = new Set([
      "require-hipaa",
      "require-govramp",
      "no-govcloud",
      "require-solarapp",
      "help",
      "version",
    ]);
    if (booleanOnly.has(key) || !next || next.startsWith("-")) {
      flags[key] = true;
    } else {
      flags[key] = next;
      i++;
    }
  }
  return { command: positionals[0] || "", positionals: positionals.slice(1), flags };
}

function normalizeVendorSlug(raw) {
  const clean = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^['"]|['"]$/g, "")
    .replace(/\s+/g, "-");
  return VENDOR_ALIASES[clean] || clean;
}

function parseVendorFile(filePath) {
  const abs = path.resolve(filePath);
  const raw = fs.readFileSync(abs, "utf8").trim();
  if (!raw) return [];

  // Try JSON first
  if (raw.startsWith("[") || raw.startsWith("{")) {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.map(normalizeVendorSlug).filter(Boolean);
    if (parsed && Array.isArray(parsed.vendors)) {
      return parsed.vendors.map(normalizeVendorSlug).filter(Boolean);
    }
  }

  // Lightweight zero-dep YAML / line list parser
  const vendors = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line || line === "vendors:" || line === "---") continue;
    const inlineList = line.match(/^vendors\s*:\s*\[([^\]]+)\]/i);
    if (inlineList) {
      for (const item of inlineList[1].split(",")) {
        const s = normalizeVendorSlug(item);
        if (s) vendors.push(s);
      }
      continue;
    }
    const dashItem = line.match(/^-\s+(.+)$/);
    if (dashItem) {
      const s = normalizeVendorSlug(dashItem[1]);
      if (s) vendors.push(s);
      continue;
    }
    if (!line.includes(":")) {
      const s = normalizeVendorSlug(line);
      if (s) vendors.push(s);
    }
  }
  return Array.from(new Set(vendors));
}

function collectTerraformFiles(dir, depth = 0, out = []) {
  if (depth > 4 || out.length >= 100) return out;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === ".terraform") {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectTerraformFiles(full, depth + 1, out);
    } else if (entry.isFile() && entry.name.endsWith(".tf")) {
      out.push(full);
    }
  }
  return out;
}

function scanDirectoryForVendors(targetDir) {
  const absDir = path.resolve(targetDir || ".");
  const found = new Map(); // slug -> Set<source>

  const pkgPath = path.join(absDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
      const depNames = [
        ...Object.keys(pkg.dependencies || {}),
        ...Object.keys(pkg.devDependencies || {}),
        ...Object.keys(pkg.peerDependencies || {}),
      ];
      for (const dep of depNames) {
        for (const rule of VENDOR_DETECTION_RULES) {
          if (rule.npm.some((re) => re.test(dep))) {
            if (!found.has(rule.slug)) found.set(rule.slug, new Set());
            found.get(rule.slug).add(`package.json:${dep}`);
          }
        }
      }
    } catch {
      // Ignore unreadable package.json
    }
  }

  const tfFiles = collectTerraformFiles(absDir);
  for (const tfFile of tfFiles) {
    try {
      const content = fs.readFileSync(tfFile, "utf8");
      const rel = path.relative(absDir, tfFile);
      for (const rule of VENDOR_DETECTION_RULES) {
        if (rule.tf.some((re) => re.test(content))) {
          if (!found.has(rule.slug)) found.set(rule.slug, new Set());
          found.get(rule.slug).add(rel);
        }
      }
    } catch {
      // Ignore unreadable .tf file
    }
  }

  return Array.from(found.entries()).map(([slug, sources]) => ({
    slug,
    detected_from: Array.from(sources).slice(0, 3),
  }));
}

function pad(str, len) {
  const s = String(str ?? "");
  return s.length >= len ? s.slice(0, len) : s + " ".repeat(len - s.length);
}

function renderAsciiTable(headers, rows) {
  const widths = headers.map((h, idx) =>
    Math.min(
      52,
      Math.max(h.length, ...rows.map((r) => String(r[idx] ?? "").length))
    )
  );
  const sep = widths.map((w) => "-".repeat(w)).join("-+-");
  const lines = [
    headers.map((h, i) => pad(h, widths[i])).join(" | "),
    sep,
    ...rows.map((r) => r.map((c, i) => pad(c, widths[i])).join(" | ")),
  ];
  return lines.join("\n");
}

function escapeMdCell(val) {
  return String(val ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

function renderMarkdownTable(headers, rows) {
  const lines = [
    `| ${headers.map(escapeMdCell).join(" | ")} |`,
    `| ${headers.map(() => "---").join(" | ")} |`,
    ...rows.map((r) => `| ${r.map(escapeMdCell).join(" | ")} |`),
  ];
  return lines.join("\n");
}

async function fetchJson(url) {
  const res = await fetch(url, {
    headers: {
      Accept: "application/json",
      "User-Agent": `specverify-check/${VERSION} (+https://specverify.dev)`,
    },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(`HTTP ${res.status} non-JSON response from ${url}: ${text.slice(0, 200)}`);
  }
  return { status: res.status, ok: res.ok, data };
}

async function runFipsCommand(flags) {
  const apiBase = String(flags["api-base"] || DEFAULT_FIPS_API).replace(/\/+$/, "");
  const format = String(flags.format || "table").toLowerCase();
  const detectedMap = new Map();
  let requestedSlugs = [];

  if (typeof flags.vendors === "string") {
    requestedSlugs.push(...flags.vendors.split(",").map(normalizeVendorSlug).filter(Boolean));
  }
  if (typeof flags.file === "string") {
    requestedSlugs.push(...parseVendorFile(flags.file));
  }
  if (flags.scan) {
    const scanDir = typeof flags.scan === "string" ? flags.scan : ".";
    const scanned = scanDirectoryForVendors(scanDir);
    for (const item of scanned) {
      requestedSlugs.push(item.slug);
      detectedMap.set(item.slug, item.detected_from);
    }
  }
  if (requestedSlugs.length === 0) {
    // Auto-scan current directory when no explicit source was given
    const scanned = scanDirectoryForVendors(".");
    for (const item of scanned) {
      requestedSlugs.push(item.slug);
      detectedMap.set(item.slug, item.detected_from);
    }
  }

  requestedSlugs = Array.from(new Set(requestedSlugs));
  if (requestedSlugs.length === 0) {
    console.error(
      "No vendors specified and none detected in package.json or *.tf files.\nPass --vendors aws,datadog,figma, --file vendors.yml, or --scan <dir>."
    );
    return 2;
  }

  const params = new URLSearchParams();
  if (flags["require-fips"]) {
    params.set("fips", typeof flags["require-fips"] === "string" ? flags["require-fips"] : "validated");
  }
  if (flags.fips && !params.has("fips")) {
    params.set("fips", String(flags.fips));
  }
  if (flags["require-hipaa"]) {
    params.set("hipaa", "required");
  }
  if (flags["require-fedramp"]) {
    params.set(
      "fedramp",
      typeof flags["require-fedramp"] === "string" ? flags["require-fedramp"] : "required"
    );
  }
  if (flags["require-govramp"]) {
    params.set("govramp", "required");
  }
  if (flags["no-govcloud"]) {
    params.set("govcloud_ok", "false");
  }

  const solveUrl = `${apiBase}/api/v1/solve${params.toString() ? `?${params.toString()}` : ""}`;
  const { ok, status, data } = await fetchJson(solveUrl);
  if (!ok) {
    console.error(`SpecVerify FIPS API error (HTTP ${status}): ${data?.error || JSON.stringify(data)}`);
    return 2;
  }

  // Also fetch full vendor metadata for disqualified vendors so we can display their compliance traps
  const matchBySlug = new Map((data.matches || []).map((v) => [v.slug, v]));
  const disqBySlug = new Map((data.disqualified_with_reason || []).map((d) => [d.slug, d]));

  const needsFullLookup = requestedSlugs.some((s) => disqBySlug.has(s));
  let allVendorsBySlug = new Map(matchBySlug);
  if (needsFullLookup) {
    const qRes = await fetchJson(`${apiBase}/api/v1/query`).catch(() => null);
    if (qRes?.ok && Array.isArray(qRes.data?.results)) {
      allVendorsBySlug = new Map(qRes.data.results.map((v) => [v.slug, v]));
    }
  }

  const results = requestedSlugs.map((slug) => {
    const matched = matchBySlug.get(slug);
    const disq = disqBySlug.get(slug);
    const full = allVendorsBySlug.get(slug);
    const detected = detectedMap.get(slug);

    if (matched) {
      return {
        slug,
        vendor: matched.vendor,
        status: "PASS",
        fedramp: `${matched.fedramp_status} (${matched.fedramp_impact})`,
        fips: matched.fips_140_3_status,
        hipaa: matched.hipaa_baa_available ? matched.hipaa_baa_min_tier : "No BAA",
        reasons: [],
        trap: (matched.compliance_traps || [])[0] || "",
        detected_from: detected || [],
      };
    }
    if (disq) {
      return {
        slug,
        vendor: disq.vendor || full?.vendor || slug,
        status: "FAIL",
        fedramp: full ? `${full.fedramp_status} (${full.fedramp_impact})` : "—",
        fips: full?.fips_140_3_status || "—",
        hipaa: full ? (full.hipaa_baa_available ? full.hipaa_baa_min_tier : "No BAA") : "—",
        reasons: disq.reasons || ["Disqualified by compliance gates"],
        trap: (full?.compliance_traps || [])[0] || "",
        detected_from: detected || [],
      };
    }
    return {
      slug,
      vendor: slug,
      status: "UNKNOWN",
      fedramp: "—",
      fips: "—",
      hipaa: "—",
      reasons: [`Vendor slug '${slug}' is not in the verified SpecVerify SaaS index`],
      trap: "",
      detected_from: detected || [],
    };
  });

  const failed = results.filter((r) => r.status !== "PASS");
  const passedCount = results.length - failed.length;
  const verifyUrl = data.attestation?.verify_url || "";
  const attestationAlg = data.attestation?.alg || "unverified";

  if (format === "json") {
    console.log(
      JSON.stringify(
        {
          passed: failed.length === 0,
          passed_count: passedCount,
          failed_count: failed.length,
          gates: Object.fromEntries(params.entries()),
          verified_at: data.verified_at,
          attestation: data.attestation || null,
          results,
        },
        null,
        2
      )
    );
    return failed.length > 0 ? 1 : 0;
  }

  const headers = ["Vendor", "Status", "FIPS 140-3", "HIPAA BAA", "Gate Result / Top Compliance Trap"];
  const rows = results.map((r) => [
    r.vendor,
    r.status === "PASS" ? (format === "markdown" ? "✅ PASS" : "PASS") : format === "markdown" ? "❌ FAIL" : r.status,
    r.fips,
    r.hipaa,
    r.status === "PASS"
      ? r.trap
        ? `OK · Watch: ${r.trap}`
        : "Meets all gates"
      : `${r.reasons.join("; ")}${r.trap ? ` · Trap: ${r.trap}` : ""}`,
  ]);

  if (format === "markdown") {
    console.log(`### SpecVerify Compliance Gate (${passedCount}/${results.length} Passed)\n`);
    console.log(renderMarkdownTable(headers, rows));
    console.log("");
    if (verifyUrl) {
      console.log(`- **Cryptographic Attestation (${attestationAlg}):** [Verify Audit Receipt](${verifyUrl})`);
    }
    console.log(`- **Dataset Verified At:** \`${data.verified_at}\``);
  } else {
    console.log(`SpecVerify FIPS Compliance Check — ${passedCount}/${results.length} PASSED (verified ${data.verified_at})`);
    if (params.toString()) {
      console.log(`Active gates: ${params.toString()}`);
    }
    console.log("");
    console.log(renderAsciiTable(headers, rows));
    console.log("");
    if (verifyUrl) {
      console.log(`Audit Receipt (${attestationAlg}): ${verifyUrl}`);
    }
  }

  return failed.length > 0 ? 1 : 0;
}

async function runCodesCommand(flags) {
  const apiBase = String(flags["api-base"] || DEFAULT_CODES_API).replace(/\/+$/, "");
  const format = String(flags.format || "table").toLowerCase();
  const project = typeof flags.project === "string" ? flags.project : "";

  let endpointUrl = "";
  let isAddressMode = false;

  if (typeof flags.address === "string" && flags.address.trim()) {
    isAddressMode = true;
    const params = new URLSearchParams({ q: flags.address.trim() });
    if (project) params.set("project", project);
    endpointUrl = `${apiBase}/api/v1/address?${params.toString()}`;
  } else if (typeof flags.city === "string" || typeof flags.state === "string") {
    const params = new URLSearchParams();
    if (typeof flags.city === "string") params.set("city", flags.city);
    if (typeof flags.state === "string") params.set("state", flags.state);
    if (project) params.set("project_type", project);
    endpointUrl = `${apiBase}/api/v1/solve?${params.toString()}`;
  } else {
    console.error('Provide --address "111 NW 1st St, Miami, FL 33128" (or --city / --state).');
    return 2;
  }

  const { ok, status, data } = await fetchJson(endpointUrl);
  if (!ok) {
    console.error(`SpecVerify Codes API error (HTTP ${status}): ${data?.error || JSON.stringify(data)}`);
    return 1;
  }

  // Normalize across /api/v1/address and /api/v1/solve shapes
  const codes = data.codes || data.adopted_codes || {};
  const jurisdiction =
    (typeof data.jurisdiction === "string" ? data.jurisdiction : data.jurisdiction?.label || data.jurisdiction?.name) ||
    data.matched_address ||
    data.geocoder_match?.matched_address ||
    flags.address ||
    flags.city ||
    flags.state;
  const tier = data.resolution_tier || data.jurisdiction?.level || "curated";
  const solarApp =
    data.solarapp_eligible ??
    data.solarapp_adopted ??
    data.solarapp?.adopted ??
    data.curated_overlay?.solarapp_adopted ??
    "unknown";
  const traps =
    data.amendment_traps ||
    data.project_traps ||
    data.key_local_amendments ||
    data.curated_overlay?.key_local_amendments ||
    [];
  const disqualifications = data.disqualified_with_reason || [];
  const verifyUrl = data.attestation?.verify_url || "";
  const attestationAlg = data.attestation?.alg || "unverified";

  const solarGateFailed = Boolean(flags["require-solarapp"]) && solarApp !== true;

  if (format === "json") {
    console.log(
      JSON.stringify(
        {
          passed: !solarGateFailed,
          mode: isAddressMode ? "address" : "solve",
          resolution_tier: tier,
          jurisdiction,
          solarapp_adopted: solarApp,
          data,
        },
        null,
        2
      )
    );
    return solarGateFailed ? 1 : 0;
  }

  const headers = ["Field", "Resolved Value"];
  const rows = [
    ["Jurisdiction", String(jurisdiction)],
    ["Resolution Tier", String(tier)],
    ["IBC Edition", String(codes.ibc || codes.ibc_edition || "—")],
    ["IRC Edition", String(codes.irc || codes.irc_edition || "—")],
    ["IECC / Energy", String(codes.iecc || codes.iecc_edition || "—")],
    ["NEC Edition", String(codes.nec || codes.nec_edition || "—")],
    ["SolarAPP+", String(solarApp)],
  ];
  if (project) rows.push(["Project Type", project]);
  if (traps.length > 0) rows.push(["Top Amendment Trap", String(traps[0])]);

  if (format === "markdown") {
    console.log(`### SpecVerify Building Code Lookup (${solarGateFailed ? "❌ GATE FAILED" : "✅ RESOLVED"})\n`);
    console.log(renderMarkdownTable(headers, rows));
    if (traps.length > 1) {
      console.log("\n**Additional Local Traps:**");
      for (const t of traps.slice(1, 4)) console.log(`- ${t}`);
    }
    if (verifyUrl) {
      console.log(`\n- **Cryptographic Attestation (${attestationAlg}):** [Verify Audit Receipt](${verifyUrl})`);
    }
    console.log(`- **Verified At:** \`${data.verified_at || "2026-12-23"}\``);
  } else {
    console.log(`SpecVerify Building Code Resolution (${tier}) — verified ${data.verified_at || "2026-12-23"}`);
    console.log("");
    console.log(renderAsciiTable(headers, rows));
    if (traps.length > 1) {
      console.log("\nAdditional Local Traps:");
      for (const t of traps.slice(1, 4)) console.log(`  - ${t}`);
    }
    if (verifyUrl) {
      console.log(`\nAudit Receipt (${attestationAlg}): ${verifyUrl}`);
    }
    if (solarGateFailed) {
      console.error("\nFAIL: --require-solarapp gate failed (jurisdiction has not adopted SolarAPP+).");
    }
  }

  return solarGateFailed ? 1 : 0;
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help || !command) {
    printHelp();
    process.exitCode = flags.help ? 0 : 1;
    return;
  }

  if (command === "fips") {
    process.exitCode = await runFipsCommand(flags);
    return;
  }
  if (command === "codes") {
    process.exitCode = await runCodesCommand(flags);
    return;
  }

  console.error(`Unknown command '${command}'. Expected 'fips' or 'codes'. Run with --help for usage.`);
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(`specverify-check fatal error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});

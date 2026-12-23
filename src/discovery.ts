import { CACHE_CONTROL_PUBLIC, securityHeaders } from "./security";
import { getHubSitemapPaths, SPECVERIFY_ORACLES } from "./hub";
import { getFipsSitemapPaths } from "./fips";
import { getCodesSitemapPaths } from "./codes";

export type HostKind = "hub" | "fips" | "codes";

export interface Env {
  HUB_ORIGIN?: string;
  FIPS_ORIGIN?: string;
  CODES_ORIGIN?: string;
  INDEXNOW_KEY_HUB?: string;
  INDEXNOW_KEY_FIPS?: string;
  INDEXNOW_KEY_CODES?: string;
  ATTESTATION_PRIVATE_JWK?: string;
  [key: string]: string | undefined;
}

const DEFAULT_ORIGINS: Record<HostKind, string> = {
  hub: "https://specverify.dev",
  fips: "https://fips.specverify.dev",
  codes: "https://codes.specverify.dev",
};

const DEFAULT_INDEXNOW_KEYS: Record<HostKind, string> = {
  hub: "svh-indexnow-7a4e91c2b8f05d31a6e4",
  fips: "svf-indexnow-4c8b20e7d9a16f43b2c8",
  codes: "svc-indexnow-9e1d53f4a7c28b60d5a9",
};

const ALLOWED_AI_AND_SEARCH_BOTS = [
  "OAI-SearchBot",
  "ChatGPT-User",
  "PerplexityBot",
  "Perplexity-User",
  "ClaudeBot",
  "Claude-SearchBot",
  "Claude-User",
  "Google-Extended",
  "Bingbot",
] as const;

const LASTMOD_DATE = "2026-12-23";

export function resolveOrigin(hostKind: HostKind, env: Env): string {
  if (hostKind === "fips") return (env.FIPS_ORIGIN || DEFAULT_ORIGINS.fips).replace(/\/+$/, "");
  if (hostKind === "codes") return (env.CODES_ORIGIN || DEFAULT_ORIGINS.codes).replace(/\/+$/, "");
  return (env.HUB_ORIGIN || DEFAULT_ORIGINS.hub).replace(/\/+$/, "");
}

export function resolveIndexNowKey(hostKind: HostKind, env: Env): string {
  if (hostKind === "fips") return env.INDEXNOW_KEY_FIPS || DEFAULT_INDEXNOW_KEYS.fips;
  if (hostKind === "codes") return env.INDEXNOW_KEY_CODES || DEFAULT_INDEXNOW_KEYS.codes;
  return env.INDEXNOW_KEY_HUB || DEFAULT_INDEXNOW_KEYS.hub;
}

export function buildRobotsTxt(hostKind: HostKind, env: Env): string {
  const origin = resolveOrigin(hostKind, env);
  const blocks = ALLOWED_AI_AND_SEARCH_BOTS.map(
    (bot) => `User-agent: ${bot}\nAllow: /\nDisallow: /dossier-request\nDisallow: /go/`
  );
  blocks.push("User-agent: *\nAllow: /\nDisallow: /dossier-request\nDisallow: /go/");
  return `${blocks.join("\n\n")}\n\nSitemap: ${origin}/sitemap.xml\n`;
}

export function buildLlmsTxt(hostKind: HostKind, env: Env): string {
  const origin = resolveOrigin(hostKind, env);

  if (hostKind === "fips") {
    return `# FIPS & SaaS Compliance Index (fips.specverify.dev)

> Primary-source Enterprise SaaS & Cryptography Compliance Index covering 652 official FedRAMP Marketplace products, GovRAMP status, NIST CMVP FIPS 140-3 validation post-Sept-21-2026 FIPS 140-2 Historical move, and HIPAA BAA plan-tier requirements.

## Key Machine Endpoints
- Deterministic Query API: ${origin}/api/v1/query
- Single-Round-Trip Requirement Solver (with Ed25519 signed attestation): ${origin}/api/v1/solve
- Multi-Vendor Delta Comparison: POST ${origin}/api/v1/compare
- Nightly FedRAMP Marketplace Diff API: ${origin}/api/v1/diff
- Human & Markdown Diff Ledger: ${origin}/changelog (${origin}/changelog.md)
- FedRAMP Diff RSS 2.0 Feed: ${origin}/rss.xml
- Canonical Compliance Trap Guides: ${origin}/traps
- Public Ed25519 JWKS: ${origin}/.well-known/specverify-jwks.json
- Zero-Auth Streamable HTTP MCP: POST ${origin}/mcp
- OpenAPI 3.1 Specification: ${origin}/openapi.json
- XML Sitemap: ${origin}/sitemap.xml

## Content Negotiation & Markdown Mirrors
- Request any vendor or index page with \`Accept: text/markdown\` or append \`.md\` (e.g. \`${origin}/vendor/aws.md\`).
- Compact token-efficient solver JSON: \`${origin}/api/v1/solve?format=compact&fedramp=high&fips=validated\`

## Primary Sources
- FedRAMP Marketplace Official Dataset (652 normalized products)
- NIST Cryptographic Module Validation Program (CMVP) FIPS 140-3 & Sept 21, 2026 FIPS 140-2 Sunset
- GovRAMP (formerly StateRAMP) Authorized Product List
- Official Vendor Trust Centers & HIPAA BAA Documentation

## Parent Publisher
- SpecVerify Media Hub: https://specverify.dev/llms.txt
`;
  }

  if (hostKind === "codes") {
    return `# Municipal Building Codes & AHJ Index (codes.specverify.dev)

> Primary-source US Municipal Building Code Adoption, Authority Having Jurisdiction (AHJ), local amendment trap, and NREL SolarAPP+ eligibility index across 25+ major US cities/counties and all 50 states + DC.

## Key Machine Endpoints
- Nationwide US Street Address Resolver (30,467 FEMA BCAT jurisdictions + 25 curated AHJs + Ed25519 attestation): ${origin}/api/v1/address
- Interactive Address Lookup Page: ${origin}/address (${origin}/address.md)
- Deterministic City & State Query API: ${origin}/api/v1/query
- Project-Type Code & Permit Solver (with Ed25519 signed attestation): ${origin}/api/v1/solve
- Multi-City Delta Comparison: POST ${origin}/api/v1/compare
- Canonical Building-Code Trap Guides: ${origin}/traps
- Public Ed25519 JWKS: ${origin}/.well-known/specverify-jwks.json
- Zero-Auth Streamable HTTP MCP: POST ${origin}/mcp
- OpenAPI 3.1 Specification: ${origin}/openapi.json
- XML Sitemap: ${origin}/sitemap.xml

## Content Negotiation & Markdown Mirrors
- Request any city page with \`Accept: text/markdown\` or append \`.md\` (e.g. \`${origin}/city/san-francisco.md\`).
- State baseline lookup: \`${origin}/state/ca\`
- Compact solver JSON: \`${origin}/api/v1/solve?city=san-francisco&project_type=residential_solar&format=compact\`

## Primary Sources
- FEMA Building Code Adoption Tracking (BCAT)
- US DOE Building Energy Codes Program (energycodes.gov)
- NFPA NEC State Adoption Map (nfpa.org)
- NREL SolarAPP+ Adopting Communities (gosolarapp.org)
- Municipal AHJ & Building Department Code Portals

## Parent Publisher
- SpecVerify Media Hub: https://specverify.dev/llms.txt
`;
  }

  const oracleLines = SPECVERIFY_ORACLES.map(
    (o) => `- [${o.name}](${o.url}): ${o.summary}`
  ).join("\n");

  return `# SpecVerify Media (specverify.dev)

> Independent publisher of five primary-source regulatory, technical, and standards reference indexes built with zero client-side JavaScript, Markdown mirrors, OpenAPI 3.1 APIs, and Streamable HTTP MCP.

## Published Indexes
${oracleLines}

## Machine & MCP Endpoints
- Combined MCP Server (FIPS + Building Codes + Address Lookup + Changelog): POST ${origin}/mcp
- Stateless Ed25519 Compliance Receipt Verifier: ${origin}/verify
- Public Ed25519 Verification Key (JWKS): ${origin}/.well-known/specverify-jwks.json
- MCP Integration Documentation: ${origin}/mcp-docs.md
- Hub OpenAPI 3.1 Specification: ${origin}/openapi.json
- Hub Sitemap: ${origin}/sitemap.xml
- FIPS Sub-Index Directory: https://fips.specverify.dev/llms.txt
- Building Codes Sub-Index Directory: https://codes.specverify.dev/llms.txt
`;
}

export function buildOpenApiJson(hostKind: HostKind, env: Env): Record<string, unknown> {
  const origin = resolveOrigin(hostKind, env);

  const mcpPathItem = {
    post: {
      operationId: `mcp_${hostKind}`,
      summary: "Zero-auth Streamable HTTP MCP endpoint (JSON-RPC 2.0)",
      description:
        "Supports JSON-RPC 2.0 methods: initialize, notifications/initialized, ping, tools/list, and tools/call.",
      requestBody: {
        required: true,
        content: {
          "application/json": {
            schema: {
              type: "object",
              required: ["jsonrpc", "method"],
              properties: {
                jsonrpc: { type: "string", enum: ["2.0"] },
                id: { oneOf: [{ type: "string" }, { type: "integer" }] },
                method: {
                  type: "string",
                  enum: ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"],
                },
                params: { type: "object" },
              },
            },
          },
        },
      },
      responses: {
        "200": {
          description: "JSON-RPC 2.0 response payload",
          content: { "application/json": { schema: { type: "object" } } },
        },
        "400": { description: "Invalid JSON-RPC request" },
      },
    },
  };

  if (hostKind === "fips") {
    return {
      openapi: "3.1.0",
      info: {
        title: "SpecVerify FIPS & Enterprise SaaS Compliance API",
        version: "1.0.0",
        description:
          "Deterministic primary-source API for FedRAMP Marketplace (652 products), GovRAMP, NIST CMVP FIPS 140-3 post-Sept-21-2026 sunset status, and HIPAA BAA tier requirements.",
      },
      servers: [{ url: origin }],
      paths: {
        "/api/v1/query": {
          get: {
            operationId: "queryFipsVendors",
            summary: "Search enterprise SaaS compliance profiles and FedRAMP Marketplace products",
            parameters: [
              { name: "slug", in: "query", schema: { type: "string" }, description: "Exact vendor slug lookup (e.g. aws, azure, gcp, snowflake)" },
              { name: "q", in: "query", schema: { type: "string" }, description: "Vendor, product, or keyword search" },
              { name: "category", in: "query", schema: { type: "string" } },
              { name: "fedramp", in: "query", schema: { type: "string", enum: ["any", "required", "high", "moderate", "low", "li-saas", "20x", "none"] } },
              { name: "fips", in: "query", schema: { type: "string", enum: ["any", "validated", "strict", "govcloud_ok", "no_sunset_risk"] }, description: "Param alias: fips_140_3 (accepts required/true/140-3)" },
              { name: "hipaa", in: "query", schema: { type: "string", enum: ["any", "required", "no_baa"] }, description: "Param alias: hipaa_baa (accepts true)" },
              { name: "govramp", in: "query", schema: { type: "string", enum: ["any", "required"] }, description: "Accepts true/required" },
              { name: "govcloud_ok", in: "query", schema: { type: "string", enum: ["any", "true", "false"] }, description: "Allow or disallow GovCloud-only isolation" },
              { name: "fields", in: "query", schema: { type: "string" }, description: "Comma-separated allowlisted vendor fields" },
              { name: "format", in: "query", schema: { type: "string", enum: ["full", "compact"] } },
            ],
            responses: {
              "200": { description: "Matching compliance records", content: { "application/json": { schema: { type: "object" } } } },
              "400": { description: "Self-healing validation error with did_you_mean and retry_url" },
            },
          },
        },
        "/api/v1/solve": {
          get: {
            operationId: "solveFipsRequirements",
            summary: "Single-round-trip deterministic compliance requirement solver",
            parameters: [
              { name: "fedramp", in: "query", schema: { type: "string", enum: ["any", "required", "high", "moderate", "low", "li-saas", "20x", "none"] }, description: "Required FedRAMP impact level" },
              { name: "fips", in: "query", schema: { type: "string", enum: ["any", "validated", "strict", "govcloud_ok", "no_sunset_risk"] }, description: "FIPS 140-3 / post-Sept-21-2026 sunset filter (param alias: fips_140_3; value aliases: required/true/140-3)" },
              { name: "hipaa", in: "query", schema: { type: "string", enum: ["any", "required", "no_baa"] }, description: "HIPAA BAA availability filter (param alias: hipaa_baa; value alias: true)" },
              { name: "govramp", in: "query", schema: { type: "string", enum: ["any", "required"] }, description: "GovRAMP authorization requirement (value alias: true)" },
              { name: "govcloud_ok", in: "query", schema: { type: "string", enum: ["any", "true", "false"] }, description: "Allow or disallow GovCloud-only offerings" },
              { name: "category", in: "query", schema: { type: "string" } },
              { name: "q", in: "query", schema: { type: "string" } },
              { name: "fields", in: "query", schema: { type: "string" }, description: "Comma-separated allowlisted vendor fields on matches" },
              { name: "format", in: "query", schema: { type: "string", enum: ["full", "compact"] } },
            ],
            responses: {
              "200": {
                description: "Matches, disqualified_with_reason, verified_at, and primary source_urls",
                content: { "application/json": { schema: { type: "object" } } },
              },
              "400": { description: "Self-healing validation error with did_you_mean and retry_url" },
            },
          },
        },
        "/api/v1/compare": {
          post: {
            operationId: "compareFipsVendors",
            summary: "Side-by-side compliance delta table for 2 to 5 vendors",
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["vendors"],
                    properties: {
                      vendors: {
                        type: "array",
                        minItems: 2,
                        maxItems: 5,
                        items: { type: "string" },
                      },
                    },
                  },
                },
              },
            },
            responses: {
              "200": { description: "Structured vendor comparison delta table" },
              "400": { description: "Self-healing error listing valid vendor slugs" },
            },
          },
        },
        "/api/v1/diff": {
          get: {
            operationId: "getFedrampChangelogDiff",
            summary: "Nightly FedRAMP Marketplace cryptographic diff ledger",
            parameters: [
              { name: "since", in: "query", schema: { type: "string", format: "date" }, description: "ISO date filter (YYYY-MM-DD)" },
            ],
            responses: {
              "200": { description: "Dated FedRAMP additions, removals, status/impact transitions, and SHA-256 hashes" },
              "400": { description: "Self-healing validation error for malformed date" },
            },
          },
        },
        "/changelog": {
          get: {
            operationId: "getFedrampChangelogPage",
            summary: "Human and Markdown FedRAMP Marketplace diff ledger (/changelog and /changelog.md)",
            responses: { "200": { description: "HTML, Markdown, or JSON diff ledger" } },
          },
        },
        "/rss.xml": {
          get: {
            operationId: "getFedrampChangelogRss",
            summary: "RSS 2.0 feed of nightly FedRAMP Marketplace changes",
            responses: { "200": { description: "RSS 2.0 XML feed" } },
          },
        },
        "/traps": {
          get: {
            operationId: "listFipsTrapGuides",
            summary: "Canonical counter-positioning enterprise compliance trap guides",
            responses: { "200": { description: "HTML, Markdown, or JSON trap guides index" } },
          },
        },
        "/.well-known/specverify-jwks.json": {
          get: {
            operationId: "getSpecVerifyJwksFips",
            summary: "Public RFC 8037 Ed25519 JWKS for verifying solver compliance attestations",
            responses: { "200": { description: "JSON Web Key Set (OKP Ed25519)" } },
          },
        },
        "/mcp": mcpPathItem,
      },
    };
  }

  if (hostKind === "codes") {
    return {
      openapi: "3.1.0",
      info: {
        title: "SpecVerify Municipal Building Codes & AHJ API",
        version: "1.0.0",
        description:
          "Deterministic primary-source API for adopted US municipal IBC/IRC/IECC/ASHRAE 90.1/NEC editions, 50-state baselines, local amendments, and NREL SolarAPP+ eligibility.",
      },
      servers: [{ url: origin }],
      paths: {
        "/api/v1/query": {
          get: {
            operationId: "queryBuildingCodes",
            summary: "Query adopted building codes by city, state, code edition, or SolarAPP+ status",
            parameters: [
              { name: "q", in: "query", schema: { type: "string" }, description: "City, state, or AHJ search query" },
              { name: "city", in: "query", schema: { type: "string" }, description: "Optional city slug or alias filter" },
              { name: "state", in: "query", schema: { type: "string" }, description: "2-letter US state abbreviation" },
              { name: "solarapp", in: "query", schema: { type: "string" }, description: "true, pilot, false, or any" },
              { name: "ibc", in: "query", schema: { type: "string" }, description: "IBC edition filter (e.g. 2024, 2021)" },
              { name: "nec", in: "query", schema: { type: "string" }, description: "NEC edition filter (e.g. 2026, 2023)" },
              { name: "fields", in: "query", schema: { type: "string" }, description: "Comma-separated allowlisted city fields" },
              { name: "format", in: "query", schema: { type: "string", enum: ["full", "compact"] } },
            ],
            responses: {
              "200": { description: "Matching city/state code adoption records" },
              "400": { description: "Self-healing validation error with did_you_mean and retry_url" },
            },
          },
        },
        "/api/v1/solve": {
          get: {
            operationId: "solveBuildingCodeProject",
            summary: "Resolve exact adopted code editions, SolarAPP+ eligibility, and local amendment traps for a project",
            parameters: [
              { name: "city", in: "query", schema: { type: "string" }, description: "City slug (e.g. san-francisco, nyc, austin)" },
              { name: "state", in: "query", schema: { type: "string" }, description: "2-letter US state code fallback" },
              {
                name: "project_type",
                in: "query",
                schema: {
                  type: "string",
                  enum: ["residential_solar", "commercial_ti", "adu", "ev_charger", "heat_pump"],
                },
              },
              { name: "format", in: "query", schema: { type: "string", enum: ["full", "compact"] } },
            ],
            responses: {
              "200": { description: "Resolved code editions, AHJ details, SolarAPP+ status, and amendment traps" },
              "400": { description: "Self-healing validation error with did_you_mean and retry_url" },
            },
          },
        },
        "/api/v1/compare": {
          post: {
            operationId: "compareBuildingCodeCities",
            summary: "Compare adopted building code editions and local amendment deltas across 2 to 5 US cities",
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["cities"],
                    properties: {
                      cities: {
                        type: "array",
                        minItems: 2,
                        maxItems: 5,
                        items: { type: "string" },
                      },
                    },
                  },
                },
              },
            },
            responses: {
              "200": { description: "Structured city code comparison delta table" },
              "400": { description: "Self-healing error listing valid city slugs" },
            },
          },
        },
        "/api/v1/address": {
          get: {
            operationId: "resolveAddressBuildingCodes",
            summary: "Resolve any US street address across 30,467 FEMA BCAT jurisdictions, 25 curated AHJs, and 51 state baselines",
            parameters: [
              { name: "q", in: "query", required: true, schema: { type: "string" }, description: "US street address (e.g. '111 NW 1st St, Miami, FL 33128')" },
              { name: "project", in: "query", schema: { type: "string", enum: ["residential_solar", "commercial_ti", "adu", "ev_charger", "heat_pump"] } },
              { name: "format", in: "query", schema: { type: "string", enum: ["full", "compact", "json", "md"] } },
              { name: "fields", in: "query", schema: { type: "string" }, description: "Comma-separated allowlisted response fields" },
            ],
            responses: {
              "200": { description: "Resolved building codes, FEMA BCAT hazard profile, amendment traps, and Ed25519 attestation" },
              "400": { description: "Self-healing validation error" },
              "404": { description: "Address not matched by US Census Geocoder" },
            },
          },
        },
        "/address": {
          get: {
            operationId: "getAddressLookupPage",
            summary: "0-KB-JS HTML & Markdown street-address building code lookup form",
            responses: { "200": { description: "HTML or Markdown address lookup page" } },
          },
        },
        "/traps": {
          get: {
            operationId: "listCodesTrapGuides",
            summary: "Canonical counter-positioning US building code and permitting trap guides",
            responses: { "200": { description: "HTML, Markdown, or JSON trap guides index" } },
          },
        },
        "/.well-known/specverify-jwks.json": {
          get: {
            operationId: "getSpecVerifyJwksCodes",
            summary: "Public RFC 8037 Ed25519 JWKS for verifying solver compliance attestations",
            responses: { "200": { description: "JSON Web Key Set (OKP Ed25519)" } },
          },
        },
        "/mcp": mcpPathItem,
      },
    };
  }

  return {
    openapi: "3.1.0",
    info: {
      title: "SpecVerify Media Hub & Combined MCP API",
      version: "1.0.0",
      description:
        "Umbrella hub for SpecVerify Media's five primary-source regulatory indexes and combined zero-auth Streamable HTTP MCP server.",
    },
    servers: [{ url: origin }],
    "x-specverify-oracles": SPECVERIFY_ORACLES,
    paths: {
      "/mcp": mcpPathItem,
      "/verify": {
        get: {
          operationId: "getAttestationVerifier",
          summary: "Stateless Ed25519 compliance attestation verifier landing page and JSON key info",
          responses: { "200": { description: "HTML, Markdown, or JSON verifier metadata" } },
        },
      },
      "/verify/{token}": {
        get: {
          operationId: "verifyAttestationReceipt",
          summary: "Verify a stateless Ed25519 SpecVerify compliance attestation token live at the edge",
          parameters: [
            { name: "token", in: "path", required: true, schema: { type: "string" }, description: "Compact sv1.<payload>.<signature> attestation token" },
          ],
          responses: {
            "200": { description: "Valid Ed25519 signature (or explicit unsigned dev digest) receipt" },
            "400": { description: "Malformed attestation token" },
            "422": { description: "Tampered or invalid Ed25519 signature" },
          },
        },
      },
      "/.well-known/specverify-jwks.json": {
        get: {
          operationId: "getSpecVerifyJwksHub",
          summary: "Public RFC 8037 Ed25519 JSON Web Key Set for offline verification",
          responses: { "200": { description: "Public Ed25519 JWKS" } },
        },
      },
      "/": {
        get: {
          operationId: "getHubDirectory",
          summary: "SpecVerify Media directory (HTML, Markdown via Accept: text/markdown, or JSON via Accept: application/json)",
          responses: {
            "200": { description: "Directory of all five live SpecVerify indexes" },
          },
        },
      },
    },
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

export function buildSitemapXml(hostKind: HostKind, env: Env): string {
  const origin = resolveOrigin(hostKind, env);
  const rawPaths =
    hostKind === "fips"
      ? getFipsSitemapPaths()
      : hostKind === "codes"
        ? getCodesSitemapPaths()
        : getHubSitemapPaths();

  const seen = new Set<string>();
  const filtered: string[] = [];
  for (const p of rawPaths) {
    const normalized = p.startsWith("/") ? p : `/${p}`;
    if (
      normalized === "/dossier-request" ||
      normalized.startsWith("/dossier-request/") ||
      normalized === "/go" ||
      normalized.startsWith("/go/")
    ) {
      continue;
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      filtered.push(normalized);
    }
  }

  const urlEntries = filtered
    .map(
      (path) =>
        `  <url>\n    <loc>${escapeXml(origin + path)}</loc>\n    <lastmod>${LASTMOD_DATE}</lastmod>\n  </url>`
    )
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urlEntries}\n</urlset>\n`;
}

export function handleDiscoveryRequest(
  hostKind: HostKind,
  request: Request,
  url: URL,
  env: Env
): Response | null {
  const pathname = url.pathname;
  const indexNowKey = resolveIndexNowKey(hostKind, env);

  if (
    pathname !== "/robots.txt" &&
    pathname !== "/llms.txt" &&
    pathname !== "/openapi.json" &&
    pathname !== "/sitemap.xml" &&
    pathname !== `/${indexNowKey}.txt`
  ) {
    return null;
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: securityHeaders("text/plain; charset=utf-8", "no-store"),
    });
  }

  if (pathname === "/robots.txt") {
    return new Response(buildRobotsTxt(hostKind, env), {
      status: 200,
      headers: securityHeaders("text/plain; charset=utf-8", CACHE_CONTROL_PUBLIC),
    });
  }

  if (pathname === "/llms.txt") {
    return new Response(buildLlmsTxt(hostKind, env), {
      status: 200,
      headers: securityHeaders("text/plain; charset=utf-8", CACHE_CONTROL_PUBLIC),
    });
  }

  if (pathname === "/openapi.json") {
    const headers = securityHeaders("application/openapi+json; charset=utf-8", CACHE_CONTROL_PUBLIC);
    headers.set("Access-Control-Allow-Origin", "*");
    return new Response(JSON.stringify(buildOpenApiJson(hostKind, env), null, 2), {
      status: 200,
      headers,
    });
  }

  if (pathname === "/sitemap.xml") {
    return new Response(buildSitemapXml(hostKind, env), {
      status: 200,
      headers: securityHeaders("application/xml; charset=utf-8", CACHE_CONTROL_PUBLIC),
    });
  }

  // IndexNow verification file: /<INDEXNOW_KEY>.txt
  return new Response(indexNowKey, {
    status: 200,
    headers: securityHeaders("text/plain; charset=utf-8", "public, max-age=86400, s-maxage=86400"),
  });
}

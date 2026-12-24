import { CACHE_CONTROL_NEGOTIATED, CACHE_CONTROL_PUBLIC, escapeHtml, securityHeaders } from "./security";
import type { Env } from "./discovery";
import { FIPS_META } from "./fips";

export interface OracleProperty {
  name: string;
  domain: string;
  url: string;
  category: string;
  status: "Live" | "New";
  summary: string;
  coverage: string;
  machineEndpoints: {
    llms: string;
    openapi?: string;
    mcp?: string;
  };
}

export const SPECVERIFY_ORACLES: OracleProperty[] = [
  {
    name: "FIPS & SaaS Compliance Index",
    domain: "fips.specverify.dev",
    url: "https://fips.specverify.dev",
    category: "Enterprise Cloud & Cryptography",
    status: "New",
    summary:
      `Primary-source FedRAMP Marketplace (${FIPS_META.fedramp_total} products + nightly cryptographic diff ledger), GovRAMP, NIST CMVP FIPS 140-3 validation post-Sept-21-2026 FIPS 140-2 sunset, and HIPAA BAA plan-tier gates.`,
    coverage: `${FIPS_META.fedramp_total} FedRAMP products + ${FIPS_META.vendor_count} SaaS/AI vendors + nightly diff ledger`,
    machineEndpoints: {
      llms: "https://fips.specverify.dev/llms.txt",
      openapi: "https://fips.specverify.dev/openapi.json",
      mcp: "https://fips.specverify.dev/mcp",
    },
  },
  {
    name: "Municipal Building Codes & AHJ Index",
    domain: "codes.specverify.dev",
    url: "https://codes.specverify.dev",
    category: "Construction, Energy & Permitting",
    status: "New",
    summary:
      "Adopted IBC, IRC, IECC, ASHRAE 90.1, and NEC editions, live nationwide street-address resolution (30,467 FEMA BCAT jurisdictions), local amendments, and NREL SolarAPP+ eligibility.",
    coverage: "30,467 FEMA BCAT jurisdictions + 25 curated AHJs + 50-state & DC baselines",
    machineEndpoints: {
      llms: "https://codes.specverify.dev/llms.txt",
      openapi: "https://codes.specverify.dev/openapi.json",
      mcp: "https://codes.specverify.dev/mcp",
    },
  },
  {
    name: "WaterCert Index",
    domain: "watercertindex.com",
    url: "https://watercertindex.com",
    category: "Consumer Health & Water Filtration",
    status: "Live",
    summary:
      "Verified NSF/ANSI 42, 53, 58, 401, and P473 drinking water filter certifications, PFAS/lead reduction claims, and certifying body lookups (NSF, WQA, IAPMO).",
    coverage: "Independent drinking water certification registry cross-index",
    machineEndpoints: {
      llms: "https://watercertindex.com/llms.txt",
    },
  },
  {
    name: "StipendFit",
    domain: "stipendfit.com",
    url: "https://stipendfit.com",
    category: "Benefits & Tax-Advantaged Eligibility",
    status: "Live",
    summary:
      "Deterministic eligibility lookup for employer wellness stipends, LMN requirements, and IRS Section 213(d) HSA/FSA qualified health and fitness expenses.",
    coverage: "Employer stipend categories, HSA/FSA rules, and LMN triggers",
    machineEndpoints: {
      llms: "https://stipendfit.com/llms.txt",
    },
  },
  {
    name: "STR Permit Index",
    domain: "strpermitindex.com",
    url: "https://strpermitindex.com",
    category: "Municipal Real Estate Regulation",
    status: "Live",
    summary:
      "Primary-source municipal short-term rental (STR) ordinance database covering permit caps, primary-residence mandates, zoning overlays, and transient occupancy tax rules.",
    coverage: "US municipal STR permit regimes and ordinance citations",
    machineEndpoints: {
      llms: "https://strpermitindex.com/llms.txt",
    },
  },
];

const VERIFIED_AT = "2026-12-23";

export function getHubSitemapPaths(): string[] {
  return ["/", "/verify", "/mcp-docs", "/about", "/privacy", "/terms", "/contact"];
}

function wantsMarkdown(request: Request, pathname: string): boolean {
  if (pathname.endsWith(".md")) return true;
  const accept = request.headers.get("Accept") || "";
  return accept.includes("text/markdown");
}

function wantsJson(request: Request): boolean {
  const accept = request.headers.get("Accept") || "";
  return accept.includes("application/json") && !accept.includes("text/html");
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
      --badge: #0f766e;
      --badge-bg: #ccfbf1;
      --code-bg: #0f172a;
      --code-ink: #e2e8f0;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.6;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    header {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .wrap {
      max-width: 1040px;
      margin: 0 auto;
      padding: 0 20px;
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 16px 0;
    }
    .brand {
      font-size: 1.15rem;
      font-weight: 700;
      color: var(--ink);
      letter-spacing: -0.02em;
    }
    .brand span { color: var(--accent); }
    nav {
      display: flex;
      flex-wrap: wrap;
      gap: 18px;
      font-size: 0.92rem;
      font-weight: 500;
    }
    nav a { color: var(--muted); }
    nav a:hover, nav a[aria-current="page"] { color: var(--ink); }
    main { padding: 36px 0 56px; }
    h1 {
      font-size: clamp(1.75rem, 3vw, 2.35rem);
      line-height: 1.2;
      margin: 0 0 14px;
      letter-spacing: -0.025em;
    }
    h2 {
      font-size: 1.35rem;
      margin: 34px 0 12px;
      letter-spacing: -0.015em;
    }
    h3 { font-size: 1.08rem; margin: 0 0 6px; }
    .lead {
      font-size: 1.06rem;
      color: var(--muted);
      max-width: 78ch;
      margin: 0 0 22px;
    }
    .answer-box {
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--accent);
      border-radius: 8px;
      padding: 18px 20px;
      margin-bottom: 28px;
    }
    .answer-box p { margin: 0; font-size: 0.98rem; }
    .meta-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin-top: 12px;
      font-size: 0.85rem;
      color: var(--muted);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 18px;
      margin-top: 16px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 12px;
    }
    .card-head {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
    }
    .badge {
      display: inline-block;
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--badge-bg);
      color: var(--badge);
    }
    .cat {
      font-size: 0.8rem;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .card p { margin: 0; font-size: 0.93rem; color: var(--muted); }
    .card-foot {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      padding-top: 10px;
      border-top: 1px solid var(--border);
      font-size: 0.86rem;
    }
    .card-links { display: flex; gap: 12px; }
    pre {
      background: var(--code-bg);
      color: var(--code-ink);
      padding: 16px;
      border-radius: 8px;
      overflow-x: auto;
      font-size: 0.85rem;
      line-height: 1.5;
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.9em;
    }
    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 22px;
      margin-bottom: 18px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
      font-size: 0.92rem;
    }
    th, td {
      text-align: left;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th { background: #f1f5f9; font-weight: 600; }
    footer {
      border-top: 1px solid var(--border);
      background: var(--surface);
      padding: 24px 0;
      font-size: 0.86rem;
      color: var(--muted);
    }
    .foot-row {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 12px;
    }
  `;
}

function renderLayout(opts: {
  title: string;
  description: string;
  canonicalPath: string;
  origin: string;
  activePath: string;
  bodyHtml: string;
  jsonLd?: Record<string, unknown>;
}): string {
  const canonicalUrl = `${opts.origin}${opts.canonicalPath}`;
  const mdPath = opts.canonicalPath === "/" ? "/index.md" : `${opts.canonicalPath}.md`;
  const navItems = [
    { href: "/", label: "Indexes" },
    { href: "/verify", label: "Verify Receipt" },
    { href: "/mcp-docs", label: "MCP Docs" },
    { href: "/about", label: "About" },
    { href: "/privacy", label: "Privacy" },
    { href: "/terms", label: "Terms" },
    { href: "/contact", label: "Contact" },
  ];

  const navHtml = navItems
    .map(
      (item) =>
        `<a href="${item.href}"${opts.activePath === item.href ? ' aria-current="page"' : ""}>${escapeHtml(item.label)}</a>`
    )
    .join("");

  const jsonLdTag = opts.jsonLd
    ? `<script type="application/ld+json">${JSON.stringify(opts.jsonLd).replace(/</g, "\\u003c")}</script>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(opts.title)}</title>
  <meta name="description" content="${escapeHtml(opts.description)}">
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="alternate" type="text/markdown" href="${escapeHtml(opts.origin + mdPath)}">
  <style>${renderStyles()}</style>
  ${jsonLdTag}
</head>
<body>
  <header>
    <div class="wrap topbar">
      <a class="brand" href="/">SpecVerify<span>.dev</span></a>
      <nav aria-label="Primary">${navHtml}</nav>
    </div>
  </header>
  <main>
    <div class="wrap">
      ${opts.bodyHtml}
    </div>
  </main>
  <footer>
    <div class="wrap foot-row">
      <div>&copy; 2026 SpecVerify Media. Primary-source technical &amp; regulatory compliance indexes. Verified ${VERIFIED_AT}.</div>
      <div>
        <a href="/about">About</a> &middot;
        <a href="/privacy">Privacy</a> &middot;
        <a href="/terms">Terms</a> &middot;
        <a href="/contact">Contact</a>
      </div>
    </div>
  </footer>
</body>
</html>`;
}

function renderHomeHtml(origin: string): string {
  const cards = SPECVERIFY_ORACLES.map(
    (p) => `
      <article class="card">
        <div>
          <div class="card-head">
            <h3><a href="${escapeHtml(p.url)}">${escapeHtml(p.name)}</a></h3>
            <span class="badge">${escapeHtml(p.status)}</span>
          </div>
          <div class="cat">${escapeHtml(p.category)} &middot; <code>${escapeHtml(p.domain)}</code></div>
          <p>${escapeHtml(p.summary)}</p>
        </div>
        <div class="card-foot">
          <span>${escapeHtml(p.coverage)}</span>
          <div class="card-links">
            <a href="${escapeHtml(p.url)}">Open Index &rarr;</a>
            ${p.machineEndpoints.openapi ? `<a href="${escapeHtml(p.machineEndpoints.openapi)}">OpenAPI</a>` : ""}
          </div>
        </div>
      </article>`
  ).join("");

  const bodyHtml = `
    <h1>SpecVerify Media: Primary-Source Regulatory &amp; Standards Indexes</h1>
    <p class="lead">Independent, deterministic reference directories engineered for compliance teams, procurement engineers, architects, and automated AI research pipelines.</p>

    <section class="answer-box" aria-label="Summary">
      <p><strong>What SpecVerify publishes:</strong> SpecVerify Media operates five specialized, primary-source compliance indexes spanning enterprise FedRAMP &amp; FIPS 140-3 cryptography (<a href="https://fips.specverify.dev">fips.specverify.dev</a>), US municipal building codes &amp; SolarAPP+ adoption (<a href="https://codes.specverify.dev">codes.specverify.dev</a>), NSF/ANSI water filtration (<a href="https://watercertindex.com">watercertindex.com</a>), HSA/FSA wellness stipend eligibility (<a href="https://stipendfit.com">stipendfit.com</a>), and municipal STR permitting (<a href="https://strpermitindex.com">strpermitindex.com</a>). Every SpecVerify endpoint is zero-JS server-rendered HTML with native Markdown mirrors, OpenAPI 3.1 JSON APIs, and zero-auth Streamable HTTP MCP.</p>
      <div class="meta-strip">
        <span>5 Active Indexes</span>
        <span>&middot;</span>
        <span>0 KB Client JS</span>
        <span>&middot;</span>
        <span>Zero-Auth Streamable HTTP MCP at <code>/mcp</code></span>
        <span>&middot;</span>
        <span>Last Verified: ${VERIFIED_AT}</span>
      </div>
    </section>

    <h2>Published Reference Indexes</h2>
    <div class="grid">${cards}</div>

    <h2>Machine, Audit Receipts &amp; CI/CD Access</h2>
    <div class="panel">
      <p>Both <code>fips.specverify.dev</code> and <code>codes.specverify.dev</code> support deterministic JSON solvers (<code>/api/v1/query</code>, <code>/api/v1/solve</code>, <code>/api/v1/address</code>, <code>/api/v1/diff</code>, <code>POST /api/v1/compare</code>), Markdown content negotiation (<code>Accept: text/markdown</code> and <code>.md</code> URL mirrors), stateless <strong>Ed25519 cryptographically signed compliance receipts</strong> (<a href="/verify">/verify</a> &middot; <a href="/.well-known/specverify-jwks.json">JWKS</a>), and a combined Model Context Protocol (MCP) server at <code>POST ${escapeHtml(origin)}/mcp</code>.</p>
      <p style="margin-bottom:0;"><a href="/mcp-docs">Read the MCP &amp; API Integration Guide &rarr;</a> &middot; <a href="/verify">Verify an Audit Receipt &rarr;</a></p>
    </div>
  `;

  return renderLayout({
    title: "SpecVerify Media — Primary-Source Compliance & Standards Indexes",
    description:
      "Independent publisher of five deterministic regulatory and technical standards indexes: FIPS/FedRAMP, US Building Codes/AHJs, WaterCert, StipendFit, and STR Permit Index.",
    canonicalPath: "/",
    origin,
    activePath: "/",
    bodyHtml,
    jsonLd: {
      "@context": "https://schema.org",
      "@type": "Organization",
      name: "SpecVerify Media",
      url: origin,
      sameAs: SPECVERIFY_ORACLES.map((o) => o.url),
    },
  });
}

function renderHomeMarkdown(origin: string): string {
  const lines = [
    "# SpecVerify Media — Primary-Source Regulatory & Standards Indexes",
    "",
    `Canonical URL: ${origin}/`,
    `Last Verified: ${VERIFIED_AT}`,
    "",
    "SpecVerify Media publishes five specialized, primary-source technical and regulatory reference indexes engineered for deterministic lookup by humans and AI agents:",
    "",
    ...SPECVERIFY_ORACLES.map(
      (o) =>
        `- **${o.name}** (${o.url}) — ${o.summary} Coverage: ${o.coverage}.`
    ),
    "",
    "## Machine Interfaces",
    `- Combined MCP Server (Streamable HTTP, JSON-RPC 2.0): \`POST ${origin}/mcp\``,
    `- MCP Integration Guide: ${origin}/mcp-docs`,
    `- OpenAPI 3.1 Specification: ${origin}/openapi.json`,
    `- Directory Index: ${origin}/llms.txt`,
    `- FIPS/FedRAMP OpenAPI & MCP: https://fips.specverify.dev/openapi.json | https://fips.specverify.dev/mcp`,
    `- Building Codes OpenAPI & MCP: https://codes.specverify.dev/openapi.json | https://codes.specverify.dev/mcp`,
  ];
  return lines.join("\n") + "\n";
}

function renderMcpDocsHtml(origin: string): string {
  const bodyHtml = `
    <h1>SpecVerify Model Context Protocol (MCP) Documentation</h1>
    <p class="lead">Zero-authentication Streamable HTTP MCP endpoints (JSON-RPC 2.0) for querying live primary-source FedRAMP/FIPS 140-3 vendor compliance and US municipal building code adoption.</p>

    <div class="panel">
      <h2>Endpoints</h2>
      <table>
        <thead>
          <tr><th>Endpoint URL</th><th>Scope</th><th>Transport</th></tr>
        </thead>
        <tbody>
          <tr><td><code>POST ${escapeHtml(origin)}/mcp</code></td><td>Combined FIPS + Building Codes toolsets</td><td>Streamable HTTP (JSON-RPC 2.0)</td></tr>
          <tr><td><code>POST https://fips.specverify.dev/mcp</code></td><td>FedRAMP ${FIPS_META.fedramp_total}-product index, FIPS 140-3, GovRAMP, HIPAA BAA, Vanta/Drata CSV audit (<code>fips_audit_vendor_csv</code>), and diff ledger (<code>fips_get_changelog</code>)</td><td>Streamable HTTP (JSON-RPC 2.0)</td></tr>
          <tr><td><code>POST https://codes.specverify.dev/mcp</code></td><td>US city building codes (IBC/IRC/IECC/NEC), 50-state baselines, street-address resolution (<code>codes_lookup_address</code>), SolarAPP+ tools</td><td>Streamable HTTP (JSON-RPC 2.0)</td></tr>
        </tbody>
      </table>
    </div>

    <h2>1. Initialize Session</h2>
    <pre><code>curl -sS -X POST ${escapeHtml(origin)}/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'</code></pre>

    <h2>2. List Available Tools</h2>
    <pre><code>curl -sS -X POST ${escapeHtml(origin)}/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'</code></pre>

    <h2>3. Invoke a Tool</h2>
    <pre><code>curl -sS -X POST ${escapeHtml(origin)}/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fips_solve_requirements","arguments":{"fedramp":"high","fips":"validated"}}}'</code></pre>

    <h2>4. REST &amp; Markdown Alternatives</h2>
    <div class="panel">
      <p>Prefer plain HTTP GET/POST without JSON-RPC? Both sub-domains expose deterministic REST APIs with self-healing <code>400</code> validation responses (<code>did_you_mean</code> + <code>retry_url</code>) and full Markdown mirrors:</p>
      <ul>
        <li><code>GET https://fips.specverify.dev/api/v1/query</code> &middot; <code>GET /api/v1/solve</code> &middot; <code>POST /api/v1/compare</code> &middot; <code>POST /api/v1/grc-import</code> &middot; <code>GET /api/v1/diff</code></li>
        <li><code>GET https://codes.specverify.dev/api/v1/query</code> &middot; <code>GET /api/v1/solve</code> &middot; <code>POST /api/v1/compare</code> &middot; <code>GET /api/v1/address</code></li>
        <li>Send <code>Accept: text/markdown</code> or append <code>.md</code> to entity pages for token-efficient plain Markdown.</li>
      </ul>
    </div>
  `;

  return renderLayout({
    title: "MCP Documentation — SpecVerify Media",
    description:
      "Connect AI assistants and automation pipelines to SpecVerify's zero-auth Streamable HTTP MCP endpoints for FIPS 140-3, FedRAMP, and US building codes.",
    canonicalPath: "/mcp-docs",
    origin,
    activePath: "/mcp-docs",
    bodyHtml,
  });
}

function renderMcpDocsMarkdown(origin: string): string {
  return `# SpecVerify Model Context Protocol (MCP) Documentation

Zero-authentication Streamable HTTP MCP endpoints (JSON-RPC 2.0):

- Combined (FIPS + Building Codes): \`POST ${origin}/mcp\`
- FIPS & SaaS Compliance Only: \`POST https://fips.specverify.dev/mcp\`
- Municipal Building Codes Only: \`POST https://codes.specverify.dev/mcp\`

## Supported JSON-RPC 2.0 Methods
- \`initialize\` (returns protocolVersion \`2025-03-26\` and server capabilities)
- \`notifications/initialized\`
- \`ping\`
- \`tools/list\`
- \`tools/call\`

## Example: List Tools
\`\`\`bash
curl -sS -X POST ${origin}/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
\`\`\`

## REST & OpenAPI Alternatives
- Hub OpenAPI: ${origin}/openapi.json
- FIPS OpenAPI: https://fips.specverify.dev/openapi.json
- Building Codes OpenAPI: https://codes.specverify.dev/openapi.json
`;
}

function renderStaticPage(
  page: "about" | "privacy" | "terms" | "contact",
  origin: string,
  asMarkdown: boolean
): string {
  const pages: Record<
    "about" | "privacy" | "terms" | "contact",
    { title: string; description: string; heading: string; md: string; html: string }
  > = {
    about: {
      title: "About SpecVerify Media",
      description: "Editorial methodology, primary-source verification standards, and data architecture of SpecVerify Media.",
      heading: "About SpecVerify Media",
      md: `# About SpecVerify Media\n\nSpecVerify Media publishes structured, primary-source compliance and standards reference indexes.\n\n## Editorial Standards\n- Every compliance claim cites primary government, standards-body, or official vendor security documentation (FedRAMP Marketplace, NIST CMVP, FEMA BCAT, DOE BECP, NFPA, NREL SolarAPP+, NSF/WQA registries, municipal codes).\n- Unverified fields are explicitly labeled rather than inferred.\n- Every record carries an explicit \`verified_at\` ISO date (${VERIFIED_AT}).\n\n## Architecture\n- Zero client-side JavaScript on public reference pages.\n- Native HTML, Markdown (\`.md\` / \`Accept: text/markdown\`), JSON REST, and Streamable HTTP MCP parity.\n`,
      html: `
        <h1>About SpecVerify Media</h1>
        <div class="panel">
          <p>SpecVerify Media is an independent technical publisher focused on structured, primary-source compliance and regulatory data. Rather than burying verifiable requirements inside opaque blog posts, we compile normalized datasets from official registries and publish them simultaneously for human readers and automated workflows.</p>
          <h2>Verification Methodology</h2>
          <ul>
            <li><strong>Primary-source citations:</strong> Records trace directly to official registries (FedRAMP Marketplace GitHub dataset, NIST CMVP, DOE BECP, FEMA BCAT, NFPA, NREL SolarAPP+, NSF/WQA registries, and municipal code portals).</li>
            <li><strong>Explicit timestamps:</strong> Every dataset entry records its last verification date (<code>${VERIFIED_AT}</code>).</li>
            <li><strong>Zero dark patterns:</strong> Public reference tables, solvers, and MCP endpoints require no sign-up walls or client-side tracking scripts.</li>
          </ul>
        </div>
      `,
    },
    privacy: {
      title: "Privacy Policy — SpecVerify Media",
      description: "Privacy practices for SpecVerify Media properties, API endpoints, and MCP servers.",
      heading: "Privacy Policy",
      md: `# Privacy Policy — SpecVerify Media\n\nEffective Date: ${VERIFIED_AT}\n\n- SpecVerify public reference pages run with zero client-side JavaScript and set no advertising or cross-site tracking cookies.\n- Standard Cloudflare edge operational telemetry (HTTP status, path, user-agent class, latency) is used exclusively to maintain reliability and prevent abuse.\n- Optional early-access dossier interest submissions record only the parameters submitted to measure product demand.\n- Questions: editorial@specverify.dev\n`,
      html: `
        <h1>Privacy Policy</h1>
        <div class="panel">
          <p><strong>Effective Date:</strong> ${VERIFIED_AT}</p>
          <p>SpecVerify Media minimizes data collection by design:</p>
          <ul>
            <li><strong>No third-party ad trackers or cookies:</strong> Our reference pages ship zero client-side JavaScript and do not deploy advertising pixels or cross-site cookies.</li>
            <li><strong>Operational telemetry:</strong> Edge request metadata (requested path, HTTP status, user-agent category, and latency) is processed via Cloudflare Workers Observability strictly for uptime monitoring, rate-abuse prevention, and aggregate usage analytics.</li>
            <li><strong>No sale of personal data:</strong> SpecVerify Media does not sell personal information to third parties.</li>
            <li><strong>Contact:</strong> Reach us at <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a> for privacy inquiries.</li>
          </ul>
        </div>
      `,
    },
    terms: {
      title: "Terms of Use — SpecVerify Media",
      description: "Terms of use, informational disclaimers, and API/MCP usage policy for SpecVerify Media.",
      heading: "Terms of Use",
      md: `# Terms of Use — SpecVerify Media\n\nEffective Date: ${VERIFIED_AT}\n\n- **Informational Reference Only:** Data published across SpecVerify Media properties is provided for informational and engineering-research purposes. It does not constitute legal, regulatory, cryptographic certification, architectural, or tax advice.\n- **Verify Before Final Decisions:** Always confirm final procurement, permitting, or clinical compliance directly with the relevant vendor, Authority Having Jurisdiction (AHJ), or qualified counsel.\n- **Automated Access:** Responsible automated querying via our documented REST APIs, Markdown mirrors, and \`/mcp\` endpoints is explicitly permitted.\n`,
      html: `
        <h1>Terms of Use</h1>
        <div class="panel">
          <p><strong>Effective Date:</strong> ${VERIFIED_AT}</p>
          <ul>
            <li><strong>Informational Reference Only:</strong> All compliance matrices, FedRAMP/FIPS summaries, building code tables, and solver outputs are provided "as is" for research and pre-screening purposes. Nothing on SpecVerify Media constitutes legal, engineering-stamp, tax, or regulatory advice.</li>
            <li><strong>Primary-Source Confirmation:</strong> Municipal amendments, FedRAMP authorizations, and NIST CMVP certificates change over time. Always verify final requirements against the cited primary authority before signing contracts or submitting permit applications.</li>
            <li><strong>Machine Access:</strong> Programmatic access via documented REST endpoints, Markdown mirrors, and Streamable HTTP MCP is welcome at reasonable request rates. Automated vulnerability scanning and scraping of disallowed paths is prohibited.</li>
          </ul>
        </div>
      `,
    },
    contact: {
      title: "Contact — SpecVerify Media",
      description: "Submit data corrections, primary-source updates, or editorial inquiries to SpecVerify Media.",
      heading: "Contact SpecVerify Media",
      md: `# Contact SpecVerify Media\n\n- Data Corrections, Editorial, Security & Privacy: editorial@specverify.dev\n\nWhen reporting a compliance or building-code update, please include the primary-source URL (e.g. NIST CMVP certificate number, FedRAMP package ID, or municipal ordinance link) so our team can verify and update the index promptly.\n`,
      html: `
        <h1>Contact SpecVerify Media</h1>
        <div class="panel">
          <p>Spotted an updated municipal code adoption, a newly validated NIST FIPS 140-3 module, or a FedRAMP status change? We prioritize primary-source corrections.</p>
          <ul>
            <li><strong>Data Corrections, Editorial, Security &amp; Privacy:</strong> <a href="mailto:editorial@specverify.dev">editorial@specverify.dev</a></li>
          </ul>
          <p>Please include the authoritative primary-source URL (such as a FedRAMP Package ID, NIST CMVP certificate number, or municipal ordinance link) with any correction request.</p>
        </div>
      `,
    },
  };

  const entry = pages[page];
  if (asMarkdown) return entry.md;
  return renderLayout({
    title: entry.title,
    description: entry.description,
    canonicalPath: `/${page}`,
    origin,
    activePath: `/${page}`,
    bodyHtml: entry.html,
  });
}

export function buildHubLlmsFullTxt(origin: string): string {
  const oracleSections = SPECVERIFY_ORACLES.map((o) => {
    const lines = [
      `## ${o.name} (${o.domain})`,
      ``,
      `- **URL:** ${o.url}`,
      `- **Category:** ${o.category}`,
      `- **Status:** ${o.status}`,
      `- **Coverage:** ${o.coverage}`,
      `- **Summary:** ${o.summary}`,
      `- **llms.txt:** ${o.machineEndpoints.llms}`,
    ];
    if (o.machineEndpoints.openapi) {
      lines.push(`- **OpenAPI 3.1:** ${o.machineEndpoints.openapi}`);
    }
    if (o.machineEndpoints.mcp) {
      lines.push(`- **Streamable HTTP MCP:** POST ${o.machineEndpoints.mcp}`);
    }
    return lines.join("\n");
  }).join("\n\n---\n\n");

  return [
    `# SpecVerify Media — Complete Hub Reference Corpus`,
    ``,
    `> Verified: ${VERIFIED_AT} | Published Indexes: ${SPECVERIFY_ORACLES.length} | License: CC-BY-4.0`,
    `> Informational reference only; not legal, regulatory, cryptographic certification, or engineering advice.`,
    ``,
    `## Machine Discovery & Cryptographic Verification`,
    `- **Combined Streamable HTTP MCP Endpoint:** POST ${origin}/mcp`,
    `- **MCP Discovery Manifest:** ${origin}/.well-known/mcp.json`,
    `- **A2A Agent Card:** ${origin}/.well-known/agent-card.json`,
    `- **OpenAPI 3.1 Specification:** ${origin}/openapi.json`,
    `- **Public Ed25519 JWKS:** ${origin}/.well-known/specverify-jwks.json`,
    `- **Stateless Receipt Verifier:** ${origin}/verify`,
    `- **FIPS Complete Corpus:** https://fips.specverify.dev/llms-full.txt`,
    `- **Building Codes Complete Corpus:** https://codes.specverify.dev/llms-full.txt`,
    ``,
    `---`,
    ``,
    oracleSections,
    ``,
    `---`,
    ``,
    renderMcpDocsMarkdown(origin).trim(),
    ``,
  ].join("\n");
}

export function handleHubRequest(request: Request, url: URL, env: Env): Response {
  const origin = (env.HUB_ORIGIN || "https://specverify.dev").replace(/\/+$/, "");

  if (request.method !== "GET" && request.method !== "HEAD") {
    const headers = securityHeaders("application/json; charset=utf-8", "no-store");
    headers.set("Allow", "GET, HEAD");
    headers.set("Access-Control-Allow-Origin", "*");
    return new Response(
      JSON.stringify(
        {
          error: `Method ${request.method} not allowed on ${url.pathname}. Use GET or HEAD (or POST /mcp for JSON-RPC).`,
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["GET", "HEAD"],
          valid_endpoints: [
            "/",
            "/verify",
            "/mcp-docs",
            "/mcp",
            "/.well-known/mcp.json",
            "/.well-known/agent-card.json",
            "/.well-known/specverify-jwks.json",
            "/llms.txt",
            "/llms-full.txt",
            "/openapi.json",
          ],
          example_url: `${origin}/`,
          hint: "Use GET or HEAD for hub pages and discovery manifests, or POST /mcp for JSON-RPC 2.0 tool calls.",
        },
        null,
        2
      ),
      { status: 405, headers }
    );
  }
  const rawPath = url.pathname;
  const asMarkdown = wantsMarkdown(request, rawPath);
  const asJson = wantsJson(request);

  // Normalize .md suffix
  let normalized = rawPath.replace(/\/+$/, "") || "/";
  if (normalized === "/index.md") {
    normalized = "/";
  } else if (normalized.endsWith(".md")) {
    normalized = normalized.slice(0, -3) || "/";
  }

  const isMdMirror = rawPath.endsWith(".md");
  const routeCacheControl = isMdMirror ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED;

  if (normalized === "/") {
    if (asJson && !isMdMirror) {
      return new Response(
        JSON.stringify(
          {
            publisher: "SpecVerify Media",
            origin,
            verified_at: VERIFIED_AT,
            oracles: SPECVERIFY_ORACLES,
            mcp_endpoint: `${origin}/mcp`,
          },
          null,
          2
        ),
        {
          status: 200,
          headers: securityHeaders("application/json; charset=utf-8", routeCacheControl),
        }
      );
    }
    if (asMarkdown) {
      return new Response(renderHomeMarkdown(origin), {
        status: 200,
        headers: securityHeaders("text/markdown; charset=utf-8", routeCacheControl),
      });
    }
    return new Response(renderHomeHtml(origin), {
      status: 200,
      headers: securityHeaders("text/html; charset=utf-8", routeCacheControl),
    });
  }

  if (normalized === "/mcp-docs") {
    if (asMarkdown) {
      return new Response(renderMcpDocsMarkdown(origin), {
        status: 200,
        headers: securityHeaders("text/markdown; charset=utf-8", routeCacheControl),
      });
    }
    return new Response(renderMcpDocsHtml(origin), {
      status: 200,
      headers: securityHeaders("text/html; charset=utf-8", routeCacheControl),
    });
  }

  if (
    normalized === "/about" ||
    normalized === "/privacy" ||
    normalized === "/terms" ||
    normalized === "/contact"
  ) {
    const pageKey = normalized.slice(1) as "about" | "privacy" | "terms" | "contact";
    const body = renderStaticPage(pageKey, origin, asMarkdown);
    const contentType = asMarkdown ? "text/markdown; charset=utf-8" : "text/html; charset=utf-8";
    return new Response(body, {
      status: 200,
      headers: securityHeaders(contentType, routeCacheControl),
    });
  }

  if (asJson || rawPath.startsWith("/api/")) {
    const headers = securityHeaders("application/json; charset=utf-8", "no-store");
    headers.set("Access-Control-Allow-Origin", "*");
    return new Response(
      JSON.stringify(
        {
          error: `No page or endpoint exists at '${rawPath}' on ${origin}.`,
          code: "NOT_FOUND",
          path: rawPath,
          valid_endpoints: [
            "/",
            "/verify",
            "/mcp-docs",
            "/mcp",
            "/.well-known/mcp.json",
            "/.well-known/agent-card.json",
            "/.well-known/specverify-jwks.json",
            "/llms.txt",
            "/llms-full.txt",
            "/openapi.json",
          ],
          did_you_mean: ["/", "/mcp", "/verify", "/.well-known/mcp.json"],
          retry_url: `${origin}/`,
          example_url: `${origin}/.well-known/mcp.json`,
          hint: "Query /mcp (POST JSON-RPC 2.0), GET /.well-known/mcp.json for tools, or visit fips.specverify.dev / codes.specverify.dev for domain REST APIs.",
        },
        null,
        2
      ),
      { status: 404, headers }
    );
  }

  const notFoundBody = asMarkdown
    ? `# 404 Not Found\n\nNo page exists at \`${rawPath}\` on ${origin}.\n`
    : renderLayout({
        title: "404 Not Found — SpecVerify Media",
        description: "The requested page was not found on SpecVerify Media.",
        canonicalPath: "/",
        origin,
        activePath: "",
        bodyHtml: `<h1>404 — Page Not Found</h1><p class="lead">No page exists at <code>${escapeHtml(rawPath)}</code>.</p><p><a href="/">Return to SpecVerify Media &rarr;</a></p>`,
      });

  return new Response(notFoundBody, {
    status: 404,
    headers: securityHeaders(
      asMarkdown ? "text/markdown; charset=utf-8" : "text/html; charset=utf-8",
      "no-store"
    ),
  });
}

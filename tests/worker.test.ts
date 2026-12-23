import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import worker from "../src/index";
import type { Env } from "../src/discovery";

const TEST_ENV: Env = {
  HUB_ORIGIN: "https://specverify.dev",
  FIPS_ORIGIN: "https://fips.specverify.dev",
  CODES_ORIGIN: "https://codes.specverify.dev",
  INDEXNOW_KEY_HUB: "svh-indexnow-7a4e91c2b8f05d31a6e4",
  INDEXNOW_KEY_FIPS: "svf-indexnow-4c8b20e7d9a16f43b2c8",
  INDEXNOW_KEY_CODES: "svc-indexnow-9e1d53f4a7c28b60d5a9",
};

const REQUIRED_AI_BOTS = [
  "OAI-SearchBot",
  "ChatGPT-User",
  "PerplexityBot",
  "Perplexity-User",
  "ClaudeBot",
  "Claude-SearchBot",
  "Claude-User",
  "Google-Extended",
  "Bingbot",
];

async function fetchWorker(url: string, init?: RequestInit): Promise<Response> {
  return worker.fetch(new Request(url, init), TEST_ENV);
}

function assertSecurityHeaders(res: Response): void {
  expect(res.headers.get("Strict-Transport-Security")).toContain("max-age=31536000");
  expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  expect(res.headers.get("X-Frame-Options")).toBe("DENY");
  expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
}

function extractNavBlocks(html: string): string[] {
  const matches = html.match(/<nav\b[^>]*>[\s\S]*?<\/nav>/gi);
  return matches ?? [];
}

function assertCleanHumanNavAndZeroClientJs(html: string): void {
  const navBlocks = extractNavBlocks(html);
  expect(navBlocks.length).toBeGreaterThan(0);
  for (const nav of navBlocks) {
    expect(nav.toLowerCase()).not.toContain("llms.txt");
    expect(nav.toLowerCase()).not.toContain("buying oracle");
  }
  // Zero executable client-side JS (only JSON-LD structured data scripts are permitted)
  const scriptTags = html.match(/<script\b[^>]*>/gi) ?? [];
  for (const tag of scriptTags) {
    expect(tag.toLowerCase()).toContain('type="application/ld+json"');
  }
}

describe("SpecVerify Umbrella Hub (specverify.dev)", () => {
  it("redirects www.specverify.dev to apex specverify.dev with 301", async () => {
    const res = await fetchWorker("https://www.specverify.dev/mcp-docs?ref=test");
    expect(res.status).toBe(301);
    expect(res.headers.get("Location")).toBe("https://specverify.dev/mcp-docs?ref=test");
    assertSecurityHeaders(res);
  });

  it("serves 200 SSR HTML linking all 5 live SpecVerify properties with clean nav and 0 KB JS", async () => {
    const res = await fetchWorker("https://specverify.dev/");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/html");
    expect(res.headers.get("Vary")).toContain("Accept");
    expect(res.headers.get("Link")).toContain('rel="llms-txt"');
    expect(res.headers.get("Link")).toContain('rel="mcp-server"');
    assertSecurityHeaders(res);

    const html = await res.text();
    expect(html).toContain("watercertindex.com");
    expect(html).toContain("stipendfit.com");
    expect(html).toContain("strpermitindex.com");
    expect(html).toContain("fips.specverify.dev");
    expect(html).toContain("codes.specverify.dev");
    assertCleanHumanNavAndZeroClientJs(html);
  });

  it("supports Accept: text/markdown and .md mirrors on hub routes", async () => {
    const resAccept = await fetchWorker("https://specverify.dev/", {
      headers: { Accept: "text/markdown" },
    });
    expect(resAccept.status).toBe(200);
    expect(resAccept.headers.get("Content-Type")).toContain("text/markdown");
    expect(await resAccept.text()).toContain("SpecVerify Media");

    const resMd = await fetchWorker("https://specverify.dev/mcp-docs.md");
    expect(resMd.status).toBe(200);
    expect(resMd.headers.get("Content-Type")).toContain("text/markdown");
    expect(await resMd.text()).toContain("POST https://specverify.dev/mcp");
  });

  it("serves editorial hub pages (/about, /privacy, /terms, /contact, /mcp-docs) and inline favicons", async () => {
    for (const path of ["/about", "/privacy", "/terms", "/contact", "/mcp-docs"]) {
      const res = await fetchWorker(`https://specverify.dev${path}`);
      expect(res.status).toBe(200);
      assertSecurityHeaders(res);
      assertCleanHumanNavAndZeroClientJs(await res.text());
    }

    for (const iconPath of ["/favicon.svg", "/favicon.ico"]) {
      const res = await fetchWorker(`https://specverify.dev${iconPath}`);
      expect(res.status).toBe(200);
      expect(res.headers.get("Content-Type")).toContain("image/svg+xml");
      expect(await res.text()).toContain("<svg");
    }
  });

  it("supports ?host=fips and ?host=codes overrides on localhost", async () => {
    const fipsRes = await fetchWorker("http://localhost:8787/?host=fips");
    expect(fipsRes.status).toBe(200);
    expect((await fipsRes.text()).toLowerCase()).toContain("fedramp");

    const codesRes = await fetchWorker("http://localhost:8787/?host=codes");
    expect(codesRes.status).toBe(200);
    expect((await codesRes.text()).toLowerCase()).toContain("ibc");
  });
});

describe("Per-Host Discovery Endpoints (/robots.txt, /llms.txt, /openapi.json, /sitemap.xml, IndexNow)", () => {
  const hosts = [
    { origin: "https://specverify.dev", indexNowKey: TEST_ENV.INDEXNOW_KEY_HUB! },
    { origin: "https://fips.specverify.dev", indexNowKey: TEST_ENV.INDEXNOW_KEY_FIPS! },
    { origin: "https://codes.specverify.dev", indexNowKey: TEST_ENV.INDEXNOW_KEY_CODES! },
  ];

  for (const { origin, indexNowKey } of hosts) {
    it(`serves valid discovery files for ${origin}`, async () => {
      const robotsRes = await fetchWorker(`${origin}/robots.txt`);
      expect(robotsRes.status).toBe(200);
      assertSecurityHeaders(robotsRes);
      const robots = await robotsRes.text();
      for (const bot of REQUIRED_AI_BOTS) {
        expect(robots).toContain(`User-agent: ${bot}`);
      }
      expect(robots).toContain("Disallow: /dossier-request");
      expect(robots).toContain("Disallow: /go/");
      expect(robots).toContain(`Sitemap: ${origin}/sitemap.xml`);

      const llmsRes = await fetchWorker(`${origin}/llms.txt`);
      expect(llmsRes.status).toBe(200);
      const llms = await llmsRes.text();
      expect(llms).toContain(`${origin}/mcp`);
      expect(llms).toContain(`${origin}/openapi.json`);

      const openApiRes = await fetchWorker(`${origin}/openapi.json`);
      expect(openApiRes.status).toBe(200);
      const spec = (await openApiRes.json()) as { openapi: string; paths: Record<string, unknown> };
      expect(spec.openapi).toBe("3.1.0");
      expect(spec.paths["/mcp"]).toBeDefined();

      const sitemapRes = await fetchWorker(`${origin}/sitemap.xml`);
      expect(sitemapRes.status).toBe(200);
      expect(sitemapRes.headers.get("Content-Type")).toContain("application/xml");
      const xml = await sitemapRes.text();
      expect(xml).toContain("<urlset");
      expect(xml).toContain(`<loc>${origin}/</loc>`);
      expect(xml).not.toContain("/dossier-request");
      expect(xml).not.toContain("/go/");

      const indexNowRes = await fetchWorker(`${origin}/${indexNowKey}.txt`);
      expect(indexNowRes.status).toBe(200);
      expect((await indexNowRes.text()).trim()).toBe(indexNowKey);
    });
  }
});

describe("FIPS & SaaS Compliance Oracle (fips.specverify.dev)", () => {
  it("renders 200 SSR HTML homepage, /fedramp, /solver, /compare, /dossier-request with clean nav", async () => {
    const homeRes = await fetchWorker("https://fips.specverify.dev/");
    expect(homeRes.status).toBe(200);
    assertSecurityHeaders(homeRes);
    expect(homeRes.headers.get("Vary")).toContain("Accept");
    const html = await homeRes.text();
    expect(html).toContain("FedRAMP");
    expect(html).toContain("FIPS");
    assertCleanHumanNavAndZeroClientJs(html);

    for (const path of ["/fedramp", "/solver", "/compare", "/dossier-request", "/about"]) {
      const res = await fetchWorker(`https://fips.specverify.dev${path}`);
      expect(res.status).toBe(200);
      assertSecurityHeaders(res);
    }
  });

  it("serves vendor detail HTML, Accept: text/markdown, and .md mirror", async () => {
    const htmlRes = await fetchWorker("https://fips.specverify.dev/vendor/aws");
    expect(htmlRes.status).toBe(200);
    assertSecurityHeaders(htmlRes);
    expect((await htmlRes.text()).toLowerCase()).toContain("aws");

    const acceptMdRes = await fetchWorker("https://fips.specverify.dev/vendor/aws", {
      headers: { Accept: "text/markdown" },
    });
    expect(acceptMdRes.status).toBe(200);
    expect(acceptMdRes.headers.get("Content-Type")).toContain("text/markdown");

    const dotMdRes = await fetchWorker("https://fips.specverify.dev/vendor/aws.md");
    expect(dotMdRes.status).toBe(200);
    expect(dotMdRes.headers.get("Content-Type")).toContain("text/markdown");
    expect((await dotMdRes.text()).toLowerCase()).toContain("fips");
  });

  it("supports /api/v1/query, /api/v1/solve, POST /api/v1/compare, and self-healing 400 errors", async () => {
    const queryRes = await fetchWorker("https://fips.specverify.dev/api/v1/query?q=aws");
    expect(queryRes.status).toBe(200);
    assertSecurityHeaders(queryRes);
    const queryJson = (await queryRes.json()) as Record<string, unknown>;
    expect(JSON.stringify(queryJson).toLowerCase()).toContain("aws");

    const solveRes = await fetchWorker(
      "https://fips.specverify.dev/api/v1/solve?fedramp=high&format=compact"
    );
    expect(solveRes.status).toBe(200);
    const solveJson = (await solveRes.json()) as Record<string, unknown>;
    expect(solveJson).toHaveProperty("verified_at");

    const compareRes = await fetchWorker("https://fips.specverify.dev/api/v1/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vendors: ["aws", "azure"] }),
    });
    expect(compareRes.status).toBe(200);
    const compareJson = (await compareRes.json()) as Record<string, unknown>;
    expect(JSON.stringify(compareJson).toLowerCase()).toContain("aws");
    expect(JSON.stringify(compareJson).toLowerCase()).toContain("azure");

    // Self-healing 400 on invalid /api/v1/solve filter AND invalid /api/v1/compare vendor
    const badSolve = await fetchWorker("https://fips.specverify.dev/api/v1/solve?fedramp=ultra-mega");
    expect(badSolve.status).toBe(400);
    const badSolveJson = (await badSolve.json()) as { did_you_mean?: unknown; retry_url?: string };
    expect(badSolveJson.did_you_mean).toBeDefined();
    expect(badSolveJson.retry_url).toContain("/api/v1/solve");

    const badCompare = await fetchWorker("https://fips.specverify.dev/api/v1/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ vendors: ["not-a-real-vendor-slug"] }),
    });
    expect(badCompare.status).toBe(400);
    const badJson = (await badCompare.json()) as Record<string, unknown>;
    expect(JSON.stringify(badJson).toLowerCase()).toMatch(/did_you_mean|retry_url|error/);
  });
});

describe("Municipal Building Codes & AHJ Oracle (codes.specverify.dev)", () => {
  it("renders 200 SSR HTML homepage, /solver, /compare, /state/ca, /dossier-request with clean nav", async () => {
    const homeRes = await fetchWorker("https://codes.specverify.dev/");
    expect(homeRes.status).toBe(200);
    assertSecurityHeaders(homeRes);
    expect(homeRes.headers.get("Vary")).toContain("Accept");
    const html = await homeRes.text();
    expect(html).toContain("IBC");
    assertCleanHumanNavAndZeroClientJs(html);

    for (const path of ["/solver", "/compare", "/state/ca", "/dossier-request", "/about"]) {
      const res = await fetchWorker(`https://codes.specverify.dev${path}`);
      expect(res.status).toBe(200);
      assertSecurityHeaders(res);
    }
  });

  it("serves city detail HTML, Accept: text/markdown, and .md mirror", async () => {
    const sitemapText = await (await fetchWorker("https://codes.specverify.dev/sitemap.xml")).text();
    const cityMatch = sitemapText.match(/https:\/\/codes\.specverify\.dev(\/city\/[a-z0-9-]+)/);
    expect(cityMatch).not.toBeNull();
    const cityPath = cityMatch![1]!;

    const htmlRes = await fetchWorker(`https://codes.specverify.dev${cityPath}`);
    expect(htmlRes.status).toBe(200);
    assertSecurityHeaders(htmlRes);

    const acceptMdRes = await fetchWorker(`https://codes.specverify.dev${cityPath}`, {
      headers: { Accept: "text/markdown" },
    });
    expect(acceptMdRes.status).toBe(200);
    expect(acceptMdRes.headers.get("Content-Type")).toContain("text/markdown");

    const dotMdRes = await fetchWorker(`https://codes.specverify.dev${cityPath}.md`);
    expect(dotMdRes.status).toBe(200);
    expect(dotMdRes.headers.get("Content-Type")).toContain("text/markdown");
  });

  it("supports /api/v1/query, /api/v1/solve, POST /api/v1/compare, and self-healing 400 errors", async () => {
    const sitemapText = await (await fetchWorker("https://codes.specverify.dev/sitemap.xml")).text();
    const citySlugs = Array.from(
      sitemapText.matchAll(/https:\/\/codes\.specverify\.dev\/city\/([a-z0-9-]+)/g),
      (m) => m[1]!
    );
    expect(citySlugs.length).toBeGreaterThanOrEqual(2);
    const [cityA, cityB] = citySlugs;

    const queryRes = await fetchWorker(`https://codes.specverify.dev/api/v1/query?q=${cityA}`);
    expect(queryRes.status).toBe(200);
    assertSecurityHeaders(queryRes);

    const solveRes = await fetchWorker(
      `https://codes.specverify.dev/api/v1/solve?city=${cityA}&project_type=residential_solar&format=compact`
    );
    expect(solveRes.status).toBe(200);
    const solveJson = (await solveRes.json()) as Record<string, unknown>;
    expect(JSON.stringify(solveJson).toLowerCase()).toContain("solar");

    const compareRes = await fetchWorker("https://codes.specverify.dev/api/v1/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cities: [cityA, cityB] }),
    });
    expect(compareRes.status).toBe(200);

    // Self-healing 400 on unknown city
    const badSolve = await fetchWorker(
      "https://codes.specverify.dev/api/v1/solve?city=atlantis-underwater&project_type=residential_solar"
    );
    expect(badSolve.status).toBe(400);
    const badJson = (await badSolve.json()) as Record<string, unknown>;
    expect(JSON.stringify(badJson).toLowerCase()).toMatch(/did_you_mean|retry_url|error/);
  });
});

describe("Streamable HTTP MCP Endpoints (POST /mcp across all 3 hosts)", () => {
  async function rpc(origin: string, payload: Record<string, unknown>): Promise<Response> {
    return fetchWorker(`${origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...payload }),
    });
  }

  it("handles initialize, tools/list, and tools/call on fips, codes, and combined hub", async () => {
    // 1. initialize on all 3 hosts
    for (const origin of [
      "https://specverify.dev",
      "https://fips.specverify.dev",
      "https://codes.specverify.dev",
    ]) {
      const initRes = await rpc(origin, {
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {} },
      });
      expect(initRes.status).toBe(200);
      assertSecurityHeaders(initRes);
      const initJson = (await initRes.json()) as {
        jsonrpc: string;
        result: { protocolVersion: string; serverInfo: { name: string }; capabilities: { tools: unknown } };
      };
      expect(initJson.jsonrpc).toBe("2.0");
      expect(initJson.result.protocolVersion).toBe("2025-03-26");
      expect(initJson.result.capabilities.tools).toBeDefined();
    }

    // 2. tools/list counts and uniqueness
    const fipsList = (await (await rpc("https://fips.specverify.dev", { method: "tools/list" })).json()) as {
      result: { tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> };
    };
    const codesList = (await (await rpc("https://codes.specverify.dev", { method: "tools/list" })).json()) as {
      result: { tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> };
    };
    const hubList = (await (await rpc("https://specverify.dev", { method: "tools/list" })).json()) as {
      result: { tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> };
    };

    expect(fipsList.result.tools.length).toBeGreaterThan(0);
    expect(codesList.result.tools.length).toBeGreaterThan(0);
    expect(hubList.result.tools.length).toBe(
      fipsList.result.tools.length + codesList.result.tools.length
    );

    const uniqueHubNames = new Set(hubList.result.tools.map((t) => t.name));
    expect(uniqueHubNames.size).toBe(hubList.result.tools.length);

    // 3. tools/call with concrete arguments on fips, codes, and combined hub
    const fipsCallRes = await rpc("https://fips.specverify.dev", {
      method: "tools/call",
      params: { name: "fips_solve_requirements", arguments: { fedramp: "high", fips: "validated" } },
    });
    expect(fipsCallRes.status).toBe(200);
    const fipsCallJson = (await fipsCallRes.json()) as {
      result: { content: Array<{ type: string; text: string }>; isError?: boolean };
    };
    expect(fipsCallJson.result.isError).not.toBe(true);
    expect(fipsCallJson.result.content[0]?.type).toBe("text");
    expect(fipsCallJson.result.content[0]?.text.toLowerCase()).toContain("aws");

    const codesCallRes = await rpc("https://codes.specverify.dev", {
      method: "tools/call",
      params: {
        name: "codes_solve_project",
        arguments: { city: "san-francisco", project_type: "residential_solar" },
      },
    });
    expect(codesCallRes.status).toBe(200);
    const codesCallJson = (await codesCallRes.json()) as {
      result: { content: Array<{ type: string; text: string }>; isError?: boolean };
    };
    expect(codesCallJson.result.isError).not.toBe(true);
    expect(codesCallJson.result.content[0]?.type).toBe("text");
    expect(codesCallJson.result.content[0]?.text.toLowerCase()).toContain("san francisco");

    // Combined hub invokes both FIPS and Codes tools seamlessly
    const hubFipsCall = (await (
      await rpc("https://specverify.dev", {
        method: "tools/call",
        params: { name: "fips_query_vendors", arguments: { slug: "aws" } },
      })
    ).json()) as { result: { content: Array<{ type: string; text: string }>; isError?: boolean } };
    expect(hubFipsCall.result.isError).not.toBe(true);
    expect(hubFipsCall.result.content[0]?.text.toLowerCase()).toContain("aws");

    const hubCodesCall = (await (
      await rpc("https://specverify.dev", {
        method: "tools/call",
        params: { name: "codes_lookup_state", arguments: { state: "CA" } },
      })
    ).json()) as { result: { content: Array<{ type: string; text: string }>; isError?: boolean } };
    expect(hubCodesCall.result.isError).not.toBe(true);
    expect(hubCodesCall.result.content[0]?.text.toLowerCase()).toContain("california");

    // Unknown tool returns JSON-RPC -32602 with available_tools
    const unknownCall = (await (
      await rpc("https://specverify.dev", {
        method: "tools/call",
        params: { name: "nonexistent_tool", arguments: {} },
      })
    ).json()) as { error: { code: number; data: { available_tools: string[] } } };
    expect(unknownCall.error.code).toBe(-32602);
    expect(unknownCall.error.data.available_tools.length).toBe(hubList.result.tools.length);
  });

  it("handles CORS OPTIONS preflight and malformed JSON on /mcp", async () => {
    const optRes = await fetchWorker("https://specverify.dev/mcp", { method: "OPTIONS" });
    expect(optRes.status).toBe(204);
    expect(optRes.headers.get("Access-Control-Allow-Origin")).toBe("*");

    const badJsonRes = await fetchWorker("https://specverify.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    expect(badJsonRes.status).toBe(400);
    const parsed = (await badJsonRes.json()) as { error: { code: number } };
    expect(parsed.error.code).toBe(-32700);
  });
});

describe("Security: WAF 403 Probe Shielding & Real 404 (no-store)", () => {
  it("blocks vulnerability probes with pre-compute 403 across all hosts", async () => {
    const probePaths = ["/.env", "/wp-login.php", "/.git/config", "/xmlrpc.php", "/.aws/credentials"];
    const origins = [
      "https://specverify.dev",
      "https://www.specverify.dev",
      "https://fips.specverify.dev",
      "https://codes.specverify.dev",
    ];
    for (const origin of origins) {
      for (const path of probePaths) {
        const res = await fetchWorker(`${origin}${path}`);
        expect(res.status).toBe(403);
        expect(res.headers.get("Cache-Control")).toBe("no-store");
        assertSecurityHeaders(res);
      }
    }
  });

  it("returns real 404 with Cache-Control: no-store on missing slugs across all hosts", async () => {
    const missingUrls = [
      "https://specverify.dev/does-not-exist",
      "https://fips.specverify.dev/vendor/totally-fake-vendor-xyz",
      "https://fips.specverify.dev/fedramp/totally-fake-product-xyz",
      "https://codes.specverify.dev/city/totally-fake-city-xyz",
      "https://codes.specverify.dev/state/zz",
    ];
    for (const u of missingUrls) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(404);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      assertSecurityHeaders(res);
    }
  });
});

describe("Adversarial Audit Regressions: Aliases, Strict Param Validation, XSS, Caching, Bounds & Static Guards", () => {
  it("maps fips_140_3=required and natural aliases accurately on fips /api/v1/solve and MCP", async () => {
    const res = await fetchWorker(
      "https://fips.specverify.dev/api/v1/solve?fips_140_3=required&hipaa=required&format=compact"
    );
    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      query: { fips: string; hipaa: string };
      match_count: number;
      matches: Array<{ slug: string; fips_140_3: string; hipaa_baa: boolean }>;
    };
    expect(data.query.fips).toBe("validated");
    expect(data.query.hipaa).toBe("required");
    expect(data.match_count).toBeGreaterThan(0);
    expect(data.match_count).toBeLessThan(10);
    for (const m of data.matches) {
      expect(m.fips_140_3).toBe("validated");
      expect(m.hipaa_baa).toBe(true);
    }

    // Additional natural aliases: fips=required, fips_140_3=true, hipaa_baa=required, govramp=true
    const aliasRes = await fetchWorker(
      "https://fips.specverify.dev/api/v1/solve?fips=required&hipaa_baa=required&govramp=true&format=compact"
    );
    expect(aliasRes.status).toBe(200);
    const aliasData = (await aliasRes.json()) as {
      query: { fips: string; hipaa: string; govramp: string };
      matches: Array<{ fips_140_3: string; hipaa_baa: boolean }>;
    };
    expect(aliasData.query.fips).toBe("validated");
    expect(aliasData.query.hipaa).toBe("required");
    expect(aliasData.query.govramp).toBe("required");
    for (const m of aliasData.matches) {
      expect(m.fips_140_3).toBe("validated");
      expect(m.hipaa_baa).toBe(true);
    }

    // fips_140_3=true + govcloud_ok=true widens to govcloud_ok
    const govRes = await fetchWorker(
      "https://fips.specverify.dev/api/v1/solve?fips_140_3=true&govcloud_ok=true&hipaa=true&format=compact"
    );
    expect(govRes.status).toBe(200);
    const govData = (await govRes.json()) as {
      query: { fips: string };
      match_count: number;
    };
    expect(govData.query.fips).toBe("govcloud_ok");
    expect(govData.match_count).toBeGreaterThan(data.match_count);

    // HEAD works with 200; POST returns 405 no-store
    const headRes = await fetchWorker("https://fips.specverify.dev/api/v1/solve?fips_140_3=required", {
      method: "HEAD",
    });
    expect(headRes.status).toBe(200);
    const postRes = await fetchWorker("https://fips.specverify.dev/api/v1/solve", { method: "POST" });
    expect(postRes.status).toBe(405);
    expect(postRes.headers.get("Cache-Control")).toBe("no-store");

    // MCP fips_solve_requirements also honors fips_140_3 boolean alias
    const mcpRes = await fetchWorker("https://fips.specverify.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "fips_solve_requirements",
          arguments: { fips_140_3: true, hipaa_baa: "required", compact: true },
        },
      }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpJson = (await mcpRes.json()) as { result: { content: Array<{ text: string }> } };
    const toolPayload = JSON.parse(mcpJson.result.content[0]!.text) as {
      query: { fips: string; hipaa: string };
      matches: Array<{ fips_140_3: string }>;
    };
    expect(toolPayload.query.fips).toBe("validated");
    expect(toolPayload.query.hipaa).toBe("required");
    expect(toolPayload.matches.length).toBe(data.match_count);
  });

  it("rejects unrecognized query params with self-healing 400 (never silently ignores) on both fips and codes", async () => {
    const unknownCases = [
      "https://fips.specverify.dev/api/v1/solve?fips_level=strict&hipaa=required",
      "https://fips.specverify.dev/api/v1/query?slug=aws&unknown_flag=true",
      "https://codes.specverify.dev/api/v1/solve?city=austin&bogus_filter=yes",
      "https://codes.specverify.dev/api/v1/query?solar_unknown=true",
    ];
    for (const u of unknownCases) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(400);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      assertSecurityHeaders(res);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body).toHaveProperty("did_you_mean");
      expect(body).toHaveProperty("valid_params");
      expect(body).toHaveProperty("retry_url");
      expect(body).toHaveProperty("unknown_params");
    }

    // Codes aliases & solarapp=pilot work cleanly; invalid solarapp returns 400
    const codesAlias = await fetchWorker(
      "https://codes.specverify.dev/api/v1/solve?jurisdiction=nyc&type=solar&format=compact"
    );
    expect(codesAlias.status).toBe(200);
    const codesAliasJson = (await codesAlias.json()) as { project_type: string; jurisdiction: string };
    expect(codesAliasJson.project_type).toBe("residential_solar");
    expect(codesAliasJson.jurisdiction.toLowerCase()).toContain("new york");

    const pilotRes = await fetchWorker("https://codes.specverify.dev/api/v1/query?solarapp=pilot");
    expect(pilotRes.status).toBe(200);
    const badSolarRes = await fetchWorker("https://codes.specverify.dev/api/v1/query?solarapp=maybe");
    expect(badSolarRes.status).toBe(400);
    expect(badSolarRes.headers.get("Cache-Control")).toBe("no-store");
  });

  it("escapes XSS payloads across all HTML routes reflecting user query/form/path params", async () => {
    const xss = '"><script>alert(1)</script><img src=x onerror=alert(1)>';
    const enc = encodeURIComponent(xss);
    const textareaXss = encodeURIComponent("</textarea><script>alert(1)</script>");

    const htmlUrls = [
      `https://fips.specverify.dev/solver?q=${enc}`,
      `https://fips.specverify.dev/solver?fips=${enc}`,
      `https://fips.specverify.dev/fedramp?q=${enc}`,
      `https://fips.specverify.dev/compare?vendors=${enc}`,
      `https://fips.specverify.dev/dossier-request?org=${enc}&email=${enc}&notes=${textareaXss}`,
      `https://fips.specverify.dev/${enc}`,
      `https://codes.specverify.dev/solver?city=${enc}`,
      `https://codes.specverify.dev/compare?cities=${enc}`,
      `https://codes.specverify.dev/${enc}`,
      `https://specverify.dev/${enc}`,
    ];

    for (const u of htmlUrls) {
      const res = await fetchWorker(u);
      const html = await res.text();
      expect(html).not.toContain("<script>alert(1)</script>");
      expect(html).not.toContain("onerror=alert(1)>");
      assertSecurityHeaders(res);
    }

    // Also test POST /dossier-request XSS escaping on codes.specverify.dev
    const postDossier = await fetchWorker("https://codes.specverify.dev/dossier-request", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `city=${enc}&address=${enc}&project_type=${enc}`,
    });
    expect(postDossier.status).toBe(200);
    expect(postDossier.headers.get("Cache-Control")).toBe("no-store");
    const postHtml = await postDossier.text();
    expect(postHtml).not.toContain("<script>alert(1)</script>");
    expect(postHtml).not.toContain("onerror=alert(1)>");
  });

  it("enforces Cache-Control s-maxage=3600, Vary, Link headers, working /index.md mirrors, no-store on /dossier-request, and broad WAF 403", async () => {
    const cacheablePages = [
      "https://specverify.dev/",
      "https://specverify.dev/about",
      "https://fips.specverify.dev/",
      "https://fips.specverify.dev/vendor/aws",
      "https://codes.specverify.dev/",
      "https://codes.specverify.dev/city/austin",
      "https://codes.specverify.dev/state/ca",
    ];
    for (const u of cacheablePages) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toContain("s-maxage=3600");
      expect(res.headers.get("Vary")).toContain("Accept");
      expect(res.headers.get("Link")).toContain('rel="alternate"; type="text/markdown"');
      expect(res.headers.get("Link")).toContain('rel="llms-txt"');
      expect(res.headers.get("Link")).toContain('rel="mcp-server"');
      assertSecurityHeaders(res);
      assertCleanHumanNavAndZeroClientJs(await res.text());
    }

    // Advertised /index.md mirrors must return 200 text/markdown on all 3 hosts
    for (const origin of [
      "https://specverify.dev",
      "https://fips.specverify.dev",
      "https://codes.specverify.dev",
    ]) {
      const mdRes = await fetchWorker(`${origin}/index.md`);
      expect(mdRes.status).toBe(200);
      expect(mdRes.headers.get("Content-Type")).toContain("text/markdown");
      expect(mdRes.headers.get("Cache-Control")).toContain("s-maxage=3600");
    }

    // /dossier-request must be no-store + noindex across both fips and codes
    for (const u of [
      "https://fips.specverify.dev/dossier-request",
      "https://codes.specverify.dev/dossier-request",
    ]) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(res.headers.get("X-Robots-Tag")).toContain("noindex");
      const html = await res.text();
      expect(html).toContain('name="robots"');
      expect(html).toContain("noindex");
    }

    // Broad WAF 403 probe coverage including /wp-json, /foo.php/bar, and percent-encoded /%2eenv
    for (const p of ["/wp-json", "/wp-signup.php", "/index.php/evil", "/%2eenv", "/%2egit/config"]) {
      const res = await fetchWorker(`https://fips.specverify.dev${p}`);
      expect(res.status).toBe(403);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      assertSecurityHeaders(res);
    }
  });

  it("blocks open redirects, prototype pollution on ?fields= and /compare, huge bodies, and malformed JSON with clean 400", async () => {
    // www redirect normalizes leading double slashes (never open redirect)
    const redir = await fetchWorker("https://www.specverify.dev//evil.com?next=https://evil.com");
    expect(redir.status).toBe(301);
    expect(redir.headers.get("Location")).toBe("https://specverify.dev/evil.com?next=https://evil.com");

    // Prototype pollution attempts on ?fields= rejected with 400
    for (const u of [
      "https://fips.specverify.dev/api/v1/query?fields=__proto__,constructor,prototype",
      "https://fips.specverify.dev/api/v1/solve?fields=constructor,toString",
      "https://codes.specverify.dev/api/v1/query?fields=__proto__,constructor",
      "https://codes.specverify.dev/api/v1/solve?city=austin&fields=prototype,constructor",
    ]) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(400);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
    }

    // Valid allowlisted ?fields= works cleanly
    const fipsFields = await fetchWorker(
      "https://fips.specverify.dev/api/v1/query?slug=aws&fields=slug,vendor,fips_140_3_status"
    );
    expect(fipsFields.status).toBe(200);
    const fipsFieldsJson = (await fipsFields.json()) as { vendor: Record<string, unknown> };
    expect(Object.keys(fipsFieldsJson.vendor).sort()).toEqual(["fips_140_3_status", "slug", "vendor"]);

    const codesFields = await fetchWorker(
      "https://codes.specverify.dev/api/v1/query?city=austin&fields=slug,city,state"
    );
    expect(codesFields.status).toBe(200);
    const codesFieldsJson = (await codesFields.json()) as { cities: Array<Record<string, unknown>> };
    expect(codesFieldsJson.cities.length).toBe(1);
    expect(Object.keys(codesFieldsJson.cities[0]!).sort()).toEqual(["city", "slug", "state"]);

    // Prototype keys in city/state lookup return clean 404
    for (const u of [
      "https://codes.specverify.dev/city/constructor",
      "https://codes.specverify.dev/city/__proto__",
      "https://codes.specverify.dev/state/constructor",
    ]) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(404);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
    }

    // Malformed JSON, huge bodies, prototype keys, duplicates, non-strings on POST /api/v1/compare
    const hugeBody = JSON.stringify({ vendors: ["aws", "azure"], pad: "x".repeat(25000) });
    for (const [url, body] of [
      ["https://fips.specverify.dev/api/v1/compare", "{malformed"],
      ["https://fips.specverify.dev/api/v1/compare", hugeBody],
      ["https://fips.specverify.dev/api/v1/compare", JSON.stringify({ vendors: ["__proto__", "constructor"] })],
      ["https://fips.specverify.dev/api/v1/compare", JSON.stringify({ vendors: [123, {}] })],
      ["https://codes.specverify.dev/api/v1/compare", "{malformed"],
      ["https://codes.specverify.dev/api/v1/compare", hugeBody],
      ["https://codes.specverify.dev/api/v1/compare", JSON.stringify({ cities: ["austin", "austin"] })],
      ["https://codes.specverify.dev/api/v1/compare", JSON.stringify({ cities: ["__proto__", "constructor"] })],
      ["https://codes.specverify.dev/api/v1/compare", JSON.stringify({ cities: [null, 42] })],
      ["https://specverify.dev/mcp", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", pad: "a".repeat(70000) })],
    ] as const) {
      const res = await fetchWorker(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
      });
      expect(res.status).toBe(400);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      assertSecurityHeaders(res);
    }
  });

  it("full-tree static guard: src/ contains zero dangerous eval/DOM sinks or executable <script> tags", () => {
    const srcDir = path.resolve(process.cwd(), "src");
    const files = fs.readdirSync(srcDir).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThanOrEqual(7);
    for (const file of files) {
      const content = fs.readFileSync(path.join(srcDir, file), "utf8");
      expect(content).not.toMatch(/\beval\s*\(/);
      expect(content).not.toMatch(/\bnew\s+Function\s*\(/);
      expect(content).not.toContain("dangerouslySetInnerHTML");
      expect(content).not.toContain("innerHTML");
      const scriptMatches = content.match(/<script\b[^>]*>/gi) ?? [];
      for (const tag of scriptMatches) {
        expect(tag.toLowerCase()).toContain('type="application/ld+json"');
      }
    }
  });
});

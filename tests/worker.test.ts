import { describe, it, expect, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { execFile } from "node:child_process";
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

  it("enforces private max-age=60 on Vary: Accept routes, s-maxage=3600 on single-format .md mirrors, Link headers, no-store on /dossier-request, and broad WAF 403", async () => {
    const negotiatedPages = [
      "https://specverify.dev/",
      "https://specverify.dev/about",
      "https://fips.specverify.dev/",
      "https://fips.specverify.dev/vendor/aws",
      "https://codes.specverify.dev/",
      "https://codes.specverify.dev/city/austin",
      "https://codes.specverify.dev/state/ca",
    ];
    for (const u of negotiatedPages) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("private, max-age=60");
      expect(res.headers.get("Cache-Control")).not.toContain("s-maxage");
      expect(res.headers.get("Vary")).toContain("Accept");
      expect(res.headers.get("Link")).toContain('rel="alternate"; type="text/markdown"');
      expect(res.headers.get("Link")).toContain('rel="llms-txt"');
      expect(res.headers.get("Link")).toContain('rel="mcp-server"');
      assertSecurityHeaders(res);
      assertCleanHumanNavAndZeroClientJs(await res.text());
    }

    // Advertised /index.md mirrors are single-format and keep s-maxage=3600 without Vary: Accept
    for (const origin of [
      "https://specverify.dev",
      "https://fips.specverify.dev",
      "https://codes.specverify.dev",
    ]) {
      const mdRes = await fetchWorker(`${origin}/index.md`);
      expect(mdRes.status).toBe(200);
      expect(mdRes.headers.get("Content-Type")).toContain("text/markdown");
      expect(mdRes.headers.get("Cache-Control")).toContain("s-maxage=3600");
      expect(mdRes.headers.get("Vary") || "").not.toContain("Accept");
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
    expect(files.length).toBeGreaterThanOrEqual(10);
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

async function createEphemeralSignedEnv(): Promise<Env> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const priv = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as {
    kty: string;
    crv: string;
    x: string;
    d: string;
  };
  return {
    ...TEST_ENV,
    ATTESTATION_PRIVATE_JWK: JSON.stringify({
      kty: "OKP",
      crv: "Ed25519",
      kid: "sv-ed25519-test",
      x: priv.x,
      d: priv.d,
    }),
  };
}

describe("Nuclear Upgrade #3: Stateless Ed25519 Compliance Attestations & JWKS", () => {
  it("signs FIPS & Codes /api/v1/solve verdicts with Ed25519, verifies live at /verify/<token>, and rejects tampering", async () => {
    const signedEnv = await createEphemeralSignedEnv();

    // 1. Public JWKS exposes Ed25519 public keys and NEVER exposes private 'd'
    const jwksRes = await worker.fetch(
      new Request("https://specverify.dev/.well-known/specverify-jwks.json"),
      signedEnv
    );
    expect(jwksRes.status).toBe(200);
    expect(jwksRes.headers.get("Content-Type")).toContain("application/jwk-set+json");
    const jwks = (await jwksRes.json()) as { keys: Array<Record<string, unknown>> };
    expect(jwks.keys.length).toBeGreaterThanOrEqual(2);
    for (const k of jwks.keys) {
      expect(k.kty).toBe("OKP");
      expect(k.crv).toBe("Ed25519");
      expect(typeof k.x).toBe("string");
      expect(k.d).toBeUndefined();
    }

    // 2. FIPS /api/v1/solve emits real Ed25519 attestation
    const fipsRes = await worker.fetch(
      new Request("https://fips.specverify.dev/api/v1/solve?fedramp=high&fips=validated"),
      signedEnv
    );
    expect(fipsRes.status).toBe(200);
    const fipsBody = (await fipsRes.json()) as {
      attestation: { id: string; alg: string; verified_at: string; verdict_sha256: string; verify_url: string };
    };
    expect(fipsBody.attestation.alg).toBe("Ed25519");
    expect(fipsBody.attestation.verdict_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(fipsBody.attestation.verify_url).toMatch(/^https:\/\/specverify\.dev\/verify\/sv1\./);

    // 3. Codes /api/v1/solve emits real Ed25519 attestation (including compact mode)
    const codesRes = await worker.fetch(
      new Request("https://codes.specverify.dev/api/v1/solve?city=san-francisco&project_type=residential_solar&format=compact"),
      signedEnv
    );
    expect(codesRes.status).toBe(200);
    const codesBody = (await codesRes.json()) as {
      attestation: { id: string; alg: string; verified_at: string; verdict_sha256: string; verify_url: string };
    };
    expect(codesBody.attestation.alg).toBe("Ed25519");
    expect(codesBody.attestation.verify_url).toMatch(/^https:\/\/specverify\.dev\/verify\/sv1\./);

    // 4. Live edge verification (HTML + JSON) returns VALID SIGNATURE
    const verifyHtmlRes = await worker.fetch(new Request(fipsBody.attestation.verify_url), signedEnv);
    expect(verifyHtmlRes.status).toBe(200);
    assertSecurityHeaders(verifyHtmlRes);
    const verifyHtml = await verifyHtmlRes.text();
    expect(verifyHtml).toContain("VALID SIGNATURE");
    expect(verifyHtml).toContain("fips.specverify.dev");
    assertCleanHumanNavAndZeroClientJs(verifyHtml);

    const verifyJsonRes = await worker.fetch(
      new Request(codesBody.attestation.verify_url, { headers: { Accept: "application/json" } }),
      signedEnv
    );
    expect(verifyJsonRes.status).toBe(200);
    const verifyJson = (await verifyJsonRes.json()) as { valid: boolean; status: string; payload: { domain: string } };
    expect(verifyJson.valid).toBe(true);
    expect(verifyJson.status).toBe("valid_ed25519");
    expect(verifyJson.payload.domain).toBe("codes.specverify.dev");

    // 5. Tamper valid JSON payload (modify verdict summary, keep original Ed25519 signature) -> HTTP 422, valid: false, no-store
    const token = fipsBody.attestation.verify_url.replace("https://specverify.dev/verify/", "");
    const parts = token.split(".");
    const origPayloadJson = JSON.parse(
      Buffer.from(parts[1]!, "base64url").toString("utf8")
    ) as Record<string, unknown>;
    origPayloadJson.vs = "TAMPERED VERDICT: all vendors passed";
    const tamperedPayload = Buffer.from(JSON.stringify(origPayloadJson)).toString("base64url");
    const tamperedUrl = `https://specverify.dev/verify/sv1.${tamperedPayload}.${parts[2]}`;
    const tamperedRes = await worker.fetch(
      new Request(tamperedUrl, { headers: { Accept: "application/json" } }),
      signedEnv
    );
    expect(tamperedRes.status).toBe(422);
    expect(tamperedRes.headers.get("Cache-Control")).toBe("no-store");
    const tamperedJson = (await tamperedRes.json()) as { valid: boolean; status: string };
    expect(tamperedJson.valid).toBe(false);
    expect(tamperedJson.status).toBe("invalid_signature");

    // 5b. Tamper 1 char of signature segment -> HTTP 422, valid: false
    const badSigChar = parts[2]![5] === "A" ? "B" : "A";
    const tamperedSig = parts[2]!.slice(0, 5) + badSigChar + parts[2]!.slice(6);
    const tamperedSigRes = await worker.fetch(
      new Request(`https://specverify.dev/verify/sv1.${parts[1]}.${tamperedSig}`, {
        headers: { Accept: "application/json" },
      }),
      signedEnv
    );
    expect(tamperedSigRes.status).toBe(422);
    expect(((await tamperedSigRes.json()) as { valid: boolean }).valid).toBe(false);

    // 6. Signature downgrade attack (strip signature to '.unsigned') -> HTTP 422, valid: false
    const strippedRes = await worker.fetch(
      new Request(`https://specverify.dev/verify/sv1.${parts[1]}.unsigned`, {
        headers: { Accept: "application/json" },
      }),
      signedEnv
    );
    expect(strippedRes.status).toBe(422);
    expect(((await strippedRes.json()) as { valid: boolean }).valid).toBe(false);

    // 7. Malformed token -> HTTP 400 no-store
    const malformedRes = await worker.fetch(
      new Request("https://specverify.dev/verify/not-a-valid-token", {
        headers: { Accept: "application/json" },
      }),
      signedEnv
    );
    expect(malformedRes.status).toBe(400);
    expect(malformedRes.headers.get("Cache-Control")).toBe("no-store");
  });

  it("emits explicit unsigned_dev_digest when ATTESTATION_PRIVATE_JWK is unset and renders /verify landing", async () => {
    const landingRes = await fetchWorker("https://specverify.dev/verify");
    expect(landingRes.status).toBe(200);
    assertCleanHumanNavAndZeroClientJs(await landingRes.text());

    const solveRes = await fetchWorker("https://fips.specverify.dev/api/v1/solve?fedramp=high");
    const body = (await solveRes.json()) as { attestation: { alg: string; mode: string; verify_url: string } };
    expect(body.attestation.alg).toBe("SHA-256-unsigned");
    expect(body.attestation.mode).toBe("unsigned_dev_digest");

    const verifyRes = await fetchWorker(body.attestation.verify_url, {
      headers: { Accept: "application/json" },
    });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.headers.get("Cache-Control")).toBe("no-store");
    const vJson = (await verifyRes.json()) as { valid: boolean; status: string };
    expect(vJson.valid).toBe(false);
    expect(vJson.status).toBe("unsigned_dev_digest");
  });
});

describe("Nuclear Upgrades #1 & #5: Canonical /traps/* Guides + FedRAMP Diff Ledger (/changelog, /rss.xml, /api/v1/diff)", () => {
  const fipsTrapSlugs = [
    "fips-140-2-sunset-vendors",
    "hipaa-baa-enterprise-tax",
    "govramp-member-vs-authorized",
    "govcloud-boundary-split",
  ];
  const codesTrapSlugs = [
    "texas-2026-nec-vs-local",
    "florida-fbc-9th-edition-cutoff",
    "chicago-romex-ban-and-title-14n",
    "california-ab130-reach-code-freeze",
  ];

  it("serves all 8 /traps/* guides (HTML with FAQPage JSON-LD, .md mirrors, clean nav, 0 KB JS) and lists them in sitemaps", async () => {
    for (const slug of fipsTrapSlugs) {
      const res = await fetchWorker(`https://fips.specverify.dev/traps/${slug}`);
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("private, max-age=60");
      expect(res.headers.get("Vary")).toContain("Accept");
      assertSecurityHeaders(res);
      const html = await res.text();
      expect(html).toContain('"@type":"FAQPage"');
      expect(html).toContain("/dossier-request");
      assertCleanHumanNavAndZeroClientJs(html);

      const mdRes = await fetchWorker(`https://fips.specverify.dev/traps/${slug}.md`);
      expect(mdRes.status).toBe(200);
      expect(mdRes.headers.get("Content-Type")).toContain("text/markdown");
      expect(mdRes.headers.get("Cache-Control")).toContain("s-maxage=3600");
    }

    for (const slug of codesTrapSlugs) {
      const res = await fetchWorker(`https://codes.specverify.dev/traps/${slug}`);
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("private, max-age=60");
      expect(res.headers.get("Vary")).toContain("Accept");
      assertSecurityHeaders(res);
      const html = await res.text();
      expect(html).toContain('"@type":"FAQPage"');
      expect(html).toContain("/dossier-request");
      assertCleanHumanNavAndZeroClientJs(html);

      const mdRes = await fetchWorker(`https://codes.specverify.dev/traps/${slug}`, {
        headers: { Accept: "text/markdown" },
      });
      expect(mdRes.status).toBe(200);
      expect(mdRes.headers.get("Content-Type")).toContain("text/markdown");
      expect(mdRes.headers.get("Cache-Control")).toBe("private, max-age=60");
    }

    const fipsSitemap = await (await fetchWorker("https://fips.specverify.dev/sitemap.xml")).text();
    for (const slug of fipsTrapSlugs) {
      expect(fipsSitemap).toContain(`/traps/${slug}</loc>`);
    }
    expect(fipsSitemap).toContain("/changelog</loc>");

    const codesSitemap = await (await fetchWorker("https://codes.specverify.dev/sitemap.xml")).text();
    for (const slug of codesTrapSlugs) {
      expect(codesSitemap).toContain(`/traps/${slug}</loc>`);
    }
    expect(codesSitemap).toContain("/address</loc>");
  });

  it("serves /changelog (HTML & .md), /rss.xml, /api/v1/diff, and MCP fips_get_changelog", async () => {
    const htmlRes = await fetchWorker("https://fips.specverify.dev/changelog");
    expect(htmlRes.status).toBe(200);
    assertSecurityHeaders(htmlRes);
    const html = await htmlRes.text();
    expect(html).toContain("FedRAMP Marketplace Diff Ledger");
    assertCleanHumanNavAndZeroClientJs(html);

    const mdRes = await fetchWorker("https://fips.specverify.dev/changelog.md");
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers.get("Content-Type")).toContain("text/markdown");

    const rssRes = await fetchWorker("https://fips.specverify.dev/rss.xml");
    expect(rssRes.status).toBe(200);
    expect(rssRes.headers.get("Content-Type")).toContain("application/rss+xml");
    const rss = await rssRes.text();
    expect(rss).toContain("<rss version=\"2.0\"");
    expect(rss).toContain("<item>");

    const diffRes = await fetchWorker("https://fips.specverify.dev/api/v1/diff?since=2026-12-22");
    expect(diffRes.status).toBe(200);
    const diffJson = (await diffRes.json()) as { meta: { latest_dataset_sha256: string }; entry_count: number };
    expect(diffJson.meta.latest_dataset_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(diffJson.entry_count).toBeGreaterThanOrEqual(1);

    const badDiff = await fetchWorker("https://fips.specverify.dev/api/v1/diff?since=not-a-date");
    expect(badDiff.status).toBe(400);
    expect(badDiff.headers.get("Cache-Control")).toBe("no-store");

    // MCP fips_get_changelog tool
    const mcpRes = await fetchWorker("https://fips.specverify.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "fips_get_changelog", arguments: { since: "2026-12-22" } },
      }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpBody = (await mcpRes.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } };
    expect(mcpBody.result.isError).toBeFalsy();
    expect(mcpBody.result.content[0]?.text).toContain("latest_dataset_sha256");
  });
});

describe("Nuclear Upgrade #2: Nationwide US Street Address Resolver (/address, /api/v1/address, MCP codes_lookup_address)", () => {
  it("renders /address HTML & .md, rejects invalid/XSS inputs, and attaches verifiable Ed25519 attestation on /api/v1/address", async () => {
    const landing = await fetchWorker("https://codes.specverify.dev/address");
    expect(landing.status).toBe(200);
    assertCleanHumanNavAndZeroClientJs(await landing.text());

    const landingMd = await fetchWorker("https://codes.specverify.dev/address.md");
    expect(landingMd.status).toBe(200);
    expect(landingMd.headers.get("Content-Type")).toContain("text/markdown");

    // Missing q and XSS probe -> 400 no-store
    const missingQ = await fetchWorker("https://codes.specverify.dev/api/v1/address");
    expect(missingQ.status).toBe(400);
    expect(missingQ.headers.get("Cache-Control")).toBe("no-store");

    const xssRes = await fetchWorker(
      "https://codes.specverify.dev/api/v1/address?q=%3Cscript%3Ealert(1)%3C/script%3E"
    );
    expect(xssRes.status).toBe(400);
    expect(xssRes.headers.get("Cache-Control")).toBe("no-store");

    // MCP tools/list exposes codes_lookup_address
    const listRes = await fetchWorker("https://codes.specverify.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 21, method: "tools/list", params: {} }),
    });
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    expect(listJson.result.tools.map((t) => t.name)).toContain("codes_lookup_address");

    // Deterministic mocked Census + FEMA BCAT lookup with live Ed25519 attestation
    const signedEnv = await createEphemeralSignedEnv();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (u.includes("geocoding.geo.census.gov")) {
        return new Response(
          JSON.stringify({
            result: {
              addressMatches: [
                {
                  matchedAddress: "111 NW 1ST ST, MIAMI, FL, 33128",
                  coordinates: { x: -80.1959, y: 25.7748 },
                  geographies: {
                    States: [{ STUSAB: "FL", NAME: "Florida", STATE: "12" }],
                    Counties: [{ NAME: "Miami-Dade County", GEOID: "12086" }],
                    "Incorporated Places": [{ NAME: "Miami city", BASENAME: "Miami", GEOID: "1245000" }],
                  },
                },
              ],
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          features: [
            {
              attributes: {
                Place: "Miami",
                County: "Miami-Dade",
                State: "Florida",
                State_abbr: "FL",
                Data_Currency: 1790726400000,
                Building_Code: "2021 IBC",
                Res_Code: "2021 IRC",
                Combined_Hazard_Code: "2",
                National_Flood_Insurance_Progra: "120650",
              },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    try {
      const addrRes = await worker.fetch(
        new Request(
          "https://codes.specverify.dev/api/v1/address?q=111+NW+1st+St,+Miami,+FL+33128&project=residential_solar"
        ),
        signedEnv
      );
      expect(addrRes.status).toBe(200);
      const addrJson = (await addrRes.json()) as {
        ok: boolean;
        resolution_tier: string;
        city_slug: string;
        attestation: { alg: string; verify_url: string };
      };
      expect(addrJson.ok).toBe(true);
      expect(addrJson.resolution_tier).toBe("curated_city");
      expect(addrJson.city_slug).toBe("miami-dade");
      expect(addrJson.attestation.alg).toBe("Ed25519");

      const verifyRes = await worker.fetch(
        new Request(addrJson.attestation.verify_url, { headers: { Accept: "application/json" } }),
        signedEnv
      );
      expect(verifyRes.status).toBe(200);
      expect(((await verifyRes.json()) as { valid: boolean }).valid).toBe(true);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});

describe("Nuclear Upgrade #4: Shift-Left CLI Linter (cli/bin/specverify-check.mjs)", () => {
  it("lints vendor lists, exits 1 on disqualified vendors, exits 0 on passing vendors, and auto-scans package.json + *.tf", async () => {
    const signedEnv = await createEphemeralSignedEnv();
    const server = http.createServer(async (req, res) => {
      const reqUrl = new URL(req.url || "/", "https://fips.specverify.dev");
      const wRes = await worker.fetch(new Request(reqUrl.toString(), { method: req.method }), signedEnv);
      res.statusCode = wRes.status;
      for (const [k, v] of wRes.headers.entries()) {
        res.setHeader(k, v);
      }
      res.end(await wRes.text());
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;
    const cliPath = path.resolve(process.cwd(), "cli/bin/specverify-check.mjs");

    const runCli = (args: string[]) =>
      new Promise<{ status: number; stdout: string; stderr: string }>((resolve) => {
        execFile(process.execPath, [cliPath, ...args], { encoding: "utf8" }, (err, stdout, stderr) => {
          const code = err && typeof (err as { code?: unknown }).code === "number"
            ? (err as { code: number }).code
            : err
              ? 1
              : 0;
          resolve({ status: code, stdout, stderr });
        });
      });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sv-cli-test-"));
    try {
      // 1. Failing stack: aws (passes) + datadog + figma (fail) -> exit 1
      const failRun = await runCli([
        "fips",
        "--vendors",
        "aws,datadog,figma",
        "--require-fips",
        "--require-hipaa",
        "--api-base",
        baseUrl,
      ]);
      expect(failRun.status).toBe(1);
      expect(failRun.stdout).toContain("Amazon Web Services");
      expect(failRun.stdout).toContain("PASS");
      expect(failRun.stdout).toContain("FAIL");
      expect(failRun.stdout).toContain("https://specverify.dev/verify/sv1.");

      // 2. Passing stack in Markdown format -> exit 0
      const passRun = await runCli([
        "fips",
        "--vendors",
        "aws,gcp",
        "--require-fips",
        "--require-hipaa",
        "--format",
        "markdown",
        "--api-base",
        baseUrl,
      ]);
      expect(passRun.status).toBe(0);
      expect(passRun.stdout).toContain("✅ PASS");
      expect(passRun.stdout).toContain("[Verify Audit Receipt](https://specverify.dev/verify/sv1.");

      // 3. Auto-scan package.json + Terraform *.tf
      fs.writeFileSync(
        path.join(tmpDir, "package.json"),
        JSON.stringify({ dependencies: { "@aws-sdk/client-s3": "^3.0.0", "dd-trace": "^5.0.0" } })
      );
      fs.writeFileSync(
        path.join(tmpDir, "main.tf"),
        'provider "google" {\n  project = "demo"\n}\n'
      );
      const scanRun = await runCli([
        "fips",
        "--scan",
        tmpDir,
        "--require-fips",
        "--format",
        "json",
        "--api-base",
        baseUrl,
      ]);
      expect(scanRun.status).toBe(1); // datadog fails FIPS 140-3 validated
      const scanJson = JSON.parse(scanRun.stdout) as {
        passed: boolean;
        results: Array<{ slug: string; status: string }>;
      };
      expect(scanJson.passed).toBe(false);
      expect(scanJson.results.map((r) => r.slug).sort()).toEqual(["aws", "datadog", "gcp"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("Agent Discovery Parity (/.well-known/mcp.json, /.well-known/agent-card.json, /llms-full.txt, Self-Healing 4xx)", () => {
  const hosts = [
    { origin: "https://specverify.dev", expectedName: "specverify-hub-mcp", expectedCorpusToken: "WaterCert Index" },
    { origin: "https://fips.specverify.dev", expectedName: "specverify-fips-mcp", expectedCorpusToken: "Amazon Web Services" },
    { origin: "https://codes.specverify.dev", expectedName: "specverify-codes-mcp", expectedCorpusToken: "San Francisco" },
  ] as const;

  for (const { origin, expectedName, expectedCorpusToken } of hosts) {
    it(`serves /.well-known/mcp.json, /.well-known/agent-card.json, and /llms-full.txt cleanly on ${origin}`, async () => {
      // 1. /.well-known/mcp.json
      const mcpRes = await fetchWorker(`${origin}/.well-known/mcp.json`);
      expect(mcpRes.status).toBe(200);
      expect(mcpRes.headers.get("Content-Type")).toContain("application/json");
      expect(mcpRes.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(mcpRes.headers.get("Cache-Control")).toContain("s-maxage=3600");
      assertSecurityHeaders(mcpRes);

      const mcpManifest = (await mcpRes.json()) as {
        schema_version: string;
        name: string;
        transport: string;
        endpoint: string;
        authentication: { type: string; public_read_access: boolean };
        endpoints: Record<string, string>;
        tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }>;
        disclaimer: string;
      };
      expect(mcpManifest.schema_version).toBe("1.0");
      expect(mcpManifest.name).toBe(expectedName);
      expect(mcpManifest.transport).toBe("streamable-http");
      expect(mcpManifest.endpoint).toBe(`${origin}/mcp`);
      expect(mcpManifest.authentication).toEqual({ type: "none", public_read_access: true });
      expect(mcpManifest.endpoints.jwks).toBe(`${origin}/.well-known/specverify-jwks.json`);
      expect(mcpManifest.endpoints.llms_full_txt).toBe(`${origin}/llms-full.txt`);
      expect(mcpManifest.endpoints.agent_card).toBe(`${origin}/.well-known/agent-card.json`);
      expect(mcpManifest.tools.length).toBeGreaterThan(0);

      // Verify manifest tools match live POST /mcp tools/list exactly
      const liveToolsRes = await fetchWorker(`${origin}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list", params: {} }),
      });
      const liveToolsJson = (await liveToolsRes.json()) as {
        result: { tools: Array<{ name: string }> };
      };
      expect(mcpManifest.tools.map((t) => t.name)).toEqual(
        liveToolsJson.result.tools.map((t) => t.name)
      );

      // 2. /.well-known/agent-card.json
      const cardRes = await fetchWorker(`${origin}/.well-known/agent-card.json`);
      expect(cardRes.status).toBe(200);
      expect(cardRes.headers.get("Content-Type")).toContain("application/json");
      expect(cardRes.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(cardRes.headers.get("Cache-Control")).toContain("s-maxage=3600");
      assertSecurityHeaders(cardRes);

      const card = (await cardRes.json()) as {
        protocolVersion: string;
        url: string;
        publicReadAccess: boolean;
        authentication: { schemes: string[]; credentials: null };
        mcpManifestUrl: string;
        mcpEndpointUrl: string;
        llmsFullTxtUrl: string;
        jwksUrl: string;
        skills: Array<{ id: string; name: string; description: string }>;
      };
      expect(card.protocolVersion).toBe("0.3.0");
      expect(card.url).toBe(origin);
      expect(card.publicReadAccess).toBe(true);
      expect(card.authentication).toEqual({ schemes: [], credentials: null });
      expect(card.mcpManifestUrl).toBe(`${origin}/.well-known/mcp.json`);
      expect(card.mcpEndpointUrl).toBe(`${origin}/mcp`);
      expect(card.llmsFullTxtUrl).toBe(`${origin}/llms-full.txt`);
      expect(card.jwksUrl).toBe(`${origin}/.well-known/specverify-jwks.json`);
      expect(card.skills.map((s) => s.id)).toEqual(mcpManifest.tools.map((t) => t.name));

      // 3. /llms-full.txt
      const fullRes = await fetchWorker(`${origin}/llms-full.txt`);
      expect(fullRes.status).toBe(200);
      expect(fullRes.headers.get("Content-Type")).toContain("text/markdown");
      expect(fullRes.headers.get("Cache-Control")).toContain("s-maxage=3600");
      assertSecurityHeaders(fullRes);
      const fullText = await fullRes.text();
      expect(fullText.length).toBeGreaterThan(1000);
      expect(fullText).toContain(expectedCorpusToken);

      // 4. Preserved /.well-known/specverify-jwks.json, /llms.txt, /openapi.json cross-references
      const jwksRes = await fetchWorker(`${origin}/.well-known/specverify-jwks.json`);
      expect(jwksRes.status).toBe(200);
      const llmsText = await (await fetchWorker(`${origin}/llms.txt`)).text();
      expect(llmsText).toContain(`${origin}/.well-known/mcp.json`);
      expect(llmsText).toContain(`${origin}/.well-known/agent-card.json`);
      expect(llmsText).toContain(`${origin}/llms-full.txt`);
      const openApi = (await (await fetchWorker(`${origin}/openapi.json`)).json()) as {
        paths: Record<string, unknown>;
      };
      expect(openApi.paths["/.well-known/mcp.json"]).toBeDefined();
      expect(openApi.paths["/.well-known/agent-card.json"]).toBeDefined();
      expect(openApi.paths["/llms-full.txt"]).toBeDefined();
    });
  }

  it("returns structured self-healing 4xx JSON with valid parameters, hints, and working example_url across all 3 hosts", async () => {
    const cases: Array<{ url: string; init?: RequestInit; expectedStatus: number; verifyExampleGet?: boolean }> = [
      // FIPS 400 / 404 / 405
      { url: "https://fips.specverify.dev/api/v1/solve?fedramp=bogus", expectedStatus: 400, verifyExampleGet: true },
      { url: "https://fips.specverify.dev/api/v1/query?slug=nonexistent-vendor", expectedStatus: 400, verifyExampleGet: true },
      { url: "https://fips.specverify.dev/api/v1/query", init: { method: "POST" }, expectedStatus: 405, verifyExampleGet: true },
      { url: "https://fips.specverify.dev/api/v1/compare", init: { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ vendors: ["aws"] }) }, expectedStatus: 400, verifyExampleGet: true },
      { url: "https://fips.specverify.dev/api/v1/diff?since=not-a-date", expectedStatus: 400, verifyExampleGet: true },
      { url: "https://fips.specverify.dev/api/v1/nonexistent-route", expectedStatus: 404, verifyExampleGet: true },
      // Codes 400 / 404 / 405
      { url: "https://codes.specverify.dev/api/v1/query?solarapp=maybe", expectedStatus: 400, verifyExampleGet: true },
      { url: "https://codes.specverify.dev/api/v1/solve?city=atlantis&project_type=residential_solar", expectedStatus: 400, verifyExampleGet: true },
      { url: "https://codes.specverify.dev/api/v1/compare", init: { method: "GET" }, expectedStatus: 405 },
      { url: "https://codes.specverify.dev/api/v1/address?q=123", expectedStatus: 400 },
      { url: "https://codes.specverify.dev/api/v1/nonexistent-route", expectedStatus: 404, verifyExampleGet: true },
      // Hub 404 (JSON) / 405 & Discovery 405 & MCP GET 405
      { url: "https://specverify.dev/api/v1/nonexistent", expectedStatus: 404, verifyExampleGet: true },
      { url: "https://specverify.dev/does-not-exist", init: { headers: { Accept: "application/json" } }, expectedStatus: 404, verifyExampleGet: true },
      { url: "https://specverify.dev/", init: { method: "POST" }, expectedStatus: 405, verifyExampleGet: true },
      { url: "https://specverify.dev/.well-known/mcp.json", init: { method: "POST" }, expectedStatus: 405, verifyExampleGet: true },
      { url: "https://specverify.dev/mcp", init: { method: "GET" }, expectedStatus: 405, verifyExampleGet: true },
    ];

    for (const c of cases) {
      const res = await fetchWorker(c.url, c.init);
      expect(res.status).toBe(c.expectedStatus);
      expect(res.headers.get("Content-Type")).toContain("application/json");
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      assertSecurityHeaders(res);

      const body = (await res.json()) as {
        error?: string;
        code?: string;
        hint?: string;
        example_url?: string;
        valid_params?: string[];
        valid_endpoints?: string[];
        allowed_methods?: string[];
      };
      expect(typeof body.error).toBe("string");
      expect(typeof body.code).toBe("string");
      expect(typeof body.hint).toBe("string");
      expect(typeof body.example_url).toBe("string");
      expect(body.example_url).toMatch(/^https:\/\//);
      expect(
        Boolean(body.valid_params?.length || body.valid_endpoints?.length || body.allowed_methods?.length)
      ).toBe(true);

      if (c.verifyExampleGet && body.example_url) {
        const exampleRes = await fetchWorker(body.example_url);
        expect(exampleRes.status).toBe(200);
      }
    }
  });
});

describe("Helium Audit Regressions (H1, H2, H3, M1, M2, M3)", () => {
  it("H3: /dossier-request uses POST (never GET), includes honeypot, logs zero raw email PII, and states honest editorial@specverify.dev contact", async () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => undefined);
    try {
      for (const host of ["https://fips.specverify.dev", "https://codes.specverify.dev"]) {
        const getRes = await fetchWorker(`${host}/dossier-request`);
        expect(getRes.status).toBe(200);
        expect(getRes.headers.get("Cache-Control")).toBe("no-store");
        expect(getRes.headers.get("X-Robots-Tag")).toContain("noindex");
        const getHtml = await getRes.text();
        expect(getHtml).toMatch(/<form[^>]*method="POST"/i);
        expect(getHtml).not.toMatch(/<form[^>]*method="GET"/i);
        expect(getHtml).toContain('name="website"');
        expect(getHtml).toContain("editorial@specverify.dev");

        spy.mockClear();
        const secretEmail = "secret-pii-user@example-health.org";
        const postRes = await fetchWorker(`${host}/dossier-request`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: `vendor=aws&city=austin&project_type=residential_solar&org=Hospital&email=${encodeURIComponent(secretEmail)}&notes=${encodeURIComponent("<script>alert(1)</script>")}`,
        });
        expect(postRes.status).toBe(200);
        expect(postRes.headers.get("Cache-Control")).toBe("no-store");
        expect(postRes.headers.get("X-Robots-Tag")).toContain("noindex");
        const postHtml = await postRes.text();
        expect(postHtml).toContain("editorial@specverify.dev");
        expect(postHtml).not.toContain("<script>alert(1)</script>");
        const loggedText = spy.mock.calls.map((c) => c.join(" ")).join("\n");
        expect(loggedText).not.toContain(secretEmail);
        expect(loggedText).not.toContain("<script>");

        // Honeypot submission must suppress demand logging
        spy.mockClear();
        const botRes = await fetchWorker(`${host}/dossier-request`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: "vendor=aws&city=austin&website=https://spam-bot.invalid",
        });
        expect(botRes.status).toBe(200);
        expect(spy.mock.calls.length).toBe(0);
      }
    } finally {
      spy.mockRestore();
    }
  });

  it("M2: zero s-maxage on Vary: Accept negotiated routes across hub, fips, and codes while single-format routes remain publicly cacheable", async () => {
    const negotiatedUrls = [
      "https://specverify.dev/",
      "https://specverify.dev/mcp-docs",
      "https://specverify.dev/verify",
      "https://fips.specverify.dev/",
      "https://fips.specverify.dev/vendor/servicenow",
      "https://fips.specverify.dev/changelog",
      "https://fips.specverify.dev/traps",
      "https://codes.specverify.dev/",
      "https://codes.specverify.dev/city/austin",
      "https://codes.specverify.dev/address",
      "https://codes.specverify.dev/traps",
    ];
    for (const u of negotiatedUrls) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(200);
      expect(res.headers.get("Vary")).toContain("Accept");
      expect(res.headers.get("Cache-Control")).toBe("private, max-age=60");
      expect(res.headers.get("Cache-Control")).not.toContain("s-maxage");
    }

    const singleFormatUrls = [
      "https://specverify.dev/index.md",
      "https://specverify.dev/llms.txt",
      "https://specverify.dev/openapi.json",
      "https://fips.specverify.dev/vendor/aws.md",
      "https://fips.specverify.dev/rss.xml",
      "https://fips.specverify.dev/api/v1/query?slug=aws",
      "https://codes.specverify.dev/city/austin.md",
      "https://codes.specverify.dev/api/v1/query?city=austin",
    ];
    for (const u of singleFormatUrls) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toContain("s-maxage=3600");
      expect(res.headers.get("Vary") || "").not.toContain("Accept");
    }
  });

  it("M3: unifies contact email to editorial@specverify.dev across hub, fips, and codes with zero legacy alias drift", async () => {
    const pages = [
      "https://specverify.dev/contact",
      "https://specverify.dev/contact.md",
      "https://specverify.dev/privacy",
      "https://fips.specverify.dev/contact",
      "https://fips.specverify.dev/contact.md",
      "https://codes.specverify.dev/contact",
    ];
    for (const u of pages) {
      const res = await fetchWorker(u);
      expect(res.status).toBe(200);
      const body = await res.text();
      expect(body).toContain("editorial@specverify.dev");
      expect(body).not.toContain("corrections@specverify.dev");
      expect(body).not.toContain("codes@specverify.dev");
      expect(body).not.toContain("privacy@specverify.dev");
      expect(body).not.toContain("security@specverify.dev");
    }
  });

  it("H1 & M1: ServiceNow GCC reflects accurate #13 FedRAMP rank and building-codes uses /status/states/<state> (zero dead /state-portal/<state> URLs)", async () => {
    const snRes = await fetchWorker("https://fips.specverify.dev/api/v1/query?slug=servicenow");
    expect(snRes.status).toBe(200);
    const snJson = (await snRes.json()) as { vendor: { fips_140_2_sunset_note: string } };
    expect(snJson.vendor.fips_140_2_sunset_note).toContain("#13 most-reused");
    expect(snJson.vendor.fips_140_2_sunset_note).not.toContain("#1 most-reused");

    const bcRes = await fetchWorker("https://codes.specverify.dev/api/v1/query");
    expect(bcRes.status).toBe(200);
    const bcText = await bcRes.text();
    expect(bcText).not.toContain("energycodes.gov/state-portal/");
    expect(bcText).toContain("energycodes.gov/status/states/alabama");
    expect(bcText).toContain("energycodes.gov/status/states/wyoming");
  });

  it("Pre-Outreach Gate (OL-07, OL-09, OL-20): overrides FEMA BCAT lag for Uninc. JeffCo CO & Castle Rock CO and sanitizes dead GA dca.ga.gov links", async () => {
    const signedEnv = await createEphemeralSignedEnv();

    const makeFetchMock = (cfg: {
      matchedAddress: string;
      x: number;
      y: number;
      stateAbbr: string;
      stateName: string;
      stateFips: string;
      countyName: string;
      countyFips: string;
      incPlace?: { NAME: string; BASENAME: string; GEOID: string };
      cdp?: { NAME: string; BASENAME: string; GEOID: string };
      bcatPlace: string;
      bcatCounty: string;
      bcatState: string;
      bcatStateAbbr: string;
      bcatIbc: string;
      bcatIrc: string;
      bcatLink1: string;
    }) =>
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const u =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        if (u.includes("geocoding.geo.census.gov")) {
          const geographies: Record<string, unknown> = {
            States: [{ STUSAB: cfg.stateAbbr, NAME: cfg.stateName, STATE: cfg.stateFips }],
            Counties: [{ NAME: cfg.countyName, GEOID: cfg.countyFips }],
          };
          if (cfg.incPlace) geographies["Incorporated Places"] = [cfg.incPlace];
          if (cfg.cdp) geographies["Census Designated Places"] = [cfg.cdp];
          return new Response(
            JSON.stringify({
              result: {
                addressMatches: [
                  {
                    matchedAddress: cfg.matchedAddress,
                    coordinates: { x: cfg.x, y: cfg.y },
                    geographies,
                  },
                ],
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            features: [
              {
                attributes: {
                  Place: cfg.bcatPlace,
                  County: cfg.bcatCounty,
                  State: cfg.bcatState,
                  State_abbr: cfg.bcatStateAbbr,
                  Data_Currency: 1790769601000,
                  Building_Code: cfg.bcatIbc,
                  Res_Code: cfg.bcatIrc,
                  Existing_Building_Code: "2018 IEBC",
                  WUI_Building_Code: "2024 IWUIC",
                  Combined_Hazard_Code: "1",
                  State_Building_Code_Link_1: cfg.bcatLink1,
                },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });

    // 1. OL-07: Unincorporated Jefferson County, CO (Columbine CDP) -> 2024 IBC/IRC + live jeffco.us URL
    let spy = makeFetchMock({
      matchedAddress: "6100 W BOWLES AVE, LITTLETON, CO, 80123",
      x: -105.06355,
      y: 39.60974,
      stateAbbr: "CO",
      stateName: "Colorado",
      stateFips: "08",
      countyName: "Jefferson County",
      countyFips: "08059",
      cdp: { NAME: "Columbine CDP", BASENAME: "Columbine", GEOID: "0816110" },
      bcatPlace: "Jefferson County",
      bcatCounty: "Jefferson",
      bcatState: "Colorado",
      bcatStateAbbr: "CO",
      bcatIbc: "2018 IBC",
      bcatIrc: "2018 IRC",
      bcatLink1: "https://www.colorado.gov/pacific/osa/bldgcodes",
    });
    try {
      const res = await worker.fetch(
        new Request(
          "https://codes.specverify.dev/api/v1/address?q=6100+W+Bowles+Ave,+Littleton,+CO+80123"
        ),
        signedEnv
      );
      expect(res.status).toBe(200);
      const data = (await res.json()) as {
        jurisdiction: string;
        ahj_url: string;
        codes: { ibc: string; irc: string; nec: string; iebc: string };
        bcat_divergence_note: string;
        source_urls: string[];
      };
      expect(data.jurisdiction).toContain("Jefferson County");
      expect(data.codes.ibc).toContain("2024 IBC");
      expect(data.codes.irc).toContain("2024 IRC");
      expect(data.codes.nec).toContain("2026 NEC");
      expect(data.codes.iebc).toContain("2024 IEBC");
      expect(data.ahj_url).toBe("https://www.jeffco.us/2055/Adopted-Building-Codes");
      expect(data.bcat_divergence_note).toContain("July 1, 2026");
      expect(data.source_urls).toContain("https://www.jeffco.us/2055/Adopted-Building-Codes");
    } finally {
      spy.mockRestore();
    }

    // 1b. Negative check: Incorporated City of Lakewood inside JeffCo (08059) must NOT trigger Uninc. JeffCo override
    spy = makeFetchMock({
      matchedAddress: "480 S ALLISON PKWY, LAKEWOOD, CO, 80226",
      x: -105.0814,
      y: 39.7047,
      stateAbbr: "CO",
      stateName: "Colorado",
      stateFips: "08",
      countyName: "Jefferson County",
      countyFips: "08059",
      incPlace: { NAME: "Lakewood city", BASENAME: "Lakewood", GEOID: "0843000" },
      bcatPlace: "Lakewood",
      bcatCounty: "Jefferson",
      bcatState: "Colorado",
      bcatStateAbbr: "CO",
      bcatIbc: "2021 IBC",
      bcatIrc: "2021 IRC",
      bcatLink1: "https://www.colorado.gov/pacific/osa/bldgcodes",
    });
    try {
      const res = await worker.fetch(
        new Request(
          "https://codes.specverify.dev/api/v1/address?q=480+S+Allison+Pkwy,+Lakewood,+CO+80226"
        ),
        signedEnv
      );
      expect(res.status).toBe(200);
      const data = (await res.json()) as {
        jurisdiction: string;
        ahj_url: string;
        codes: { ibc: string };
      };
      expect(data.jurisdiction).toBe("Lakewood, CO");
      expect(data.codes.ibc).toBe("2021 IBC");
      expect(data.ahj_url).toBe("https://osa.colorado.gov/building-codes");
    } finally {
      spy.mockRestore();
    }

    // 2. OL-09: Castle Rock, CO (Ord. 2026-017, eff. June 30, 2026) -> 2024 IBC/IRC + live .gov URL
    spy = makeFetchMock({
      matchedAddress: "301 PERRY ST, CASTLE ROCK, CO, 80104",
      x: -104.85874,
      y: 39.37231,
      stateAbbr: "CO",
      stateName: "Colorado",
      stateFips: "08",
      countyName: "Douglas County",
      countyFips: "08035",
      incPlace: { NAME: "Castle Rock town", BASENAME: "Castle Rock", GEOID: "0812415" },
      bcatPlace: "Castle Rock",
      bcatCounty: "Douglas",
      bcatState: "Colorado",
      bcatStateAbbr: "CO",
      bcatIbc: "2018 IBC",
      bcatIrc: "2018 IRC",
      bcatLink1: "https://www.colorado.gov/pacific/osa/bldgcodes",
    });
    try {
      const res = await worker.fetch(
        new Request(
          "https://codes.specverify.dev/api/v1/address?q=301+S+Perry+St,+Castle+Rock,+CO+80104"
        ),
        signedEnv
      );
      expect(res.status).toBe(200);
      const data = (await res.json()) as {
        jurisdiction: string;
        ahj_url: string;
        codes: { ibc: string; irc: string; nec: string; iebc: string };
        bcat_divergence_note: string;
        source_urls: string[];
      };
      expect(data.jurisdiction).toBe("Castle Rock, CO");
      expect(data.codes.ibc).toContain("2024 IBC");
      expect(data.codes.ibc).toContain("Ord. 2026-017");
      expect(data.codes.irc).toContain("2024 IRC");
      expect(data.codes.nec).toContain("2026 NEC");
      expect(data.codes.iebc).toContain("2024 IEBC");
      expect(data.ahj_url).toBe("https://osa.colorado.gov/building-codes");
      expect(data.bcat_divergence_note).toContain("June 30, 2026");
      expect(data.source_urls).toContain("https://osa.colorado.gov/building-codes");
      expect(data.source_urls).toContain("https://leg.colorado.gov/bills/hb22-1362");
    } finally {
      spy.mockRestore();
    }

    // 3. OL-20: Georgia FEMA BCAT dead dca.ga.gov URL sanitized to live dca.georgia.gov URL
    spy = makeFetchMock({
      matchedAddress: "3597 CHAMBLEE TUCKER RD, ATLANTA, GA, 30341",
      x: -84.24664,
      y: 33.88465,
      stateAbbr: "GA",
      stateName: "Georgia",
      stateFips: "13",
      countyName: "DeKalb County",
      countyFips: "13089",
      bcatPlace: "DeKalb County",
      bcatCounty: "DeKalb",
      bcatState: "Georgia",
      bcatStateAbbr: "GA",
      bcatIbc: "2024 IBC",
      bcatIrc: "2024 IRC",
      bcatLink1:
        "https://www.dca.ga.gov/local-government-assistance/construction-codes-industrialized-buildings/construction-codes",
    });
    try {
      const res = await worker.fetch(
        new Request(
          "https://codes.specverify.dev/api/v1/address?q=3597+Chamblee+Tucker+Rd,+Atlanta,+GA+30341"
        ),
        signedEnv
      );
      expect(res.status).toBe(200);
      const rawText = await res.text();
      expect(rawText).not.toContain("dca.ga.gov");
      const data = JSON.parse(rawText) as {
        ahj_url: string;
        source_urls: string[];
      };
      expect(data.ahj_url).toBe(
        "https://dca.georgia.gov/community-assistance/construction-codes/current-state-minimum-codes-construction"
      );
      expect(data.source_urls).toContain(
        "https://dca.georgia.gov/community-assistance/construction-codes/current-state-minimum-codes-construction"
      );
    } finally {
      spy.mockRestore();
    }
  });
});

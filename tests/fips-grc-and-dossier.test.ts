import { describe, expect, it } from "vitest";
import worker from "../src/index";
import {
  FIPS_DOSSIER_PRICE_CENTS,
  handleFipsCheckoutPost,
  handleFipsDeliverDossierRequest,
  handleFipsStripeWebhook,
  signFipsFreeCookieToken,
  verifyFipsFreeCookieToken,
} from "../src/fips-dossier";
import { SAMPLE_VANTA_CSV } from "../src/fips-grc-import";
import saasDataRaw from "../data/saas-compliance.json";
import fedrampDataRaw from "../data/fedramp-index.json";
import type { FedrampProduct, SaasVendor } from "../src/fips";

const VENDORS = saasDataRaw as SaasVendor[];
const VENDOR_BY_SLUG = new Map(VENDORS.map((v) => [v.slug, v]));
const FEDRAMP_BY_ID = new Map(
  (fedrampDataRaw as { products: FedrampProduct[] }).products.map((p) => [p.id, p])
);

async function fetchWorker(
  url: string,
  init?: RequestInit,
  env?: Record<string, string | undefined>
): Promise<Response> {
  return worker.fetch(new Request(url, init), env ?? {});
}

async function signStripeHeader(body: string, secret: string, ts: number): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${ts}.${body}`));
  const hex = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `t=${ts},v1=${hex}`;
}

describe("GRC / Vanta / Drata Bulk Vendor CSV Importer (/grc-import & /api/v1/grc-import)", () => {
  it("renders GET /grc-import (HTML, 0 KB JS) and /grc-import.md cleanly and lists /grc-import in sitemap", async () => {
    const htmlRes = await fetchWorker("https://fips.specverify.dev/grc-import");
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("Cache-Control")).toContain("private");
    const html = await htmlRes.text();
    expect(html).toContain("Bulk Vendor CSV Audit");
    expect(html).toContain("Vendor,Domain,Category");
    expect(html).not.toContain("<script");

    const mdRes = await fetchWorker("https://fips.specverify.dev/grc-import.md");
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers.get("Content-Type")).toContain("text/markdown");
    expect(mdRes.headers.get("Cache-Control")).toContain("s-maxage=3600");

    const sitemapRes = await fetchWorker("https://fips.specverify.dev/sitemap.xml");
    const sitemap = await sitemapRes.text();
    expect(sitemap).toContain("https://fips.specverify.dev/grc-import");
  });

  it("ingests Vanta/Drata CSV with zero reformatting, flags compliance traps, attaches auditor provenance & deterministic diff history", async () => {
    const res = await fetchWorker("https://fips.specverify.dev/api/v1/grc-import", {
      method: "POST",
      headers: { "Content-Type": "text/csv" },
      body: SAMPLE_VANTA_CSV,
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const data = (await res.json()) as {
      total_rows: number;
      generated_at_utc: string;
      summary: {
        curated_matched: number;
        fedramp_catalog_matched: number;
        unmatched: number;
        fips_140_2_sunset_flagged: number;
        govcloud_boundary_flagged: number;
      };
      diff_history: {
        monitored_products: number;
        summary_statement: string;
        changelog_url: string;
      };
      attestation: {
        id: string;
        verdict_sha256: string;
        dataset_sha256: string;
        verify_url: string;
      };
      results: Array<{
        input_vendor: string;
        match_tier: string;
        trap_flags: Array<{ code: string }>;
        primary_source_urls: string[];
        boundary_caveat: string;
      }>;
    };

    expect(data.total_rows).toBe(8);
    expect(data.summary.curated_matched).toBe(6); // AWS, Snowflake, Datadog, Okta, Anthropic, Vercel
    expect(data.summary.fedramp_catalog_matched).toBe(1); // CrowdStrike
    expect(data.summary.unmatched).toBe(1); // Acme Internal Tool
    expect(data.summary.fips_140_2_sunset_flagged).toBeGreaterThanOrEqual(2);
    expect(data.summary.govcloud_boundary_flagged).toBeGreaterThanOrEqual(2);

    // Deterministic diff history
    expect(data.diff_history.monitored_products).toBeGreaterThanOrEqual(600);
    expect(data.diff_history.summary_statement).toContain("FedRAMP Marketplace");
    expect(data.diff_history.changelog_url).toBe("https://fips.specverify.dev/changelog");

    // Auditor-grade cryptographic provenance
    expect(data.generated_at_utc).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(data.attestation.verdict_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(data.attestation.dataset_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(data.attestation.verify_url).toContain("https://specverify.dev/verify/");

    // CrowdStrike matched in 652-product FedRAMP catalog with clickable Marketplace URL
    const crowdstrike = data.results.find((r) => r.input_vendor === "CrowdStrike");
    expect(crowdstrike?.match_tier).toBe("fedramp_marketplace");
    expect(crowdstrike?.primary_source_urls[0]).toContain("marketplace.fedramp.gov");

    // Unmatched vendor explicitly flagged (never silently dropped)
    const acme = data.results.find((r) => r.input_vendor === "Acme Internal Tool");
    expect(acme?.match_tier).toBe("unmatched");
    expect(acme?.trap_flags.map((f) => f.code)).toContain("UNVERIFIED_NOT_IN_INDEX");
  });

  it("exports enriched CSV with formula-injection defusal and renders XSS-safe HTML packet", async () => {
    const csvWithFormula = `Vendor,Domain,Category\n=CMD|' /C calc'!A0,aws.amazon.com,Cloud\n<script>alert(1)</script>,unknown.example,Other\n`;

    const csvRes = await fetchWorker("https://fips.specverify.dev/api/v1/grc-import?format=csv", {
      method: "POST",
      headers: { "Content-Type": "text/csv" },
      body: csvWithFormula,
    });
    expect(csvRes.status).toBe(200);
    expect(csvRes.headers.get("Content-Type")).toContain("text/csv");
    expect(csvRes.headers.get("Content-Disposition")).toContain("specverify-grc-evidence-");
    const csvText = await csvRes.text();
    expect(csvText).toContain("Attestation SHA-256");
    expect(csvText).toContain("'=CMD|"); // Defused formula injection

    const htmlRes = await fetchWorker("https://fips.specverify.dev/grc-import", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csv: csvWithFormula, output: "html" }).toString(),
    });
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("Cache-Control")).toBe("no-store");
    expect(htmlRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
    const html = await htmlRes.text();
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("Deterministic Diff History");
  });

  it("supports fips_audit_vendor_csv over Streamable HTTP POST /mcp and rejects empty/oversized CSVs", async () => {
    const mcpRes = await fetchWorker("https://fips.specverify.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "fips_audit_vendor_csv",
          arguments: { csv: "Vendor,Domain,Category\nDatadog,datadoghq.com,Observability" },
        },
      }),
    });
    expect(mcpRes.status).toBe(200);
    const rpc = (await mcpRes.json()) as { result: { content: Array<{ text: string }> } };
    const parsed = JSON.parse(rpc.result.content[0]!.text) as { total_rows: number; results: Array<{ matched_slug: string }> };
    expect(parsed.total_rows).toBe(1);
    expect(parsed.results[0]?.matched_slug).toBe("datadog");

    const emptyRes = await fetchWorker("https://fips.specverify.dev/api/v1/grc-import", {
      method: "POST",
      headers: { "Content-Type": "text/csv" },
      body: "   ",
    });
    expect(emptyRes.status).toBe(400);

    const bigRes = await fetchWorker("https://fips.specverify.dev/api/v1/grc-import", {
      method: "POST",
      headers: { "Content-Type": "text/csv" },
      body: "a".repeat(300 * 1024),
    });
    expect(bigRes.status).toBe(413);
  });
});

describe("Freemium Print-Ready Audit Dossier & $49 Stripe Checkout (fips.specverify.dev)", () => {
  it("serves 1st free print-ready multi-vendor dossier with signed cookie, Ed25519 receipt, and diff history, then gates repeat visits", async () => {
    const first = await fetchWorker("https://fips.specverify.dev/dossier/free?vendors=aws,datadog");
    expect(first.status).toBe(200);
    expect(first.headers.get("Cache-Control")).toBe("no-store");
    expect(first.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
    const setCookie = first.headers.get("Set-Cookie") || "";
    expect(setCookie).toContain("sv_fips_free_used=v1.");
    expect(setCookie).toContain("HttpOnly");
    const firstHtml = await first.text();
    expect(firstHtml).toContain("Amazon Web Services (AWS)");
    expect(firstHtml).toContain("Datadog");
    expect(firstHtml).toContain("Continuous Monitoring Ledger");
    expect(firstHtml).toContain("https://specverify.dev/verify/");
    expect(firstHtml).not.toContain("<script");

    // Extract cookie and hit repeat visit without STRIPE_SECRET_KEY -> honest $0 early-access fallback
    const cookieVal = setCookie.split(";")[0]!;
    const repeatNoStripe = await fetchWorker("https://fips.specverify.dev/dossier/free?vendors=aws", {
      headers: { Cookie: cookieVal },
    });
    expect(repeatNoStripe.status).toBe(200);
    const repeatNoStripeHtml = await repeatNoStripe.text();
    expect(repeatNoStripeHtml).toContain("1st Free Sample Dossier Has Been Used");
    expect(repeatNoStripeHtml).toContain("/dossier-request?vendor=aws");

    // Repeat visit WITH STRIPE_SECRET_KEY -> renders $49 Stripe Checkout form
    const repeatWithStripe = await fetchWorker(
      "https://fips.specverify.dev/dossier/free?vendors=aws",
      { headers: { Cookie: cookieVal } },
      { STRIPE_SECRET_KEY: "sk_test_mock" }
    );
    expect(repeatWithStripe.status).toBe(200);
    const stripeHtml = await repeatWithStripe.text();
    expect(stripeHtml).toContain('action="/api/checkout"');
    expect(stripeHtml).toContain("$49");
    expect(stripeHtml).not.toContain("<script");
  });

  it("POST /api/checkout falls back gracefully when STRIPE_SECRET_KEY is unset and creates $49 Stripe Checkout session when configured", async () => {
    // Unset key -> 303 fallback to /dossier-request
    const fallbackRes = await fetchWorker("https://fips.specverify.dev/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "vendors=aws,snowflake",
    });
    expect(fallbackRes.status).toBe(303);
    expect(fallbackRes.headers.get("Location")).toBe(
      "https://fips.specverify.dev/dossier-request?vendor=aws"
    );

    // Configured key -> calls Stripe API with 4900 cents
    let capturedBody = "";
    const mockFetch: typeof fetch = async (_input, init) => {
      capturedBody = String(init?.body || "");
      return new Response(
        JSON.stringify({ id: "cs_test_fips_123", url: "https://checkout.stripe.com/c/pay/cs_test_fips_123" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    const res = await handleFipsCheckoutPost(
      new Request("https://fips.specverify.dev/api/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ vendors: ["aws", "snowflake"] }),
      }),
      {
        origin: "https://fips.specverify.dev",
        verifiedAt: "2026-12-22",
        vendors: VENDORS,
        vendorBySlug: VENDOR_BY_SLUG,
        fedrampById: FEDRAMP_BY_ID,
        env: { STRIPE_SECRET_KEY: "sk_test_123" },
        fetchFn: mockFetch,
      }
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as { ok: boolean; url: string; price_usd: number };
    expect(json.ok).toBe(true);
    expect(json.price_usd).toBe(49);
    expect(json.url).toBe("https://checkout.stripe.com/c/pay/cs_test_fips_123");
    expect(capturedBody).toContain(`unit_amount%5D=${FIPS_DOSSIER_PRICE_CENTS}`);
    expect(capturedBody).toContain("metadata%5Bvendors%5D=aws%2Csnowflake");
  });

  it("GET /dossier/deliver verifies Stripe session payment & amount, and POST /webhooks/stripe verifies HMAC-SHA256", async () => {
    const paidFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          id: "cs_test_paid_999",
          mode: "payment",
          status: "complete",
          payment_status: "paid",
          currency: "usd",
          amount_subtotal: FIPS_DOSSIER_PRICE_CENTS,
          metadata: { product: "fips_dossier_v1", vendors: "aws,okta" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );

    const paidRes = await handleFipsDeliverDossierRequest(
      new Request("https://fips.specverify.dev/dossier/deliver?session_id=cs_test_paid_999"),
      new URL("https://fips.specverify.dev/dossier/deliver?session_id=cs_test_paid_999"),
      {
        origin: "https://fips.specverify.dev",
        verifiedAt: "2026-12-22",
        vendors: VENDORS,
        vendorBySlug: VENDOR_BY_SLUG,
        fedrampById: FEDRAMP_BY_ID,
        env: { STRIPE_SECRET_KEY: "sk_test_123" },
        fetchFn: paidFetch,
      }
    );
    expect(paidRes.status).toBe(200);
    const paidHtml = await paidRes.text();
    expect(paidHtml).toContain("Paid Audit Dossier");
    expect(paidHtml).toContain("cs_test_paid_999");
    expect(paidHtml).toContain("Okta");

    // Unpaid session rejected with 402
    const unpaidFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          id: "cs_test_unpaid",
          status: "open",
          payment_status: "unpaid",
          currency: "usd",
          amount_subtotal: FIPS_DOSSIER_PRICE_CENTS,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    const unpaidRes = await handleFipsDeliverDossierRequest(
      new Request("https://fips.specverify.dev/dossier/deliver?session_id=cs_test_unpaid"),
      new URL("https://fips.specverify.dev/dossier/deliver?session_id=cs_test_unpaid"),
      {
        origin: "https://fips.specverify.dev",
        verifiedAt: "2026-12-22",
        vendors: VENDORS,
        vendorBySlug: VENDOR_BY_SLUG,
        fedrampById: FEDRAMP_BY_ID,
        env: { STRIPE_SECRET_KEY: "sk_test_123" },
        fetchFn: unpaidFetch,
      }
    );
    expect(unpaidRes.status).toBe(402);

    // Webhook HMAC verification
    const secret = "whsec_test_fips_secret";
    const payload = JSON.stringify({
      type: "checkout.session.completed",
      data: { object: { metadata: { vendors: "aws,okta" } } },
    });
    const now = Math.floor(Date.now() / 1000);
    const validSig = await signStripeHeader(payload, secret, now);
    const okWebhook = await handleFipsStripeWebhook(
      new Request("https://fips.specverify.dev/webhooks/stripe", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Stripe-Signature": validSig },
        body: payload,
      }),
      {
        origin: "https://fips.specverify.dev",
        verifiedAt: "2026-12-22",
        vendors: VENDORS,
        vendorBySlug: VENDOR_BY_SLUG,
        fedrampById: FEDRAMP_BY_ID,
        env: { STRIPE_WEBHOOK_SECRET: secret },
      }
    );
    expect(okWebhook.status).toBe(200);

    const badWebhook = await handleFipsStripeWebhook(
      new Request("https://fips.specverify.dev/webhooks/stripe", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Stripe-Signature": `t=${now},v1=deadbeef` },
        body: payload,
      }),
      {
        origin: "https://fips.specverify.dev",
        verifiedAt: "2026-12-22",
        vendors: VENDORS,
        vendorBySlug: VENDOR_BY_SLUG,
        fedrampById: FEDRAMP_BY_ID,
        env: { STRIPE_WEBHOOK_SECRET: secret },
      }
    );
    expect(badWebhook.status).toBe(400);

    // Verify robots.txt disallows all transactional & API/MCP crawler-trap routes
    const robotsRes = await fetchWorker("https://fips.specverify.dev/robots.txt");
    const robots = await robotsRes.text();
    expect(robots).toContain("Disallow: /api/");
    expect(robots).toContain("Disallow: /mcp");
    expect(robots).toContain("Disallow: /dossier/");
    expect(robots).toContain("Disallow: /api/checkout");
    expect(robots).toContain("Disallow: /webhooks/");
    expect(await signFipsFreeCookieToken("secret", 1700000000)).toMatch(/^v1\.1700000000\.[a-f0-9]{64}$/);
  });

  it("Adversarial audit regressions: CSP form-action, Not Authorized trap, substring false positives, /api/v1/address cache poisoning, HEAD/expiry, schema", async () => {
    // 1. CRITICAL #1: CSP form-action allows checkout.stripe.com on Stripe-enabled upgrade gate
    const freshCookie = await signFipsFreeCookieToken("fips-specverify-free-cookie-v1");
    const gateRes = await fetchWorker(
      "https://fips.specverify.dev/dossier/free?vendors=aws",
      { headers: { Cookie: `sv_fips_free_used=${freshCookie}` } },
      { STRIPE_SECRET_KEY: "sk_test_123" }
    );
    expect(gateRes.headers.get("Content-Security-Policy")).toContain("https://checkout.stripe.com");

    // 2. CRITICAL #2 & HIGH #4: "Not Authorized" flags NO_FEDRAMP_AUTHORIZATION; ambiguous strings/domains do NOT false-match
    const edgeCsv = [
      "Vendor,Domain,Category",
      "Vercel,vercel.com,Frontend",
      "Cloud,mail.google.com,Email",
      "Amazon Retail,www.amazon.com,Shopping",
      "constructor,unknown.example,Other",
      "Google Cloud Platform,cloud.google.com,Cloud",
    ].join("\n");
    const grcRes = await fetchWorker("https://fips.specverify.dev/api/v1/grc-import", {
      method: "POST",
      headers: { "Content-Type": "text/csv" },
      body: edgeCsv,
    });
    const grc = (await grcRes.json()) as {
      results: Array<{ input_vendor: string; match_tier: string; trap_flags: Array<{ code: string; severity: string }> }>;
    };
    const vercel = grc.results.find((r) => r.input_vendor === "Vercel");
    expect(vercel?.trap_flags.map((f) => f.code)).toContain("NO_FEDRAMP_AUTHORIZATION");
    expect(grc.results.find((r) => r.input_vendor === "Cloud")?.match_tier).toBe("unmatched");
    expect(grc.results.find((r) => r.input_vendor === "Amazon Retail")?.match_tier).toBe("unmatched");
    expect(grc.results.find((r) => r.input_vendor === "constructor")?.match_tier).toBe("unmatched");
    const gcp = grc.results.find((r) => r.input_vendor === "Google Cloud Platform");
    expect(gcp?.trap_flags.some((f) => f.code === "FIPS_140_2_SUNSET_RISK" && f.severity === "HIGH")).toBe(false);

    // 3. CRITICAL #3: /api/v1/address MUST NOT emit s-maxage on Vary: Accept negotiated responses
    const addrRes = await fetchWorker("https://codes.specverify.dev/api/v1/address?q=Austin,+TX");
    expect(addrRes.headers.get("Vary")).toContain("Accept");
    expect(addrRes.headers.get("Cache-Control")).not.toContain("s-maxage");

    // 4. HIGH #6: HEAD /dossier/free does NOT burn cookie; expired cookie token rejected
    const headRes = await fetchWorker("https://fips.specverify.dev/dossier/free?vendors=aws", { method: "HEAD" });
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("Set-Cookie")).toBeNull();
    const expired = await signFipsFreeCookieToken("secret", 1000);
    expect(await verifyFipsFreeCookieToken(expired, "secret")).toBe(false);

    // 5. MEDIUM #16: All 27 curated vendors have boolean fedramp_govcloud_required
    for (const v of VENDORS) {
      expect(typeof v.fedramp_govcloud_required).toBe("boolean");
    }
  });
});

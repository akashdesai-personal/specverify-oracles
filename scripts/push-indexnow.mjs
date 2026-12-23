#!/usr/bin/env node
/**
 * Fetch /sitemap.xml from specverify.dev, fips.specverify.dev, and
 * codes.specverify.dev, verify each host's /<key>.txt file, and submit
 * all <loc> URLs to https://api.indexnow.org/indexnow.
 *
 * Usage:
 *   node scripts/push-indexnow.mjs
 *   node scripts/push-indexnow.mjs --dry-run
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow";
const MAX_URLS_PER_BATCH = 10_000;
const REQUEST_TIMEOUT_MS = 20_000;
const USER_AGENT = "specverify-indexnow-pusher/1.0 (+https://specverify.dev)";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WRANGLER_PATH = path.resolve(__dirname, "..", "wrangler.jsonc");

function stripJsonComments(input) {
  return input
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

function loadTargetsFromWrangler() {
  const raw = fs.readFileSync(WRANGLER_PATH, "utf8");
  const config = JSON.parse(stripJsonComments(raw));
  const vars = config?.vars ?? {};

  const targets = [
    {
      label: "hub",
      origin: vars.HUB_ORIGIN,
      key: vars.INDEXNOW_KEY_HUB,
    },
    {
      label: "fips",
      origin: vars.FIPS_ORIGIN,
      key: vars.INDEXNOW_KEY_FIPS,
    },
    {
      label: "codes",
      origin: vars.CODES_ORIGIN,
      key: vars.INDEXNOW_KEY_CODES,
    },
  ];

  for (const t of targets) {
    if (!t.origin || !t.key) {
      throw new Error(
        `Missing origin or IndexNow key for '${t.label}' in ${WRANGLER_PATH}`
      );
    }
    const parsed = new URL(t.origin);
    t.host = parsed.host;
    t.origin = parsed.origin;
  }

  return targets;
}

function extractLocUrls(xml, expectedHost) {
  const locs = [];
  const seen = new Set();
  const re = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
  let match;
  while ((match = re.exec(xml)) !== null) {
    const url = match[1]
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'");
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if (parsed.host !== expectedHost) continue;
    if (!seen.has(parsed.href)) {
      seen.add(parsed.href);
      locs.push(parsed.href);
    }
  }
  return locs;
}

async function verifyKeyFile(target) {
  const keyLocation = `${target.origin}/${target.key}.txt`;
  const res = await fetch(keyLocation, {
    headers: { "User-Agent": USER_AGENT, Accept: "text/plain" },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const body = (await res.text()).trim();
  const ok = res.status === 200 && body === target.key;
  return { keyLocation, status: res.status, exactMatch: body === target.key, body, ok };
}

async function fetchSitemapUrls(target) {
  const sitemapUrl = `${target.origin}/sitemap.xml`;
  const res = await fetch(sitemapUrl, {
    headers: { "User-Agent": USER_AGENT, Accept: "application/xml,text/xml" },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new Error(`Sitemap ${sitemapUrl} returned HTTP ${res.status}`);
  }
  const xml = await res.text();
  return { sitemapUrl, urls: extractLocUrls(xml, target.host) };
}

async function submitBatch(target, keyLocation, urlList) {
  const res = await fetch(INDEXNOW_ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "User-Agent": USER_AGENT,
    },
    body: JSON.stringify({
      host: target.host,
      key: target.key,
      keyLocation,
      urlList,
    }),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const text = (await res.text().catch(() => "")).slice(0, 300);
  return { status: res.status, ok: res.status === 200 || res.status === 202, body: text };
}

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const targets = loadTargetsFromWrangler();
  let hadError = false;

  for (const target of targets) {
    const keyCheck = await verifyKeyFile(target);
    console.log(
      `[${target.label}] KEY ${keyCheck.keyLocation} -> HTTP ${keyCheck.status} exactMatch=${keyCheck.exactMatch}`
    );
    if (!keyCheck.ok) {
      console.error(
        `[${target.label}] ERROR: key verification failed (body=${JSON.stringify(keyCheck.body.slice(0, 120))})`
      );
      hadError = true;
      continue;
    }

    const { sitemapUrl, urls } = await fetchSitemapUrls(target);
    console.log(`[${target.label}] SITEMAP ${sitemapUrl} -> ${urls.length} <loc> URLs`);
    if (urls.length === 0) {
      console.error(`[${target.label}] ERROR: 0 <loc> URLs extracted from ${sitemapUrl}`);
      hadError = true;
      continue;
    }

    if (dryRun) {
      console.log(`[${target.label}] DRY-RUN sample: ${urls.slice(0, 3).join(", ")}`);
      continue;
    }

    for (let i = 0; i < urls.length; i += MAX_URLS_PER_BATCH) {
      const batch = urls.slice(i, i + MAX_URLS_PER_BATCH);
      const batchNum = Math.floor(i / MAX_URLS_PER_BATCH) + 1;
      const submit = await submitBatch(target, keyCheck.keyLocation, batch);
      console.log(
        `[${target.label}] INDEXNOW batch ${batchNum} (${batch.length} URLs) -> HTTP ${submit.status}${submit.body ? ` body=${JSON.stringify(submit.body)}` : ""}`
      );
      if (!submit.ok) {
        hadError = true;
      }
    }
  }

  if (hadError) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("IndexNow push failed:", err);
  process.exit(1);
});

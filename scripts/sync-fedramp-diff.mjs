import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const SOURCE_URL =
  "https://raw.githubusercontent.com/FedRAMP/marketplace-fedramp-gov-data/main/data.json";
const INDEX_PATH = path.resolve("data/fedramp-index.json");
const CHANGELOG_PATH = path.resolve("data/fedramp-changelog.json");

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const localRawIdx = args.indexOf("--local-raw");
const localRawPath = localRawIdx >= 0 ? args[localRawIdx + 1] : null;
const dateIdx = args.indexOf("--date");
const runDate =
  dateIdx >= 0 && /^\d{4}-\d{2}-\d{2}$/.test(args[dateIdx + 1] || "")
    ? args[dateIdx + 1]
    : new Date().toISOString().slice(0, 10);

function slugify(str) {
  return String(str || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 72);
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function normalizeProducts(raw) {
  const products = raw?.data?.Products ?? [];
  if (!Array.isArray(products) || products.length < 400) {
    throw new Error(
      `Upstream FedRAMP JSON failed sanity floor (expected >= 400 products, got ${Array.isArray(products) ? products.length : 0})`
    );
  }

  const seenSlugs = new Set();
  const normalized = [];

  for (const p of products) {
    const id = String(p.id || "").trim();
    const csp = String(p.csp || "").trim();
    const cso = String(p.cso || p.name || "").trim();
    if (!id || !cso) continue;

    const baseSlug = slugify(`${csp}-${cso}`) || slugify(id);
    let slug = baseSlug;
    if (seenSlugs.has(slug)) {
      slug = `${baseSlug}-${id.toLowerCase()}`;
    }
    seenSlugs.add(slug);

    const authCount = Array.isArray(p.authorization)
      ? p.authorization.length
      : Number(p.authorization || 0) || 0;
    const reuseCount = Number(p.reuse || 0) || 0;

    normalized.push({
      id,
      slug,
      csp,
      cso,
      status: String(p.status || "Unknown").trim(),
      impact_level: String(p.impact_level || "Unspecified").trim(),
      service_model: Array.isArray(p.service_model)
        ? p.service_model
        : p.service_model
          ? [String(p.service_model)]
          : [],
      deployment_model: String(p.deployment_model || "").trim() || null,
      auth_date: p.auth_date ? String(p.auth_date).slice(0, 10) : null,
      ready_date: p.ready_date ? String(p.ready_date).slice(0, 10) : null,
      authorizations: authCount,
      reuses: reuseCount,
      marketplace_url: `https://marketplace.fedramp.gov/products/${encodeURIComponent(id)}`,
    });
  }

  // Sort identically to build-fedramp-data.mjs
  const statusRank = {
    "FedRAMP Authorized": 0,
    "In Process": 1,
    "FedRAMP Ready": 2,
  };
  const impactRank = {
    High: 0,
    Moderate: 1,
    Low: 2,
    "LI-SaaS": 3,
  };

  normalized.sort((a, b) => {
    const sr = (statusRank[a.status] ?? 9) - (statusRank[b.status] ?? 9);
    if (sr !== 0) return sr;
    const ir = (impactRank[a.impact_level] ?? 9) - (impactRank[b.impact_level] ?? 9);
    if (ir !== 0) return ir;
    return b.authorizations - a.authorizations || a.csp.localeCompare(b.csp) || a.id.localeCompare(b.id);
  });

  return normalized;
}

function computeDiff(prevProducts, nextProducts) {
  const prevById = new Map(prevProducts.map((p) => [p.id, p]));
  const nextById = new Map(nextProducts.map((p) => [p.id, p]));

  const added = [];
  const removed = [];
  const status_changed = [];
  const impact_changed = [];

  for (const next of nextProducts) {
    const prev = prevById.get(next.id);
    if (!prev) {
      added.push({
        id: next.id,
        slug: next.slug,
        csp: next.csp,
        cso: next.cso,
        status: next.status,
        impact_level: next.impact_level,
        marketplace_url: next.marketplace_url,
      });
      continue;
    }
    if (prev.status !== next.status) {
      status_changed.push({
        id: next.id,
        slug: next.slug,
        csp: next.csp,
        cso: next.cso,
        from: prev.status,
        to: next.status,
        marketplace_url: next.marketplace_url,
      });
    }
    if (prev.impact_level !== next.impact_level) {
      impact_changed.push({
        id: next.id,
        slug: next.slug,
        csp: next.csp,
        cso: next.cso,
        from: prev.impact_level,
        to: next.impact_level,
        marketplace_url: next.marketplace_url,
      });
    }
  }

  for (const prev of prevProducts) {
    if (!nextById.has(prev.id)) {
      removed.push({
        id: prev.id,
        slug: prev.slug,
        csp: prev.csp,
        cso: prev.cso,
        status: prev.status,
        impact_level: prev.impact_level,
        marketplace_url: prev.marketplace_url,
      });
    }
  }

  // Deterministic ordering
  const byId = (a, b) => a.id.localeCompare(b.id);
  added.sort(byId);
  removed.sort(byId);
  status_changed.sort(byId);
  impact_changed.sort(byId);

  return { added, removed, status_changed, impact_changed };
}

function summarizeDiff(date, counts, diff) {
  const deltaCount =
    diff.added.length +
    diff.removed.length +
    diff.status_changed.length +
    diff.impact_changed.length;
  if (deltaCount === 0) {
    return `No product status, impact, or membership changes detected across ${counts.total_products} official FedRAMP Marketplace records (${counts.authorized_count} Authorized, ${counts.in_process_count} In Process, ${counts.ready_count} Ready).`;
  }
  const parts = [];
  if (diff.added.length) parts.push(`${diff.added.length} added`);
  if (diff.removed.length) parts.push(`${diff.removed.length} removed`);
  if (diff.status_changed.length) parts.push(`${diff.status_changed.length} status change(s)`);
  if (diff.impact_changed.length) parts.push(`${diff.impact_changed.length} impact change(s)`);
  return `FedRAMP Marketplace sync ${date}: ${parts.join(", ")} (${counts.total_products} total products).`;
}

async function fetchUpstreamRaw() {
  if (localRawPath) {
    return JSON.parse(fs.readFileSync(path.resolve(localRawPath), "utf8"));
  }
  const res = await fetch(SOURCE_URL, {
    headers: {
      "User-Agent": "SpecVerify-FedRAMP-Diff/1.0 (+https://fips.specverify.dev/changelog)",
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${SOURCE_URL}: HTTP ${res.status}`);
  }
  return await res.json();
}

async function main() {
  const prevIndex = JSON.parse(fs.readFileSync(INDEX_PATH, "utf8"));
  const prevProducts = Array.isArray(prevIndex.products) ? prevIndex.products : [];
  const prevSha = sha256Hex(JSON.stringify(prevProducts));

  const raw = await fetchUpstreamRaw();
  const nextProducts = normalizeProducts(raw);
  const nextSha = sha256Hex(JSON.stringify(nextProducts));

  const counts = {
    total_products: nextProducts.length,
    authorized_count: nextProducts.filter((x) => x.status === "FedRAMP Authorized").length,
    in_process_count: nextProducts.filter((x) => x.status.includes("In Process")).length,
    ready_count: nextProducts.filter((x) => x.status === "FedRAMP Ready").length,
  };

  const diff = computeDiff(prevProducts, nextProducts);
  const deltaCount =
    diff.added.length +
    diff.removed.length +
    diff.status_changed.length +
    diff.impact_changed.length;

  let changelog;
  if (fs.existsSync(CHANGELOG_PATH)) {
    changelog = JSON.parse(fs.readFileSync(CHANGELOG_PATH, "utf8"));
  } else {
    changelog = {
      meta: {
        source_name: "FedRAMP Marketplace Official JSON",
        source_url: SOURCE_URL,
        updated_at: runDate,
        latest_dataset_sha256: prevSha,
      },
      entries: [],
    };
  }

  const existingEntries = Array.isArray(changelog.entries) ? changelog.entries : [];
  const existingToday = existingEntries.find((e) => e.date === runDate);

  const shouldWriteChangelog =
    !existingToday || existingToday.dataset_sha256 !== nextSha || deltaCount > 0;
  const shouldWriteIndex =
    prevSha !== nextSha ||
    prevIndex.meta?.dataset_sha256 !== nextSha ||
    prevIndex.meta?.in_process_count !== counts.in_process_count;

  const entry = {
    date: runDate,
    checked_at: new Date().toISOString(),
    baseline: false,
    dataset_sha256: nextSha,
    previous_sha256: prevSha,
    total_products: counts.total_products,
    authorized_count: counts.authorized_count,
    in_process_count: counts.in_process_count,
    ready_count: counts.ready_count,
    delta_count: deltaCount,
    summary: summarizeDiff(runDate, counts, diff),
    added: diff.added,
    removed: diff.removed,
    status_changed: diff.status_changed,
    impact_changed: diff.impact_changed,
  };

  console.log(
    JSON.stringify(
      {
        event: "fedramp_diff_sync",
        date: runDate,
        dry_run: dryRun,
        source: localRawPath ? localRawPath : SOURCE_URL,
        previous_sha256: prevSha,
        dataset_sha256: nextSha,
        hash_changed: prevSha !== nextSha,
        counts,
        delta_count: deltaCount,
        added: diff.added.length,
        removed: diff.removed.length,
        status_changed: diff.status_changed.length,
        impact_changed: diff.impact_changed.length,
        will_write_index: shouldWriteIndex && !dryRun,
        will_write_changelog: shouldWriteChangelog && !dryRun,
      },
      null,
      2
    )
  );

  if (dryRun) return;

  if (shouldWriteIndex) {
    const nextIndexPayload = {
      meta: {
        source_name: "FedRAMP Marketplace Official JSON",
        source_url: SOURCE_URL,
        verified_at: runDate,
        dataset_sha256: nextSha,
        total_products: counts.total_products,
        authorized_count: counts.authorized_count,
        in_process_count: counts.in_process_count,
        ready_count: counts.ready_count,
      },
      products: nextProducts,
    };
    fs.writeFileSync(INDEX_PATH, JSON.stringify(nextIndexPayload, null, 2) + "\n");
  }

  if (shouldWriteChangelog) {
    const merged = [entry, ...existingEntries.filter((e) => e.date !== runDate)];
    merged.sort((a, b) => String(b.date).localeCompare(String(a.date)));
    const nextChangelog = {
      meta: {
        source_name: "FedRAMP Marketplace Official JSON",
        source_url: SOURCE_URL,
        updated_at: runDate,
        latest_dataset_sha256: nextSha,
        total_entries: merged.length,
        total_deltas_recorded: merged.reduce((sum, e) => sum + (Number(e.delta_count) || 0), 0),
      },
      entries: merged,
    };
    fs.writeFileSync(CHANGELOG_PATH, JSON.stringify(nextChangelog, null, 2) + "\n");
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});

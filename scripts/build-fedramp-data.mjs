import fs from "node:fs";
import path from "node:path";

const rawPath = path.resolve("data/fedramp-raw.json");
const outPath = path.resolve("data/fedramp-index.json");

const raw = JSON.parse(fs.readFileSync(rawPath, "utf8"));
const products = raw?.data?.Products ?? [];

function slugify(str) {
  return String(str || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 72);
}

const seenSlugs = new Set();
const normalized = [];

for (const p of products) {
  const id = String(p.id || "").trim();
  const csp = String(p.csp || "").trim();
  const cso = String(p.cso || p.name || "").trim();
  if (!id || !cso) continue;

  let baseSlug = slugify(`${csp}-${cso}`) || slugify(id);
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

// Sort: FedRAMP Authorized first, then High > Moderate > Low > LI-SaaS, then authorizations desc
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
  return b.authorizations - a.authorizations || a.csp.localeCompare(b.csp);
});

const payload = {
  meta: {
    source_name: "FedRAMP Marketplace Official JSON",
    source_url: "https://raw.githubusercontent.com/FedRAMP/marketplace-fedramp-gov-data/main/data.json",
    verified_at: new Date().toISOString().slice(0, 10),
    total_products: normalized.length,
    authorized_count: normalized.filter((x) => x.status === "FedRAMP Authorized").length,
    in_process_count: normalized.filter((x) => x.status === "In Process").length,
    ready_count: normalized.filter((x) => x.status === "FedRAMP Ready").length,
  },
  products: normalized,
};

fs.writeFileSync(outPath, JSON.stringify(payload, null, 2));
console.log(
  `Wrote ${payload.meta.total_products} FedRAMP products (Authorized: ${payload.meta.authorized_count}, In Process: ${payload.meta.in_process_count}, Ready: ${payload.meta.ready_count}) to ${outPath}`
);

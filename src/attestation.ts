import { CACHE_CONTROL_NEGOTIATED, CACHE_CONTROL_PUBLIC, escapeHtml, securityHeaders } from "./security";
import type { Env } from "./discovery";

export const ATTESTATION_KEY_ID = "sv-ed25519-2026-12";
export const ATTESTATION_ISSUER = "https://specverify.dev";

export interface PublicEd25519Jwk {
  kty: "OKP";
  crv: "Ed25519";
  kid: string;
  use: "sig";
  alg: "EdDSA";
  x: string;
}

interface PrivateEd25519Jwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  d: string;
  kid?: string;
}

// Public-only Ed25519 verification key (private key lives solely in Cloudflare secret ATTESTATION_PRIVATE_JWK)
export const PRODUCTION_PUBLIC_JWK: PublicEd25519Jwk = {
  kty: "OKP",
  crv: "Ed25519",
  kid: ATTESTATION_KEY_ID,
  use: "sig",
  alg: "EdDSA",
  x: "j8CCWIg35SUWHMRE_nvlSUmebY-cpxXJQkdIovfqReM",
};

export interface AttestationPayload {
  v: 1;
  id: string;
  kid: string;
  alg: "Ed25519" | "SHA-256-unsigned";
  mode: "ed25519_signed" | "unsigned_dev_digest";
  iss: string;
  dom: string;
  ep: string;
  iat: string;
  vat: string;
  dsh: string;
  ish: string;
  vsh: string;
  qs: string;
  vs: string;
  src: string[];
}

export interface AttestationBlock {
  id: string;
  alg: "Ed25519" | "SHA-256-unsigned";
  mode: "ed25519_signed" | "unsigned_dev_digest";
  key_id: string;
  verified_at: string;
  issued_at: string;
  dataset_sha256: string;
  input_sha256: string;
  verdict_sha256: string;
  jwks_url: string;
  verify_url: string;
}

export interface CompactAttestationBlock {
  id: string;
  alg: "Ed25519" | "SHA-256-unsigned";
  verified_at: string;
  verdict_sha256: string;
  verify_url: string;
}

export interface CreateAttestationInput {
  domain: string;
  endpoint: string;
  verifiedAt: string;
  datasetSha256: string;
  queryInput: unknown;
  verdictData: unknown;
  querySummary: string;
  verdictSummary: string;
  primarySourceUrls: string[];
  env?: Env;
}

export interface VerificationResult {
  valid: boolean;
  status:
    | "valid_ed25519"
    | "unsigned_dev_digest"
    | "invalid_signature"
    | "malformed_token";
  reason: string;
  token: string;
  payload?: {
    version: number;
    id: string;
    key_id: string;
    alg: string;
    mode: string;
    issuer: string;
    domain: string;
    endpoint: string;
    issued_at: string;
    verified_at: string;
    dataset_sha256: string;
    input_sha256: string;
    verdict_sha256: string;
    query_summary: string;
    verdict_summary: string;
    primary_source_urls: string[];
  };
  jwks_url: string;
}

// --- Deterministic Encoding & Hashing Helpers ---

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    const v = obj[key];
    if (v !== undefined) {
      sorted[key] = canonicalize(v);
    }
  }
  return sorted;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

export async function sha256Hex(input: string | unknown): Promise<string> {
  const text = typeof input === "string" ? input : canonicalJson(input);
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function parsePrivateJwk(raw: string | undefined): PrivateEd25519Jwk | null {
  if (!raw || !raw.trim()) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (
      parsed &&
      typeof parsed === "object" &&
      parsed.kty === "OKP" &&
      parsed.crv === "Ed25519" &&
      typeof parsed.x === "string" &&
      parsed.x.length >= 32 &&
      typeof parsed.d === "string" &&
      parsed.d.length >= 32
    ) {
      return {
        kty: "OKP",
        crv: "Ed25519",
        x: parsed.x,
        d: parsed.d,
        kid: typeof parsed.kid === "string" && parsed.kid.trim() ? parsed.kid.trim() : ATTESTATION_KEY_ID,
      };
    }
  } catch {
    return null;
  }
  return null;
}

// Per-isolate CryptoKey caches keyed by public coordinate x
const SIGNING_KEY_CACHE = new Map<string, CryptoKey>();
const VERIFY_KEY_CACHE = new Map<string, CryptoKey>();

async function getSigningKey(priv: PrivateEd25519Jwk): Promise<CryptoKey> {
  const cacheKey = `${priv.x}:${priv.d.slice(0, 8)}`;
  const cached = SIGNING_KEY_CACHE.get(cacheKey);
  if (cached) return cached;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x: priv.x, d: priv.d },
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  SIGNING_KEY_CACHE.set(cacheKey, key);
  return key;
}

async function getVerifyKey(x: string): Promise<CryptoKey> {
  const cached = VERIFY_KEY_CACHE.get(x);
  if (cached) return cached;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x },
    { name: "Ed25519" },
    false,
    ["verify"]
  );
  VERIFY_KEY_CACHE.set(x, key);
  return key;
}

export function getPublicJwks(env?: Env): { keys: PublicEd25519Jwk[] } {
  const keys: PublicEd25519Jwk[] = [PRODUCTION_PUBLIC_JWK];
  const priv = parsePrivateJwk(env?.ATTESTATION_PRIVATE_JWK);
  if (priv && priv.x !== PRODUCTION_PUBLIC_JWK.x) {
    keys.unshift({
      kty: "OKP",
      crv: "Ed25519",
      kid: priv.kid || `${ATTESTATION_KEY_ID}-env`,
      use: "sig",
      alg: "EdDSA",
      x: priv.x,
    });
  }
  return { keys };
}

function resolveHubOrigin(env?: Env): string {
  return (env?.HUB_ORIGIN || ATTESTATION_ISSUER).replace(/\/+$/, "");
}

function clip(str: string, max: number): string {
  const clean = str.replace(/\s+/g, " ").trim();
  return clean.length <= max ? clean : `${clean.slice(0, max - 1)}…`;
}

// --- Core Sign & Verify Functions ---

export async function createAttestation(
  input: CreateAttestationInput
): Promise<{ attestation: AttestationBlock; compact: CompactAttestationBlock; token: string }> {
  const hubOrigin = resolveHubOrigin(input.env);
  const jwksUrl = `${hubOrigin}/.well-known/specverify-jwks.json`;

  const [inputSha, verdictSha] = await Promise.all([
    sha256Hex(input.queryInput),
    sha256Hex(input.verdictData),
  ]);

  const priv = parsePrivateJwk(input.env?.ATTESTATION_PRIVATE_JWK);
  const hasSigningKey = priv !== null;
  const alg: "Ed25519" | "SHA-256-unsigned" = hasSigningKey ? "Ed25519" : "SHA-256-unsigned";
  const mode: "ed25519_signed" | "unsigned_dev_digest" = hasSigningKey
    ? "ed25519_signed"
    : "unsigned_dev_digest";
  const kid = hasSigningKey ? priv.kid || ATTESTATION_KEY_ID : "unsigned-dev";
  const issuedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const id = `sv_${verdictSha.slice(0, 16)}`;

  const dedupedSources = Array.from(
    new Set(
      input.primarySourceUrls
        .filter((u) => typeof u === "string" && /^https?:\/\//i.test(u.trim()))
        .map((u) => u.trim())
    )
  ).slice(0, 4);

  const payload: AttestationPayload = {
    v: 1,
    id,
    kid,
    alg,
    mode,
    iss: hubOrigin,
    dom: input.domain,
    ep: input.endpoint,
    iat: issuedAt,
    vat: input.verifiedAt,
    dsh: input.datasetSha256,
    ish: inputSha,
    vsh: verdictSha,
    qs: clip(input.querySummary, 160),
    vs: clip(input.verdictSummary, 220),
    src: dedupedSources,
  };

  const payloadB64 = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const signingInput = `sv1.${payloadB64}`;

  let sigSegment = "unsigned";
  if (hasSigningKey) {
    const key = await getSigningKey(priv);
    const sigBuf = await crypto.subtle.sign(
      { name: "Ed25519" },
      key,
      new TextEncoder().encode(signingInput)
    );
    sigSegment = bytesToBase64Url(new Uint8Array(sigBuf));
  }

  const token = `${signingInput}.${sigSegment}`;
  const verifyUrl = `${hubOrigin}/verify/${token}`;

  const attestation: AttestationBlock = {
    id,
    alg,
    mode,
    key_id: kid,
    verified_at: input.verifiedAt,
    issued_at: issuedAt,
    dataset_sha256: input.datasetSha256,
    input_sha256: inputSha,
    verdict_sha256: verdictSha,
    jwks_url: jwksUrl,
    verify_url: verifyUrl,
  };

  const compact: CompactAttestationBlock = {
    id,
    alg,
    verified_at: input.verifiedAt,
    verdict_sha256: verdictSha,
    verify_url: verifyUrl,
  };

  return { attestation, compact, token };
}

export async function verifyAttestationToken(
  rawToken: string,
  env?: Env
): Promise<VerificationResult> {
  const hubOrigin = resolveHubOrigin(env);
  const jwksUrl = `${hubOrigin}/.well-known/specverify-jwks.json`;
  const token = rawToken.trim();

  if (!token || token.length > 4096) {
    return {
      valid: false,
      status: "malformed_token",
      reason: "Token is empty or exceeds maximum length (4096 bytes).",
      token: token.slice(0, 128),
      jwks_url: jwksUrl,
    };
  }

  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "sv1") {
    return {
      valid: false,
      status: "malformed_token",
      reason: "Invalid token envelope. Expected compact format 'sv1.<payload>.<signature>'.",
      token,
      jwks_url: jwksUrl,
    };
  }

  const payloadB64 = parts[1]!;
  const sigB64 = parts[2]!;
  const payloadBytes = base64UrlToBytes(payloadB64);
  if (!payloadBytes) {
    return {
      valid: false,
      status: "malformed_token",
      reason: "Payload segment is not valid base64url.",
      token,
      jwks_url: jwksUrl,
    };
  }

  let parsed: Partial<AttestationPayload>;
  try {
    parsed = JSON.parse(new TextDecoder().decode(payloadBytes)) as Partial<AttestationPayload>;
  } catch {
    return {
      valid: false,
      status: "malformed_token",
      reason: "Payload segment is not valid UTF-8 JSON.",
      token,
      jwks_url: jwksUrl,
    };
  }

  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.v !== 1 ||
    typeof parsed.id !== "string" ||
    typeof parsed.dom !== "string" ||
    typeof parsed.ep !== "string" ||
    typeof parsed.vat !== "string" ||
    typeof parsed.iat !== "string" ||
    typeof parsed.dsh !== "string" ||
    typeof parsed.ish !== "string" ||
    typeof parsed.vsh !== "string"
  ) {
    return {
      valid: false,
      status: "malformed_token",
      reason: "Attestation payload is missing required fields.",
      token,
      jwks_url: jwksUrl,
    };
  }

  const normalizedPayload = {
    version: parsed.v,
    id: parsed.id,
    key_id: typeof parsed.kid === "string" ? parsed.kid : "unknown",
    alg: typeof parsed.alg === "string" ? parsed.alg : "unknown",
    mode: typeof parsed.mode === "string" ? parsed.mode : "unknown",
    issuer: typeof parsed.iss === "string" ? parsed.iss : hubOrigin,
    domain: parsed.dom,
    endpoint: parsed.ep,
    issued_at: parsed.iat,
    verified_at: parsed.vat,
    dataset_sha256: parsed.dsh,
    input_sha256: parsed.ish,
    verdict_sha256: parsed.vsh,
    query_summary: typeof parsed.qs === "string" ? parsed.qs : "",
    verdict_summary: typeof parsed.vs === "string" ? parsed.vs : "",
    primary_source_urls: Array.isArray(parsed.src)
      ? parsed.src.filter((s): s is string => typeof s === "string")
      : [],
  };

  // Explicit unsigned dev digest check
  if (sigB64 === "unsigned") {
    if (parsed.alg === "SHA-256-unsigned" && parsed.mode === "unsigned_dev_digest") {
      return {
        valid: false,
        status: "unsigned_dev_digest",
        reason:
          "This receipt was emitted in unsigned local/dev digest mode (no Ed25519 signing key configured). Do not rely on it as a cryptographically signed production audit artifact.",
        token,
        payload: normalizedPayload,
        jwks_url: jwksUrl,
      };
    }
    return {
      valid: false,
      status: "invalid_signature",
      reason: "Token claims Ed25519 signature but signature segment was stripped ('unsigned').",
      token,
      payload: normalizedPayload,
      jwks_url: jwksUrl,
    };
  }

  if (parsed.alg !== "Ed25519") {
    return {
      valid: false,
      status: "invalid_signature",
      reason: `Unsupported or downgraded signature algorithm '${String(parsed.alg)}'. Expected 'Ed25519'.`,
      token,
      payload: normalizedPayload,
      jwks_url: jwksUrl,
    };
  }

  const sigBytes = base64UrlToBytes(sigB64);
  if (!sigBytes || sigBytes.byteLength !== 64) {
    return {
      valid: false,
      status: "invalid_signature",
      reason: "Ed25519 signature segment is malformed or has invalid byte length (expected 64 bytes).",
      token,
      payload: normalizedPayload,
      jwks_url: jwksUrl,
    };
  }

  const signingBytes = new TextEncoder().encode(`sv1.${payloadB64}`);
  const { keys } = getPublicJwks(env);

  // Try matching kid first, then all trusted public keys in JWKS
  const orderedKeys = [...keys].sort((a, b) =>
    a.kid === parsed.kid ? -1 : b.kid === parsed.kid ? 1 : 0
  );

  for (const jwk of orderedKeys) {
    try {
      const pubKey = await getVerifyKey(jwk.x);
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigBytes, signingBytes);
      if (ok) {
        return {
          valid: true,
          status: "valid_ed25519",
          reason: `Cryptographic Ed25519 signature verified live at the edge against public key '${jwk.kid}'.`,
          token,
          payload: normalizedPayload,
          jwks_url: jwksUrl,
        };
      }
    } catch {
      // Try next key if any
    }
  }

  return {
    valid: false,
    status: "invalid_signature",
    reason:
      "Cryptographic Ed25519 signature verification FAILED. Either the payload or signature was modified after issuance, or it was signed by an untrusted key.",
    token,
    payload: normalizedPayload,
    jwks_url: jwksUrl,
  };
}

// --- Lazy Dataset SHA-256 Cache ---

const DATASET_HASH_CACHE = new Map<string, Promise<string>>();

export function getCachedDatasetSha256(key: string, payload: unknown): Promise<string> {
  let pending = DATASET_HASH_CACHE.get(key);
  if (!pending) {
    pending = sha256Hex(payload);
    DATASET_HASH_CACHE.set(key, pending);
  }
  return pending;
}

// --- HTTP Route Handlers (.well-known JWKS + /verify + /verify/<token>) ---

function renderReceiptStyles(): string {
  return `
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --ink: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --accent: #0369a1;
      --ok-bg: #ecfdf5;
      --ok-border: #10b981;
      --ok-ink: #065f46;
      --bad-bg: #fef2f2;
      --bad-border: #ef4444;
      --bad-ink: #991b1b;
      --warn-bg: #fffbeb;
      --warn-border: #f59e0b;
      --warn-ink: #92400e;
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
    header { background: var(--surface); border-bottom: 1px solid var(--border); }
    .wrap { max-width: 960px; margin: 0 auto; padding: 0 20px; }
    .topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 0; }
    .brand { font-size: 1.15rem; font-weight: 700; color: var(--ink); letter-spacing: -0.02em; }
    .brand span { color: var(--accent); }
    nav { display: flex; flex-wrap: wrap; gap: 18px; font-size: 0.92rem; font-weight: 500; }
    nav a { color: var(--muted); }
    nav a:hover, nav a[aria-current="page"] { color: var(--ink); }
    main { padding: 36px 0 56px; }
    h1 { font-size: clamp(1.6rem, 2.8vw, 2.2rem); margin: 0 0 12px; letter-spacing: -0.02em; }
    h2 { font-size: 1.2rem; margin: 28px 0 10px; }
    .lead { color: var(--muted); margin: 0 0 22px; max-width: 76ch; }
    .banner {
      border-radius: 10px;
      padding: 18px 20px;
      margin-bottom: 24px;
      border: 1px solid var(--border);
      border-left-width: 5px;
    }
    .banner-ok { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok-ink); }
    .banner-bad { background: var(--bad-bg); border-color: var(--bad-border); color: var(--bad-ink); }
    .banner-warn { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn-ink); }
    .banner-title { font-size: 1.1rem; font-weight: 800; letter-spacing: 0.02em; margin: 0 0 6px; }
    .banner p { margin: 0; font-size: 0.94rem; }
    .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    dl { display: grid; grid-template-columns: 200px 1fr; gap: 10px 16px; margin: 0; }
    @media (max-width: 640px) { dl { grid-template-columns: 1fr; } }
    dt { font-weight: 600; color: var(--muted); font-size: 0.88rem; }
    dd { margin: 0; word-break: break-word; font-size: 0.93rem; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.86em; background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }
    pre { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 0.82rem; }
    pre code { background: transparent; padding: 0; color: inherit; }
    textarea { width: 100%; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.85rem; padding: 10px; border: 1px solid var(--border); border-radius: 8px; }
    button { margin-top: 10px; background: var(--accent); color: #fff; border: 0; border-radius: 8px; padding: 10px 18px; font-weight: 600; cursor: pointer; font-size: 0.92rem; }
    button:hover { background: #075985; }
    ul { margin: 6px 0 0; padding-left: 20px; }
    footer { border-top: 1px solid var(--border); background: var(--surface); padding: 22px 0; font-size: 0.85rem; color: var(--muted); }
  `;
}

function renderVerifyShell(opts: {
  title: string;
  description: string;
  origin: string;
  canonicalPath: string;
  bodyHtml: string;
}): string {
  const navItems = [
    { href: "/", label: "Indexes" },
    { href: "/verify", label: "Verify Receipt" },
    { href: "/mcp-docs", label: "MCP Docs" },
    { href: "/about", label: "About" },
    { href: "/contact", label: "Contact" },
  ];
  const navHtml = navItems
    .map(
      (item) =>
        `<a href="${item.href}"${item.href === "/verify" ? ' aria-current="page"' : ""}>${escapeHtml(item.label)}</a>`
    )
    .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(opts.title)}</title>
  <meta name="description" content="${escapeHtml(opts.description)}">
  <link rel="canonical" href="${escapeHtml(opts.origin + opts.canonicalPath)}">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <style>${renderReceiptStyles()}</style>
</head>
<body>
  <header>
    <div class="wrap topbar">
      <a class="brand" href="/">SpecVerify<span>.dev</span></a>
      <nav aria-label="Primary">${navHtml}</nav>
    </div>
  </header>
  <main>
    <div class="wrap">${opts.bodyHtml}</div>
  </main>
  <footer>
    <div class="wrap">
      SpecVerify Media · Stateless Ed25519 Compliance Attestation Verifier · Public JWKS: <a href="/.well-known/specverify-jwks.json"><code>/.well-known/specverify-jwks.json</code></a>
    </div>
  </footer>
</body>
</html>`;
}

function renderVerificationMarkdown(result: VerificationResult): string {
  const badge =
    result.status === "valid_ed25519"
      ? "VALID SIGNATURE (Ed25519)"
      : result.status === "unsigned_dev_digest"
        ? "UNSIGNED DEV DIGEST"
        : "TAMPERED / INVALID SIGNATURE";
  const lines = [
    `# SpecVerify Audit Verification Receipt`,
    ``,
    `- **Verification Status:** ${badge}`,
    `- **Valid Cryptographic Signature:** ${result.valid ? "true" : "false"}`,
    `- **Details:** ${result.reason}`,
    `- **Public JWKS:** ${result.jwks_url}`,
  ];
  if (result.payload) {
    const p = result.payload;
    lines.push(
      ``,
      `## Attestation Claims`,
      `- **Attestation ID:** \`${p.id}\``,
      `- **Algorithm / Key ID:** \`${p.alg}\` / \`${p.key_id}\``,
      `- **Oracle Domain:** \`${p.domain}\` (\`${p.endpoint}\`)`,
      `- **Dataset Verified At:** \`${p.verified_at}\``,
      `- **Receipt Issued At:** \`${p.issued_at}\``,
      `- **Query Summary:** ${p.query_summary}`,
      `- **Verdict Summary:** ${p.verdict_summary}`,
      `- **Dataset SHA-256:** \`${p.dataset_sha256}\``,
      `- **Input SHA-256:** \`${p.input_sha256}\``,
      `- **Verdict SHA-256:** \`${p.verdict_sha256}\``
    );
    if (p.primary_source_urls.length > 0) {
      lines.push(``, `## Primary Source URLs`, ...p.primary_source_urls.map((u) => `- ${u}`));
    }
  }
  return lines.join("\n") + "\n";
}

function renderVerificationHtml(result: VerificationResult, origin: string): string {
  const bannerClass =
    result.status === "valid_ed25519"
      ? "banner-ok"
      : result.status === "unsigned_dev_digest"
        ? "banner-warn"
        : "banner-bad";
  const bannerLabel =
    result.status === "valid_ed25519"
      ? "VALID SIGNATURE — AUTHENTIC SPECVERIFY ATTESTATION"
      : result.status === "unsigned_dev_digest"
        ? "UNSIGNED DEV DIGEST — NOT CRYPTOGRAPHICALLY SIGNED"
        : "TAMPERED / INVALID SIGNATURE — VERIFICATION FAILED";

  let claimsHtml = "";
  if (result.payload) {
    const p = result.payload;
    const safeSourceUrls = p.primary_source_urls.filter((u) => /^https?:\/\//i.test(u));
    const sourcesHtml =
      safeSourceUrls.length > 0
        ? `<ul>${safeSourceUrls
            .map(
              (u) =>
                `<li><a href="${escapeHtml(u)}" rel="noopener noreferrer" target="_blank">${escapeHtml(u)}</a></li>`
            )
            .join("")}</ul>`
        : "<em>None embedded</em>";

    claimsHtml = `
      <div class="panel">
        <h2 style="margin-top:0">Signed Audit Claims</h2>
        <dl>
          <dt>Attestation ID</dt><dd><code>${escapeHtml(p.id)}</code></dd>
          <dt>Signature Algorithm</dt><dd><code>${escapeHtml(p.alg)}</code> (key <code>${escapeHtml(p.key_id)}</code>)</dd>
          <dt>Oracle Domain</dt><dd><code>${escapeHtml(p.domain)}</code> &middot; <code>${escapeHtml(p.endpoint)}</code></dd>
          <dt>Dataset Verified At</dt><dd><code>${escapeHtml(p.verified_at)}</code></dd>
          <dt>Receipt Issued At</dt><dd><code>${escapeHtml(p.issued_at)}</code></dd>
          <dt>Query Summary</dt><dd>${escapeHtml(p.query_summary || "—")}</dd>
          <dt>Verdict Summary</dt><dd>${escapeHtml(p.verdict_summary || "—")}</dd>
          <dt>Dataset SHA-256</dt><dd><code>${escapeHtml(p.dataset_sha256)}</code></dd>
          <dt>Input SHA-256</dt><dd><code>${escapeHtml(p.input_sha256)}</code></dd>
          <dt>Verdict SHA-256</dt><dd><code>${escapeHtml(p.verdict_sha256)}</code></dd>
          <dt>Primary Sources</dt><dd>${sourcesHtml}</dd>
        </dl>
      </div>`;
  }

  const bodyHtml = `
    <h1>SpecVerify Audit Verification Receipt</h1>
    <p class="lead">Stateless cryptographic verification performed live at the Cloudflare edge with zero database storage.</p>
    <div class="banner ${bannerClass}" role="status">
      <div class="banner-title">${escapeHtml(bannerLabel)}</div>
      <p>${escapeHtml(result.reason)}</p>
    </div>
    ${claimsHtml}
    <div class="panel">
      <h2 style="margin-top:0">Verify Independently (Zero Trust)</h2>
      <p style="margin-top:0">Fetch SpecVerify's public Ed25519 key from <a href="/.well-known/specverify-jwks.json"><code>${escapeHtml(result.jwks_url)}</code></a> and verify the Ed25519 signature over ASCII bytes <code>sv1.&lt;payload_b64url&gt;</code>. You can also request this URL with <code>Accept: application/json</code> for machine-readable verification.</p>
      <p style="margin-bottom:0"><a href="/verify">&larr; Verify another attestation token</a></p>
    </div>
  `;

  return renderVerifyShell({
    title: `${result.valid ? "Valid Signature" : "Invalid Signature"} — SpecVerify Audit Receipt`,
    description: "Cryptographic Ed25519 verification receipt for a SpecVerify compliance or building-code solver verdict.",
    origin,
    canonicalPath: "/verify",
    bodyHtml,
  });
}

function renderVerifyLandingHtml(origin: string, env?: Env): string {
  const jwks = getPublicJwks(env);
  const bodyHtml = `
    <h1>SpecVerify Cryptographic Attestation Verifier</h1>
    <p class="lead">Every response from <code>fips.specverify.dev/api/v1/solve</code>, <code>codes.specverify.dev/api/v1/solve</code>, and <code>codes.specverify.dev/api/v1/address</code> includes a stateless, Ed25519-signed compliance receipt verifiable in &lt;5ms with zero database lookup.</p>

    <div class="panel">
      <h2 style="margin-top:0">Verify an Attestation Token</h2>
      <form method="GET" action="/verify">
        <label for="sv-token" style="display:block;font-weight:600;margin-bottom:6px">Paste compact token (<code>sv1.&lt;payload&gt;.&lt;signature&gt;</code>)</label>
        <textarea id="sv-token" name="token" rows="4" placeholder="sv1.eyJ2IjoxLCJpZCI6InN2Xy4uLiJ9..."></textarea>
        <button type="submit">Verify Ed25519 Signature</button>
      </form>
    </div>

    <div class="panel">
      <h2 style="margin-top:0">Public Verification Key (JWKS)</h2>
      <p style="margin-top:0">Published at <a href="/.well-known/specverify-jwks.json"><code>${escapeHtml(origin)}/.well-known/specverify-jwks.json</code></a> (RFC 8037 OKP Ed25519):</p>
      <pre><code>${escapeHtml(JSON.stringify(jwks, null, 2))}</code></pre>
    </div>
  `;

  return renderVerifyShell({
    title: "Verify Compliance Attestation Receipt — SpecVerify",
    description: "Stateless Ed25519 cryptographic signature verifier and public JWKS endpoint for SpecVerify compliance verdicts.",
    origin,
    canonicalPath: "/verify",
    bodyHtml,
  });
}

export async function handleWellKnownJwksRequest(
  request: Request,
  env?: Env
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: securityHeaders("text/plain; charset=utf-8", "no-store"),
    });
  }
  const headers = securityHeaders("application/jwk-set+json; charset=utf-8", CACHE_CONTROL_PUBLIC);
  headers.set("Access-Control-Allow-Origin", "*");
  return new Response(JSON.stringify(getPublicJwks(env), null, 2), {
    status: 200,
    headers,
  });
}

export async function handleVerifyRequest(
  request: Request,
  url: URL,
  env?: Env
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: securityHeaders("text/plain; charset=utf-8", "no-store"),
    });
  }

  const origin = resolveHubOrigin(env);
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  const formatParam = (url.searchParams.get("format") || "").toLowerCase();
  const rawPath = url.pathname.replace(/\/+$/, "") || "/";

  const isMdMirror = rawPath.endsWith(".md");
  const isMd = isMdMirror || accept.includes("text/markdown") || formatParam === "md";
  const isJson =
    formatParam === "json" ||
    (accept.includes("application/json") && !accept.includes("text/html"));
  const verifyCacheControl = isMdMirror ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED;

  // Extract token from /verify/<token> (stripping optional .md) or ?token=
  let token = "";
  if (rawPath.startsWith("/verify/")) {
    let seg = rawPath.slice("/verify/".length);
    if (seg.endsWith(".md")) seg = seg.slice(0, -3);
    try {
      token = decodeURIComponent(seg).trim();
    } catch {
      token = seg.trim();
    }
  } else if (url.searchParams.has("token")) {
    token = (url.searchParams.get("token") || "").trim();
  }

  if (!token) {
    if (isJson) {
      const headers = securityHeaders("application/json; charset=utf-8", verifyCacheControl);
      headers.set("Access-Control-Allow-Origin", "*");
      return new Response(
        JSON.stringify(
          {
            service: "SpecVerify Stateless Ed25519 Attestation Verifier",
            verify_usage: `${origin}/verify/<token>`,
            jwks_url: `${origin}/.well-known/specverify-jwks.json`,
            keys: getPublicJwks(env).keys,
          },
          null,
          2
        ),
        { status: 200, headers }
      );
    }
    if (isMd) {
      return new Response(
        `# SpecVerify Cryptographic Attestation Verifier\n\nVerify any stateless Ed25519 compliance receipt at \`${origin}/verify/<token>\` (supports HTML, \`Accept: application/json\`, and \`Accept: text/markdown\`).\n\nPublic JWKS: ${origin}/.well-known/specverify-jwks.json\n`,
        {
          status: 200,
          headers: securityHeaders("text/markdown; charset=utf-8", verifyCacheControl),
        }
      );
    }
    return new Response(renderVerifyLandingHtml(origin, env), {
      status: 200,
      headers: securityHeaders("text/html; charset=utf-8", verifyCacheControl),
    });
  }

  const result = await verifyAttestationToken(token, env);
  const httpStatus =
    result.status === "valid_ed25519" || result.status === "unsigned_dev_digest"
      ? 200
      : result.status === "malformed_token"
        ? 400
        : 422;
  const cacheControl = result.status === "valid_ed25519" ? verifyCacheControl : "no-store";

  if (isJson) {
    const headers = securityHeaders("application/json; charset=utf-8", cacheControl);
    headers.set("Access-Control-Allow-Origin", "*");
    return new Response(JSON.stringify(result, null, 2), { status: httpStatus, headers });
  }
  if (isMd) {
    return new Response(renderVerificationMarkdown(result), {
      status: httpStatus,
      headers: securityHeaders("text/markdown; charset=utf-8", cacheControl),
    });
  }
  return new Response(renderVerificationHtml(result, origin), {
    status: httpStatus,
    headers: securityHeaders("text/html; charset=utf-8", cacheControl),
  });
}

// Pre-compute WAF probe shielding & universal security headers (production-deploy-rigor)

const PROBE_PATTERNS = [
  /\.php(\/|$)/i,
  /\.env(\.|\/|$)/i,
  /\/\.git(\/|$)/i,
  /\/wp-[a-z0-9_-]/i,
  /\/xmlrpc\.php(\/|$)/i,
  /\/phpmyadmin(\/|$)/i,
  /\/cgi-bin\//i,
  /\/\.aws(\/|$)/i,
  /\/\.ssh(\/|$)/i,
];

export const CACHE_CONTROL_PUBLIC = "public, max-age=300, s-maxage=3600";
export const CACHE_CONTROL_NEGOTIATED = "private, max-age=60";

function safeDecodePath(pathname: string): string {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return "";
  }
}

export function isVulnerabilityProbe(pathname: string): boolean {
  if (PROBE_PATTERNS.some((re) => re.test(pathname))) return true;
  const decoded = safeDecodePath(pathname);
  if (decoded && decoded !== pathname && PROBE_PATTERNS.some((re) => re.test(decoded))) {
    return true;
  }
  return false;
}

export async function readBoundedText(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false; reason: "too_large" }> {
  const cl = request.headers.get("Content-Length");
  if (cl !== null) {
    const parsedLen = Number.parseInt(cl, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false, reason: "too_large" };
    }
  }
  if (!request.body) {
    return { ok: true, text: "" };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, reason: "too_large" };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
}

export async function readBoundedJson(
  request: Request,
  maxBytes: number
): Promise<
  | { ok: true; data: unknown }
  | { ok: false; reason: "too_large" | "invalid_json" }
> {
  const raw = await readBoundedText(request, maxBytes);
  if (!raw.ok) return raw;
  try {
    return { ok: true, data: JSON.parse(raw.text) };
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
}

export function pickAllowedFields<T extends object>(
  record: T,
  requestedFields: string[],
  allowedSet: ReadonlySet<string>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const field of requestedFields) {
    if (allowedSet.has(field) && Object.hasOwn(record, field)) {
      out[field] = (record as Record<string, unknown>)[field];
    }
  }
  return out;
}

export function securityHeaders(contentType: string, cacheControl: string): Headers {
  const h = new Headers();
  h.set("Content-Type", contentType);
  h.set("Cache-Control", cacheControl);
  h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  h.set("X-Content-Type-Options", "nosniff");
  h.set("X-Frame-Options", "DENY");
  h.set("Referrer-Policy", "strict-origin-when-cross-origin");
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  h.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'self' https://static.cloudflareinsights.com; connect-src 'self' https://cloudflareinsights.com; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  );
  return h;
}

export function classifyUserAgent(ua: string | null): "ai_bot" | "search_bot" | "human" {
  const s = (ua || "").toLowerCase();
  if (
    /oai-searchbot|chatgpt-user|perplexitybot|perplexity-user|claudebot|claude-searchbot|claude-user|google-extended|gptbot|anthropic-ai|ccbot|meta-externalagent/.test(
      s
    )
  ) {
    return "ai_bot";
  }
  if (/googlebot|bingbot|duckduckbot|slurp|yandex|baiduspider|applebot|curl|python-requests|node|go-http|mcp/.test(s)) {
    return "search_bot";
  }
  return "human";
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export const INLINE_FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0f172a"/><path d="M8 16.5l5.5 5.5L24 10.5" fill="none" stroke="#38bdf8" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

import { CACHE_CONTROL_NEGOTIATED, CACHE_CONTROL_PUBLIC, INLINE_FAVICON_SVG, isVulnerabilityProbe, securityHeaders } from "./security";
import { handleHubRequest } from "./hub";
import { handleDiscoveryRequest, resolveOrigin, type Env, type HostKind } from "./discovery";
import { handleMcpRequest } from "./mcp";
import { handleFipsRequest } from "./fips";
import { handleCodesRequest } from "./codes";
import { handleVerifyRequest, handleWellKnownJwksRequest } from "./attestation";

function resolveHostKind(url: URL): HostKind {
  const host = url.hostname.toLowerCase();
  if (host === "fips.specverify.dev") return "fips";
  if (host === "codes.specverify.dev") return "codes";

  const isLocalOrPreview =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "0.0.0.0" ||
    host.endsWith(".workers.dev");

  if (isLocalOrPreview) {
    const override = url.searchParams.get("host")?.toLowerCase();
    if (override === "fips") return "fips";
    if (override === "codes") return "codes";
  }

  return "hub";
}

function isSingleFormatPath(normPath: string): boolean {
  if (normPath.endsWith(".md")) return true;
  if (normPath.startsWith("/.well-known/")) return true;
  // /api/v1/address honors Accept: text/markdown, so it MUST NOT be treated as single-format CDN-cacheable
  if (normPath.startsWith("/api/v1/") && normPath !== "/api/v1/address") return true;
  if (normPath === "/mcp") return true;
  if (
    normPath === "/robots.txt" ||
    normPath === "/llms.txt" ||
    normPath === "/llms-full.txt" ||
    normPath === "/openapi.json" ||
    normPath === "/sitemap.xml" ||
    normPath === "/rss.xml"
  ) {
    return true;
  }
  if (/^\/[a-z0-9-]+\.txt$/i.test(normPath)) return true;
  return false;
}

function decorateResponse(
  response: Response,
  hostKind: HostKind,
  url: URL,
  env: Env
): Response {
  const headers = new Headers(response.headers);
  const origin = resolveOrigin(hostKind, env);
  const normPath = url.pathname.replace(/\/+$/, "") || "/";
  const singleFormat = isSingleFormatPath(normPath);

  // Guarantee universal security headers on every response
  const defaults = securityHeaders(
    headers.get("Content-Type") || "text/plain; charset=utf-8",
    response.status >= 400
      ? "no-store"
      : headers.get("Cache-Control") || (singleFormat ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED)
  );

  for (const [key, value] of defaults.entries()) {
    if (!headers.has(key)) {
      headers.set(key, value);
    }
  }

  // Enforce no-store on all error responses and transactional dossier/checkout/webhook routes
  const isTransactional =
    normPath === "/dossier-request" ||
    normPath.startsWith("/dossier/") ||
    normPath === "/api/checkout" ||
    normPath.startsWith("/webhooks/");
  if (response.status >= 400 || isTransactional) {
    headers.set("Cache-Control", "no-store");
  }

  if (singleFormat) {
    // Single-format URLs do not vary by Accept; strip redundant Vary: Accept so CDN caching is clean
    const existingVary = headers.get("Vary");
    if (existingVary && existingVary.trim().toLowerCase() === "accept") {
      headers.delete("Vary");
    }
  } else {
    // Negotiated HTML/Markdown/JSON routes emit Vary: Accept and MUST NOT use CDN s-maxage (anti-cross-format cache poisoning)
    const existingVary = headers.get("Vary");
    if (!existingVary) {
      headers.set("Vary", "Accept");
    } else if (!existingVary.toLowerCase().split(",").map((s) => s.trim()).includes("accept")) {
      headers.set("Vary", `${existingVary}, Accept`);
    }
    const cc = (headers.get("Cache-Control") || "").toLowerCase();
    if (response.status < 400 && !isTransactional && cc !== "no-store" && (cc.includes("s-maxage") || cc.includes("public"))) {
      headers.set("Cache-Control", CACHE_CONTROL_NEGOTIATED);
    }
  }

  // Add RFC 8288 Link headers for machine discovery if not already set
  if (!headers.has("Link")) {
    const links: string[] = [
      `<${origin}/llms.txt>; rel="llms-txt"`,
      `<${origin}/openapi.json>; rel="service-desc"; type="application/openapi+json"`,
      `<${origin}/mcp>; rel="mcp-server"`,
    ];
    const ct = (headers.get("Content-Type") || "").toLowerCase();
    if (response.status === 200 && ct.includes("text/html") && !isTransactional) {
      const cleanPath = url.pathname.replace(/\/+$/, "") || "";
      const mdPath = cleanPath === "" ? "/index.md" : `${cleanPath}.md`;
      links.unshift(`<${origin}${mdPath}>; rel="alternate"; type="text/markdown"`);
    }
    headers.set("Link", links.join(", "));
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env = {}): Promise<Response> {
    const url = new URL(request.url);
    const hostname = url.hostname.toLowerCase();

    // 1. Pre-compute WAF probe shielding (runs before any redirect or data lookup)
    if (isVulnerabilityProbe(url.pathname)) {
      return new Response("Forbidden", {
        status: 403,
        headers: securityHeaders("text/plain; charset=utf-8", "no-store"),
      });
    }

    // 2. Canonical apex redirect for www.specverify.dev (strictly pinned to hubOrigin; normalize leading slashes)
    if (hostname === "www.specverify.dev") {
      const hubOrigin = resolveOrigin("hub", env);
      const safePath = "/" + url.pathname.replace(/^\/+/, "");
      const target = `${hubOrigin}${safePath}${url.search}`;
      const headers = securityHeaders("text/plain; charset=utf-8", "public, max-age=86400, s-maxage=86400");
      headers.set("Location", target);
      return new Response(null, { status: 301, headers });
    }

    const hostKind = resolveHostKind(url);

    // 3. Inline zero-asset favicon endpoints
    if (url.pathname === "/favicon.svg" || url.pathname === "/favicon.ico") {
      const headers = securityHeaders("image/svg+xml; charset=utf-8", "public, max-age=86400");
      return new Response(INLINE_FAVICON_SVG, { status: 200, headers });
    }

    // 3b. Public Ed25519 JWKS endpoint for stateless compliance attestations
    if (url.pathname === "/.well-known/specverify-jwks.json") {
      const jwksRes = await handleWellKnownJwksRequest(request, env);
      return decorateResponse(jwksRes, hostKind, url, env);
    }

    try {
      // 4. Discovery files (/robots.txt, /llms.txt, /openapi.json, /sitemap.xml, /<INDEXNOW_KEY>.txt)
      const discoveryRes = handleDiscoveryRequest(hostKind, request, url, env);
      if (discoveryRes) {
        return decorateResponse(discoveryRes, hostKind, url, env);
      }

      // 5. Streamable HTTP MCP endpoint (/mcp)
      if (url.pathname === "/mcp") {
        const mcpRes = await handleMcpRequest(hostKind, request, url, env);
        return decorateResponse(mcpRes, hostKind, url, env);
      }

      // 5b. Stateless Ed25519 attestation receipt verifier (/verify and /verify/<token>) on hub
      if (
        hostKind === "hub" &&
        (url.pathname === "/verify" ||
          url.pathname === "/verify/" ||
          url.pathname === "/verify.md" ||
          url.pathname.startsWith("/verify/"))
      ) {
        const verifyRes = await handleVerifyRequest(request, url, env);
        return decorateResponse(verifyRes, hostKind, url, env);
      }

      // 6. Delegate to host-specific application handler
      let res: Response;
      if (hostKind === "fips") {
        res = await handleFipsRequest(request, url, env);
      } else if (hostKind === "codes") {
        res = await handleCodesRequest(request, url, env);
      } else {
        res = handleHubRequest(request, url, env);
      }

      return decorateResponse(res, hostKind, url, env);
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "unhandled_worker_error",
          hostKind,
          pathname: url.pathname,
          message: err instanceof Error ? err.message : String(err),
        })
      );
      return new Response("Internal Server Error", {
        status: 500,
        headers: securityHeaders("text/plain; charset=utf-8", "no-store"),
      });
    }
  },
};

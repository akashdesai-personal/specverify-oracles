import { readBoundedJson, securityHeaders } from "./security";
import type { Env, HostKind } from "./discovery";
import { resolveOrigin } from "./discovery";
import { getFipsMcpTools, callFipsMcpTool } from "./fips";
import { getCodesMcpTools, callCodesMcpTool } from "./codes";
import { CODES_ADDRESS_MCP_TOOL, callCodesAddressMcpTool } from "./codes-address";
import { getFipsChangelogSummary } from "./changelog";

const FIPS_CHANGELOG_MCP_TOOL: McpToolDefinition = {
  name: "fips_get_changelog",
  description:
    "Retrieve the nightly FedRAMP Marketplace cryptographic diff ledger showing additions, removals, status transitions, impact-level changes, and canonical SHA-256 dataset hashes.",
  inputSchema: {
    type: "object",
    properties: {
      since: {
        type: "string",
        description: "Optional ISO date filter (YYYY-MM-DD) returning entries on or after this date.",
      },
    },
  },
};

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface McpToolCallResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
}

const SUPPORTED_PROTOCOL_VERSIONS = new Set(["2025-03-26", "2024-11-05"]);
const DEFAULT_PROTOCOL_VERSION = "2025-03-26";

function mcpHeaders(contentType = "application/json; charset=utf-8"): Headers {
  const h = securityHeaders(contentType, "no-store");
  h.set("Access-Control-Allow-Origin", "*");
  h.set("Access-Control-Allow-Methods", "POST, OPTIONS");
  h.set("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version");
  h.set("Vary", "Accept");
  return h;
}

function jsonRpcSuccess(id: string | number | null, result: unknown): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      result,
    }),
    { status: 200, headers: mcpHeaders() }
  );
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  status = 200,
  data?: unknown
): Response {
  const error: Record<string, unknown> = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      error,
    }),
    { status, headers: mcpHeaders() }
  );
}

function normalizeToolResult(raw: unknown): McpToolCallResult {
  if (raw && typeof raw === "object" && "content" in raw) {
    const candidate = raw as { content?: unknown; isError?: unknown };
    if (Array.isArray(candidate.content)) {
      return {
        content: candidate.content.map((item) => {
          if (item && typeof item === "object" && "text" in item) {
            return { type: "text", text: String((item as { text: unknown }).text) };
          }
          return { type: "text", text: JSON.stringify(item) };
        }),
        ...(typeof candidate.isError === "boolean" ? { isError: candidate.isError } : {}),
      };
    }
  }
  const text = typeof raw === "string" ? raw : JSON.stringify(raw, null, 2);
  return {
    content: [{ type: "text", text }],
    isError: false,
  };
}

export function getToolsForHost(hostKind: HostKind): {
  tools: McpToolDefinition[];
  fipsNames: Set<string>;
  codesNames: Set<string>;
} {
  const fipsTools: McpToolDefinition[] =
    hostKind === "fips" || hostKind === "hub"
      ? [...getFipsMcpTools(), FIPS_CHANGELOG_MCP_TOOL]
      : [];
  const codesTools: McpToolDefinition[] =
    hostKind === "codes" || hostKind === "hub"
      ? [...getCodesMcpTools(), CODES_ADDRESS_MCP_TOOL as unknown as McpToolDefinition]
      : [];

  const fipsNames = new Set(fipsTools.map((t) => t.name));
  const codesNames = new Set(codesTools.map((t) => t.name));

  return {
    tools: [...fipsTools, ...codesTools],
    fipsNames,
    codesNames,
  };
}

export function getServerInfo(hostKind: HostKind): { name: string; version: string } {
  if (hostKind === "fips") {
    return { name: "specverify-fips-mcp", version: "1.0.0" };
  }
  if (hostKind === "codes") {
    return { name: "specverify-codes-mcp", version: "1.0.0" };
  }
  return { name: "specverify-hub-mcp", version: "1.0.0" };
}

export async function handleMcpRequest(
  hostKind: HostKind,
  request: Request,
  _url: URL,
  env: Env
): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: mcpHeaders("text/plain; charset=utf-8") });
  }

  if (request.method === "GET") {
    const origin = resolveOrigin(hostKind, env);
    const headers = mcpHeaders();
    headers.set("Allow", "POST, OPTIONS");
    return new Response(
      JSON.stringify(
        {
          error: "Method Not Allowed — send JSON-RPC 2.0 requests via POST /mcp",
          code: "METHOD_NOT_ALLOWED",
          allowed_methods: ["POST", "OPTIONS"],
          server: getServerInfo(hostKind),
          transport: "streamable-http",
          protocolVersion: DEFAULT_PROTOCOL_VERSION,
          endpoint: `${origin}/mcp`,
          manifest_url: `${origin}/.well-known/mcp.json`,
          example_url: `${origin}/.well-known/mcp.json`,
          hint: 'Send HTTP POST with Content-Type: application/json and body {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}, or GET /.well-known/mcp.json for the discovery manifest.',
          docs: "https://specverify.dev/mcp-docs",
        },
        null,
        2
      ),
      { status: 405, headers }
    );
  }

  if (request.method !== "POST") {
    const origin = resolveOrigin(hostKind, env);
    const headers = mcpHeaders();
    headers.set("Allow", "POST, OPTIONS");
    return new Response(
      JSON.stringify({
        error: "Method Not Allowed — use POST /mcp",
        code: "METHOD_NOT_ALLOWED",
        allowed_methods: ["POST", "OPTIONS"],
        endpoint: `${origin}/mcp`,
        example_url: `${origin}/.well-known/mcp.json`,
        hint: 'Send HTTP POST with Content-Type: application/json and a JSON-RPC 2.0 payload (initialize, tools/list, tools/call).',
      }),
      { status: 405, headers }
    );
  }

  const parsedResult = await readBoundedJson(request, 65536);
  if (!parsedResult.ok) {
    if (parsedResult.reason === "too_large") {
      return jsonRpcError(null, -32600, "Invalid Request: JSON-RPC payload exceeds 64 KB limit", 400);
    }
    return jsonRpcError(null, -32700, "Parse error: invalid JSON payload", 400);
  }
  const parsed = parsedResult.data;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonRpcError(null, -32600, "Invalid Request: expected a JSON-RPC 2.0 object", 400);
  }
  const body = parsed as JsonRpcRequest;

  const id = body.id !== undefined ? body.id : null;

  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return jsonRpcError(id, -32600, "Invalid Request: jsonrpc must be '2.0' and method must be a string", 400);
  }

  const method = body.method;
  const params = body.params && typeof body.params === "object" ? body.params : {};

  if (method === "initialize") {
    const requestedVersion =
      typeof params.protocolVersion === "string" && SUPPORTED_PROTOCOL_VERSIONS.has(params.protocolVersion)
        ? params.protocolVersion
        : DEFAULT_PROTOCOL_VERSION;

    return jsonRpcSuccess(id, {
      protocolVersion: requestedVersion,
      capabilities: {
        tools: {
          listChanged: false,
        },
      },
      serverInfo: getServerInfo(hostKind),
    });
  }

  if (method === "notifications/initialized") {
    if (body.id === undefined) {
      return new Response(null, { status: 202, headers: mcpHeaders("text/plain; charset=utf-8") });
    }
    return jsonRpcSuccess(id, {});
  }

  if (method === "ping") {
    return jsonRpcSuccess(id, {});
  }

  const { tools, fipsNames, codesNames } = getToolsForHost(hostKind);

  if (method === "tools/list") {
    return jsonRpcSuccess(id, { tools });
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (!toolName) {
      return jsonRpcError(id, -32602, "Invalid params: missing tool name", 200, {
        available_tools: tools.map((t) => t.name),
      });
    }

    try {
      if (toolName === "fips_get_changelog" && fipsNames.has(toolName)) {
        const since = typeof toolArgs.since === "string" ? toolArgs.since.trim() : null;
        if (since && !/^\d{4}-\d{2}-\d{2}$/.test(since)) {
          return jsonRpcSuccess(id, {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error: "Invalid 'since' date format; expected YYYY-MM-DD",
                  received: since,
                }),
              },
            ],
            isError: true,
          });
        }
        return jsonRpcSuccess(id, normalizeToolResult(getFipsChangelogSummary(since)));
      }
      if (toolName === "codes_lookup_address" && codesNames.has(toolName)) {
        const rawResult = await callCodesAddressMcpTool(toolArgs, resolveOrigin("codes", env));
        return jsonRpcSuccess(id, normalizeToolResult(rawResult));
      }
      if (fipsNames.has(toolName)) {
        const rawResult = await callFipsMcpTool(toolName, toolArgs, env);
        return jsonRpcSuccess(id, normalizeToolResult(rawResult));
      }
      if (codesNames.has(toolName)) {
        const rawResult = await callCodesMcpTool(toolName, toolArgs);
        return jsonRpcSuccess(id, normalizeToolResult(rawResult));
      }
      return jsonRpcError(id, -32602, `Unknown tool: ${toolName}`, 200, {
        available_tools: tools.map((t) => t.name),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Tool execution failed";
      return jsonRpcSuccess(id, {
        content: [{ type: "text", text: JSON.stringify({ error: message }) }],
        isError: true,
      });
    }
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

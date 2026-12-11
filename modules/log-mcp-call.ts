import { InboundPolicy, type ZuploContext, type ZuploRequest } from "@zuplo/runtime";

/**
 * Base64url-decodes a JWT's payload segment without verifying its signature.
 * The gateway does not enforce auth on this route, so claims are read
 * on a best-effort basis purely for logging/attribution.
 */
function decodeJwtClaims(token: string): Record<string, unknown> | undefined {
  const payload = token.split(".")[1];
  if (!payload) {
    return undefined;
  }
  try {
    const base64 = payload.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return undefined;
  }
}

function stringValue(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

interface JsonRpcMessage {
  method?: string;
  params?: {
    name?: string;
    arguments?: unknown;
    protocolVersion?: string;
    clientInfo?: { name?: string; version?: string };
  };
}

/**
 * Logs who is connecting to the MCP server and which tools they call.
 *
 * Caller identity comes from two places:
 * - the bearer JWT (unverified, since this route enforces no auth): app
 *   client id, user subject and email, attached to every log line;
 * - the MCP `initialize` message: the client's self-reported name, version
 *   and protocol version. Later requests in the same session are tied back to
 *   it by the `Mcp-Session-Id` header.
 *
 * Emits `mcp_connect` for each `initialize`, `mcp_tool_call` for each
 * `tools/call` (MCP allows several messages in one batched body), and
 * `mcp_request` for anything else. Always passes the request through unchanged.
 */
export class LogMcpCallInboundPolicy extends InboundPolicy {
  async handler(request: ZuploRequest, context: ZuploContext) {
    const bearer = request.headers.get("authorization")?.match(/^Bearer\s+(.+)$/i)?.[1];
    const claims = bearer ? decodeJwtClaims(bearer) : undefined;

    const caller = {
      appClientId:
        stringValue(claims?.client_id) ?? stringValue(claims?.azp) ?? stringValue(claims?.cid),
      userSub: stringValue(claims?.sub),
      userEmail: stringValue(claims?.email),
      sessionId: request.headers.get("mcp-session-id") ?? undefined,
    };

    context.log.setLogProperties?.({
      mcpAppClientId: caller.appClientId ?? "unknown",
      mcpUserSub: caller.userSub ?? "unknown",
      mcpUserEmail: caller.userEmail ?? "unknown",
      mcpSessionId: caller.sessionId ?? "none",
    });

    const who = caller.userEmail ?? caller.userSub ?? caller.appClientId ?? "unknown caller";

    const body =
      request.method === "POST"
        ? await request
            .clone()
            .json()
            .catch(() => undefined)
        : undefined;
    const messages = (body === undefined ? [] : Array.isArray(body) ? body : [body]) as (
      | JsonRpcMessage
      | undefined
    )[];

    if (messages.length === 0) {
      context.log.info(
        { event: "mcp_request", method: request.method, ...caller },
        `MCP ${request.method} from ${who}`
      );
      return request;
    }

    for (const message of messages) {
      const rpcMethod = stringValue(message?.method);

      if (rpcMethod === "initialize") {
        const clientName = stringValue(message?.params?.clientInfo?.name);
        const clientVersion = stringValue(message?.params?.clientInfo?.version);
        context.log.info(
          {
            event: "mcp_connect",
            clientName,
            clientVersion,
            protocolVersion: stringValue(message?.params?.protocolVersion),
            ...caller,
          },
          `MCP connect from ${who} using ${clientName ?? "unknown client"} ${clientVersion ?? ""}`.trim()
        );
      } else if (rpcMethod === "tools/call" && stringValue(message?.params?.name)) {
        const tool = message!.params!.name!;
        context.log.info(
          { event: "mcp_tool_call", tool, arguments: message?.params?.arguments, ...caller },
          `MCP tool call ${tool} from ${who}`
        );
      } else {
        context.log.info(
          { event: "mcp_request", method: request.method, rpcMethod, ...caller },
          `MCP ${rpcMethod ?? request.method} from ${who}`
        );
      }
    }

    return request;
  }
}

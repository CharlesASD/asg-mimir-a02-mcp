import OAuthProvider from "@cloudflare/workers-oauth-provider";
import {
  checkAndIncrementDailyRateLimit,
  isEmergencyRevoked,
  recordAuditEvent,
} from "./audit";
import {
  BoundaryViolationError,
  FileTooLargeError,
  readAuthorizedFile,
  searchPermittedDrives,
  submitFileToIntake,
} from "./drive";
import { googleAuthHandler } from "./google-auth";
import { validateActorIdentity, validateSubmitFileName } from "./policy";
import type { AuthProps, Env } from "./types";

const TOOLS = [
  {
    name: "mimir_search_files",
    description:
      "Search across Alpine Shift Group's 7 permitted Operational & Brand Shared Drives (ABT, LFG, ASD, BB, KB, TECH, AI) by keyword, topic, or brand. Executive Vaults are excluded.",
    inputSchema: {
      type: "object",
      required: ["query"],
      properties: {
        query: { type: "string", minLength: 1, maxLength: 200 },
        brand: {
          type: "string",
          enum: ["ALL", "ABT", "LFG", "ASD", "BB", "KB", "TECH", "AI"],
          default: "ALL",
        },
        max_results: { type: "integer", minimum: 1, maximum: 30, default: 15 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "mimir_read_file",
    description:
      "Read an authorized Google Doc, Sheet, Markdown, CSV, or text file by Drive file_id with automatic export and deterministic chunking for large documents.",
    inputSchema: {
      type: "object",
      required: ["file_id"],
      properties: {
        file_id: { type: "string", minLength: 5, maxLength: 120 },
        chunk_index: { type: "integer", minimum: 0, default: 0 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "mimir_submit_file",
    description:
      "Create a new report or deliverable exclusively in Mimir's designated Staging/Intake folder so Mimir can classify, name, log, and file it. Create-only (cannot overwrite or delete).",
    inputSchema: {
      type: "object",
      required: ["file_name", "content", "brand"],
      properties: {
        file_name: { type: "string", minLength: 3, maxLength: 140 },
        content: { type: "string", minLength: 1 },
        brand: {
          type: "string",
          enum: ["ASG", "ABT", "LFG", "ASD", "BB"],
        },
        notes: { type: "string", maxLength: 500 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
];

function isAllowedOrigin(request: Request, env: Env): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  const allowed = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return allowed.includes(origin);
}

function jsonRpc(id: unknown, result: unknown): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function jsonRpcError(id: unknown, code: number, message: string): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function toolResult(payload: unknown, isError = false) {
  return {
    ...(isError ? { isError: true } : {}),
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
  };
}

async function runTool(
  name: string,
  args: Record<string, unknown>,
  env: Env,
  props: AuthProps
) {
  const nowIso = new Date().toISOString();

  // 1. Emergency revocation kill switch
  if (await isEmergencyRevoked(env)) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email || "unknown",
      action: "EMERGENCY_REVOKED",
      target: name,
      outcome: "BLOCKED",
      reason: "Emergency revocation switch is active in AUDIT_KV.",
    });
    return toolResult(
      { error: "EMERGENCY_REVOKED", message: "Mimir MCP access is suspended by executive control." },
      true
    );
  }

  // 2. Owner identity validation
  const idCheck = validateActorIdentity(props.email, env.ALLOWED_USER_EMAIL);
  if (!idCheck.allowed) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email || "unknown",
      action: "DENIED",
      target: name,
      outcome: "DENIED",
      reason: idCheck.code,
    });
    return toolResult({ error: idCheck.code }, true);
  }

  // 3. Daily rate limit
  const rate = await checkAndIncrementDailyRateLimit(env);
  if (!rate.allowed) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email,
      action: "RATE_LIMITED",
      target: name,
      outcome: "BLOCKED",
      reason: `Daily ceiling (${rate.limit}/day) reached.`,
    });
    return toolResult({ error: "RATE_LIMIT_EXCEEDED", message: "Daily request limit reached." }, true);
  }

  try {
    if (name === "mimir_search_files") {
      const query = String(args.query || "").trim();
      const brand = args.brand ? String(args.brand) : "ALL";
      const maxResults = typeof args.max_results === "number" ? args.max_results : 15;
      if (!query) return toolResult({ error: "MISSING_QUERY", message: "query is required." }, true);

      const files = await searchPermittedDrives(env, query, brand, maxResults);
      await recordAuditEvent(env, {
        timestamp_utc: nowIso,
        consumer_id: env.CONSUMER_ID,
        recipient: env.AUTHORIZED_RECIPIENT,
        actor_email: props.email,
        action: "SEARCH",
        target: `${brand}:${query}`,
        outcome: "ALLOWED",
        reason: `Returned ${files.length} file(s).`,
      });
      return toolResult({ query, brand, count: files.length, files });
    }

    if (name === "mimir_read_file") {
      const fileId = String(args.file_id || "").trim();
      const chunkIndex = typeof args.chunk_index === "number" ? args.chunk_index : 0;
      if (!fileId) return toolResult({ error: "MISSING_FILE_ID", message: "file_id is required." }, true);

      const result = await readAuthorizedFile(env, fileId, chunkIndex);
      await recordAuditEvent(env, {
        timestamp_utc: nowIso,
        consumer_id: env.CONSUMER_ID,
        recipient: env.AUTHORIZED_RECIPIENT,
        actor_email: props.email,
        action: "READ",
        target: `${result.name} (${fileId})`,
        outcome: "ALLOWED",
        reason: `Read chunk ${result.chunk_index + 1}/${result.total_chunks} (${result.full_document_bytes} bytes).`,
      });
      return toolResult(result);
    }

    if (name === "mimir_submit_file") {
      const fileName = String(args.file_name || "").trim();
      const content = String(args.content || "");
      const brand = String(args.brand || "ASG").trim();
      const notes = args.notes ? String(args.notes) : undefined;

      const fnCheck = validateSubmitFileName(fileName);
      if (!fnCheck.allowed) {
        await recordAuditEvent(env, {
          timestamp_utc: nowIso,
          consumer_id: env.CONSUMER_ID,
          recipient: env.AUTHORIZED_RECIPIENT,
          actor_email: props.email,
          action: "DENIED",
          target: fileName || "unnamed",
          outcome: "DENIED",
          reason: fnCheck.code,
        });
        return toolResult({ error: fnCheck.code, message: fnCheck.reason }, true);
      }
      if (!content.trim()) {
        return toolResult({ error: "EMPTY_CONTENT", message: "content cannot be empty." }, true);
      }

      const created = await submitFileToIntake(env, fileName, content, brand, notes);
      await recordAuditEvent(env, {
        timestamp_utc: nowIso,
        consumer_id: env.CONSUMER_ID,
        recipient: env.AUTHORIZED_RECIPIENT,
        actor_email: props.email,
        action: "SUBMIT",
        target: `${created.name} (${created.file_id})`,
        outcome: "ALLOWED",
        reason: `Submitted ${created.size_bytes} bytes for ${brand} to Mimir Intake.`,
      });
      return toolResult({
        status: "SUBMITTED_TO_MIMIR_INTAKE",
        ...created,
        message: "File created in Mimir Staging/Intake folder for automated classification, naming, and filing.",
      });
    }

    return toolResult({ error: "UNKNOWN_TOOL", message: `Unknown tool: ${name}` }, true);
  } catch (err) {
    if (err instanceof BoundaryViolationError) {
      await recordAuditEvent(env, {
        timestamp_utc: nowIso,
        consumer_id: env.CONSUMER_ID,
        recipient: env.AUTHORIZED_RECIPIENT,
        actor_email: props.email,
        action: "DENIED",
        target: name,
        outcome: "DENIED",
        reason: err.code,
      });
      return toolResult({ error: err.code, message: err.message }, true);
    }
    if (err instanceof FileTooLargeError) {
      await recordAuditEvent(env, {
        timestamp_utc: nowIso,
        consumer_id: env.CONSUMER_ID,
        recipient: env.AUTHORIZED_RECIPIENT,
        actor_email: props.email,
        action: "DENIED",
        target: name,
        outcome: "DENIED",
        reason: `FILE_TOO_LARGE (${err.byteLength} > ${err.maxBytes})`,
      });
      return toolResult({ error: "FILE_TOO_LARGE", message: err.message }, true);
    }
    throw err;
  }
}

const mcpApiHandler = {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext & { props?: AuthProps }
  ): Promise<Response> {
    if (!isAllowedOrigin(request, env)) {
      return new Response(JSON.stringify({ error: "FORBIDDEN_ORIGIN" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    let body: { id?: unknown; method?: string; params?: Record<string, unknown> };
    try {
      body = (await request.json()) as { id?: unknown; method?: string; params?: Record<string, unknown> };
    } catch {
      return jsonRpcError(null, -32700, "Parse error");
    }

    const id = body.id ?? null;
    const method = body.method || "";
    const props = ctx.props || { email: "", hostedDomain: "" };

    if (method === "notifications/initialized") return new Response(null, { status: 202 });
    if (method === "ping") return jsonRpc(id, {});
    if (method === "initialize") {
      return jsonRpc(id, {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: {
          name: "Mimir Snowflake — ASG-A02 Direct Operational MCP",
          version: "2.0.0",
        },
      });
    }
    if (method === "tools/list") {
      return jsonRpc(id, { tools: TOOLS });
    }
    if (method === "tools/call") {
      const params = body.params || {};
      const toolName = String(params.name || "");
      const args = (params.arguments || {}) as Record<string, unknown>;
      const result = await runTool(toolName, args, env, props);
      return jsonRpc(id, result);
    }

    return jsonRpcError(id, -32601, `Method not found: ${method}`);
  },
};

export default new OAuthProvider({
  apiRoute: "/mcp",
  apiHandler: mcpApiHandler as any,
  defaultHandler: googleAuthHandler as any,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
});

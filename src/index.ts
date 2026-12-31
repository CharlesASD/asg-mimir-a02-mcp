import OAuthProvider from "@cloudflare/workers-oauth-provider";
import {
  checkAndIncrementDailyRateLimit,
  isEmergencyRevoked,
  recordAuditEvent,
} from "./audit";
import {
  EvidenceTooLargeError,
  fetchEvidenceManifest,
  fetchEvidencePacketContent,
} from "./drive";
import { googleAuthHandler } from "./google-auth";
import {
  EVIDENCE_ID_REGEX,
  VERSION_REGEX,
  validateActorIdentity,
  validateEvidenceItem,
  verifyContentSha256,
} from "./policy";
import type { AuthProps, Env } from "./types";

const TOOL_DEFINITION = {
  name: "mimir_get_approved_evidence",
  description:
    "Read-only retrieval of specifically approved, unexpired evidence packets released by Mimir Snowflake for ASG-A02.",
  inputSchema: {
    type: "object",
    required: ["action"],
    properties: {
      action: { type: "string", enum: ["list_available", "get_by_id"] },
      evidence_id: { type: "string", pattern: "^EVD-\\d{4}-\\d{4}$" },
      expected_version: { type: "string", pattern: "^v\\d+\\.\\d+$" },
      classification_filter: {
        type: "string",
        enum: ["ALL", "Public", "Internal", "Confidential"],
        default: "ALL",
      },
    },
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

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

async function runEvidenceTool(
  args: Record<string, unknown>,
  env: Env,
  props: AuthProps
) {
  const nowIso = new Date().toISOString();
  const action = String(args.action || "");
  const evidenceId = args.evidence_id ? String(args.evidence_id) : undefined;
  const expectedVersion = args.expected_version ? String(args.expected_version) : undefined;
  const classificationFilter = String(args.classification_filter || "ALL");

  if (action !== "list_available" && action !== "get_by_id") {
    return toolResult({ error: "INVALID_ACTION", message: "action must be list_available or get_by_id." }, true);
  }
  if (evidenceId && !EVIDENCE_ID_REGEX.test(evidenceId)) {
    return toolResult({ error: "INVALID_EVIDENCE_ID", message: "Malformed evidence_id." }, true);
  }
  if (expectedVersion && !VERSION_REGEX.test(expectedVersion)) {
    return toolResult({ error: "INVALID_VERSION", message: "Malformed expected_version." }, true);
  }

  // 1. Emergency revocation kill switch
  if (await isEmergencyRevoked(env)) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email || "unknown",
      action: "EMERGENCY_REVOKED",
      evidence_id: evidenceId || "ALL",
      version: expectedVersion || "N/A",
      outcome: "BLOCKED",
      reason: "Emergency revocation switch is active in AUDIT_KV.",
    });
    return toolResult(
      { error: "EMERGENCY_REVOKED", message: "Evidence access has been suspended by Alpine Shift Group executive control." },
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
      evidence_id: evidenceId || "ALL",
      version: expectedVersion || "N/A",
      outcome: "DENIED",
      reason: idCheck.code,
    });
    return toolResult({ error: idCheck.code }, true);
  }

  // 3. Daily rate limit (APR-017)
  const rate = await checkAndIncrementDailyRateLimit(env);
  if (!rate.allowed) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email,
      action: "RATE_LIMITED",
      evidence_id: evidenceId || "ALL",
      version: expectedVersion || "N/A",
      outcome: "BLOCKED",
      reason: `Daily ceiling (${rate.limit}/day) reached.`,
    });
    return toolResult({ error: "RATE_LIMIT_EXCEEDED", message: "Daily evidence retrieval limit reached." }, true);
  }

  // 4. Load manifest strictly from the single isolated holding folder
  const manifest = await fetchEvidenceManifest(env);
  const policyCtx = {
    allowedOwnerEmail: env.ALLOWED_USER_EMAIL,
    authorizedRecipient: env.AUTHORIZED_RECIPIENT,
    nowMs: Date.now(),
  };

  const validItems = manifest.items.filter((item) => validateEvidenceItem(item, policyCtx).allowed);

  if (action === "list_available") {
    const filtered =
      classificationFilter === "ALL"
        ? validItems
        : validItems.filter((i) => i.classification === classificationFilter);

    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email,
      action: "LIST",
      evidence_id: "ALL",
      version: manifest.manifest_version,
      outcome: "ALLOWED",
      reason: `Listed ${filtered.length} approved packet(s).`,
    });

    return toolResult({
      recipient: env.AUTHORIZED_RECIPIENT,
      count: filtered.length,
      available_evidence: filtered.map((i) => ({
        evidence_id: i.evidence_id,
        title: i.title,
        classification: i.classification,
        approval_status: i.approval_status,
        version: i.version,
        authorized_recipient: i.authorized_recipient,
        expires_at: i.expires_at,
        limitations: i.limitations,
      })),
    });
  }

  if (!evidenceId) {
    return toolResult({ error: "MISSING_EVIDENCE_ID", message: "evidence_id is required when action is get_by_id." }, true);
  }

  const rawMatch = manifest.items.find((i) => i.evidence_id === evidenceId);
  if (!rawMatch) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email,
      action: "DENIED",
      evidence_id: evidenceId,
      version: expectedVersion || "N/A",
      outcome: "DENIED",
      reason: "EVIDENCE_NOT_FOUND",
    });
    return toolResult({ error: "EVIDENCE_NOT_AVAILABLE", message: "Requested evidence is not approved, has expired, or is unavailable." }, true);
  }

  const itemCheck = validateEvidenceItem(rawMatch, policyCtx, expectedVersion);
  if (!itemCheck.allowed) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email,
      action: "DENIED",
      evidence_id: evidenceId,
      version: expectedVersion || rawMatch.version || "N/A",
      outcome: "DENIED",
      reason: itemCheck.code,
    });
    return toolResult({ error: "EVIDENCE_NOT_AVAILABLE", message: "Requested evidence is not approved, version-mismatched, or expired." }, true);
  }

  // 5. Fetch exact file (enforcing MAX_EVIDENCE_BYTES) & verify SHA-256 checksum before release
  let mimeType: string;
  let contentText: string;
  try {
    const fetched = await fetchEvidencePacketContent(env, rawMatch.file_name);
    mimeType = fetched.mimeType;
    contentText = fetched.contentText;
  } catch (err) {
    if (err instanceof EvidenceTooLargeError) {
      await recordAuditEvent(env, {
        timestamp_utc: nowIso,
        consumer_id: env.CONSUMER_ID,
        recipient: env.AUTHORIZED_RECIPIENT,
        actor_email: props.email,
        action: "DENIED",
        evidence_id: evidenceId,
        version: rawMatch.version,
        outcome: "DENIED",
        reason: `EVIDENCE_TOO_LARGE (${err.byteLength} > ${err.maxBytes} bytes)`,
      });
      return toolResult(
        {
          error: "EVIDENCE_TOO_LARGE",
          message: "Requested evidence exceeds the configured maximum size limit; release blocked.",
        },
        true
      );
    }
    throw err;
  }
  const hashOk = await verifyContentSha256(contentText, rawMatch.sha256);
  if (!hashOk) {
    await recordAuditEvent(env, {
      timestamp_utc: nowIso,
      consumer_id: env.CONSUMER_ID,
      recipient: env.AUTHORIZED_RECIPIENT,
      actor_email: props.email,
      action: "DENIED",
      evidence_id: evidenceId,
      version: rawMatch.version,
      outcome: "DENIED",
      reason: "SHA256_INTEGRITY_MISMATCH",
    });
    return toolResult({ error: "INTEGRITY_CHECK_FAILED", message: "Evidence checksum validation failed; release blocked." }, true);
  }

  await recordAuditEvent(env, {
    timestamp_utc: nowIso,
    consumer_id: env.CONSUMER_ID,
    recipient: env.AUTHORIZED_RECIPIENT,
    actor_email: props.email,
    action: "GET",
    evidence_id: rawMatch.evidence_id,
    version: rawMatch.version,
    outcome: "ALLOWED",
    reason: `Released ${rawMatch.classification} packet (${rawMatch.version}).`,
  });

  return toolResult({
    evidence_id: rawMatch.evidence_id,
    title: rawMatch.title,
    classification: rawMatch.classification,
    source_references: rawMatch.source_references,
    approval_status: rawMatch.approval_status,
    version: rawMatch.version,
    sha256: rawMatch.sha256,
    authorized_recipient: rawMatch.authorized_recipient,
    approved_by: rawMatch.approved_by,
    approved_at: rawMatch.approved_at,
    expires_at: rawMatch.expires_at,
    limitations: rawMatch.limitations,
    content_mime_type: mimeType,
    content_text: contentText,
  });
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

    if (method === "notifications/initialized") {
      return new Response(null, { status: 202 });
    }
    if (method === "ping") {
      return jsonRpc(id, {});
    }
    if (method === "initialize") {
      return jsonRpc(id, {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: {
          name: "Mimir Snowflake — ASG-A02 Evidence Server",
          version: "1.0.0",
        },
      });
    }
    if (method === "tools/list") {
      return jsonRpc(id, { tools: [TOOL_DEFINITION] });
    }
    if (method === "tools/call") {
      const params = body.params || {};
      if (params.name !== "mimir_get_approved_evidence") {
        return jsonRpcError(id, -32602, "Unknown tool");
      }
      const args = (params.arguments || {}) as Record<string, unknown>;
      const result = await runEvidenceTool(args, env, props);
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

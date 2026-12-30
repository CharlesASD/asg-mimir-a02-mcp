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

  // 5. Fetch exact file & verify SHA-256 checksum before release
  const { mimeType, contentText } = await fetchEvidencePacketContent(env, rawMatch.file_name);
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

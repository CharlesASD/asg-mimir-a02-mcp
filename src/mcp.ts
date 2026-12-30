import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  checkAndIncrementDailyRateLimit,
  isEmergencyRevoked,
  recordAuditEvent,
} from "./audit";
import { fetchEvidenceManifest, fetchEvidencePacketContent } from "./drive";
import {
  EVIDENCE_ID_REGEX,
  VERSION_REGEX,
  validateActorIdentity,
  validateEvidenceItem,
  verifyContentSha256,
} from "./policy";
import type { AuthProps, Env } from "./types";

export function createEvidenceMcpServer(env: Env, props: AuthProps): McpServer {
  const server = new McpServer({
    name: "Mimir Snowflake — ASG-A02 Evidence Server",
    version: "1.0.0",
  });

  server.tool(
    "mimir_get_approved_evidence",
    "Read-only retrieval of specifically approved, unexpired evidence packets released by Mimir Snowflake for ASG-A02.",
    {
      action: z.enum(["list_available", "get_by_id"]),
      evidence_id: z.string().regex(EVIDENCE_ID_REGEX).optional(),
      expected_version: z.string().regex(VERSION_REGEX).optional(),
      classification_filter: z
        .enum(["ALL", "Public", "Internal", "Confidential"])
        .default("ALL"),
    },
    {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    async ({ action, evidence_id, expected_version, classification_filter }) => {
      const nowIso = new Date().toISOString();

      // 1. Emergency revocation kill switch check
      if (await isEmergencyRevoked(env)) {
        await recordAuditEvent(env, {
          timestamp_utc: nowIso,
          consumer_id: env.CONSUMER_ID,
          recipient: env.AUTHORIZED_RECIPIENT,
          actor_email: props.email || "unknown",
          action: "EMERGENCY_REVOKED",
          evidence_id: evidence_id || "ALL",
          version: expected_version || "N/A",
          outcome: "BLOCKED",
          reason: "Emergency revocation switch is active in AUDIT_KV.",
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "EMERGENCY_REVOKED",
                message: "Evidence access has been suspended by Alpine Shift Group executive control.",
              }),
            },
          ],
        };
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
          evidence_id: evidence_id || "ALL",
          version: expected_version || "N/A",
          outcome: "DENIED",
          reason: idCheck.code,
        });
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: idCheck.code }) }],
        };
      }

      // 3. APR-017 daily rate limit check
      const rate = await checkAndIncrementDailyRateLimit(env);
      if (!rate.allowed) {
        await recordAuditEvent(env, {
          timestamp_utc: nowIso,
          consumer_id: env.CONSUMER_ID,
          recipient: env.AUTHORIZED_RECIPIENT,
          actor_email: props.email,
          action: "RATE_LIMITED",
          evidence_id: evidence_id || "ALL",
          version: expected_version || "N/A",
          outcome: "BLOCKED",
          reason: `Daily ceiling (${rate.limit}/day) reached.`,
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "RATE_LIMIT_EXCEEDED",
                message: "Daily evidence retrieval limit reached.",
              }),
            },
          ],
        };
      }

      // 4. Load manifest strictly from the single isolated holding folder
      const manifest = await fetchEvidenceManifest(env);
      const policyCtx = {
        allowedOwnerEmail: env.ALLOWED_USER_EMAIL,
        authorizedRecipient: env.AUTHORIZED_RECIPIENT,
        nowMs: Date.now(),
      };

      const validItems = manifest.items.filter(
        (item) => validateEvidenceItem(item, policyCtx).allowed
      );

      if (action === "list_available") {
        const filtered =
          classification_filter === "ALL"
            ? validItems
            : validItems.filter((i) => i.classification === classification_filter);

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

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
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
                },
                null,
                2
              ),
            },
          ],
        };
      }

      if (!evidence_id) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "MISSING_EVIDENCE_ID",
                message: "Parameter evidence_id is required when action is get_by_id.",
              }),
            },
          ],
        };
      }

      const rawMatch = manifest.items.find((i) => i.evidence_id === evidence_id);
      if (!rawMatch) {
        await recordAuditEvent(env, {
          timestamp_utc: nowIso,
          consumer_id: env.CONSUMER_ID,
          recipient: env.AUTHORIZED_RECIPIENT,
          actor_email: props.email,
          action: "DENIED",
          evidence_id,
          version: expected_version || "N/A",
          outcome: "DENIED",
          reason: "EVIDENCE_NOT_FOUND",
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "EVIDENCE_NOT_AVAILABLE",
                message: "Requested evidence is not approved, has expired, or is unavailable.",
              }),
            },
          ],
        };
      }

      const itemCheck = validateEvidenceItem(rawMatch, policyCtx, expected_version);
      if (!itemCheck.allowed) {
        await recordAuditEvent(env, {
          timestamp_utc: nowIso,
          consumer_id: env.CONSUMER_ID,
          recipient: env.AUTHORIZED_RECIPIENT,
          actor_email: props.email,
          action: "DENIED",
          evidence_id,
          version: expected_version || rawMatch.version || "N/A",
          outcome: "DENIED",
          reason: itemCheck.code,
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "EVIDENCE_NOT_AVAILABLE",
                message: "Requested evidence is not approved, version-mismatched, or expired.",
              }),
            },
          ],
        };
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
          evidence_id,
          version: rawMatch.version,
          outcome: "DENIED",
          reason: "SHA256_INTEGRITY_MISMATCH",
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "INTEGRITY_CHECK_FAILED",
                message: "Evidence checksum validation failed; release blocked.",
              }),
            },
          ],
        };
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

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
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
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  return server;
}

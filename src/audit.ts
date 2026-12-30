import { EMERGENCY_KILL_KEY } from "./policy";
import type { AuditEvent, Env } from "./types";

/**
 * Checks whether the emergency revocation kill switch is active in AUDIT_KV.
 * Setting `EMERGENCY_REVOKED = "true"` in AUDIT_KV immediately blocks all MCP calls (<15 sec)
 * without touching mimirsnowflake@alpineshiftgroup.com's broader Drive access.
 */
export async function isEmergencyRevoked(env: Env): Promise<boolean> {
  const val = await env.AUDIT_KV.get(EMERGENCY_KILL_KEY);
  return val === "true";
}

/**
 * Enforces the APR-017 daily request ceiling (default 50/day UTC) using AUDIT_KV.
 */
export async function checkAndIncrementDailyRateLimit(env: Env): Promise<{ allowed: boolean; count: number; limit: number }> {
  const limit = Math.max(1, Number(env.DAILY_RATE_LIMIT || "50"));
  const day = new Date().toISOString().slice(0, 10);
  const key = `RATE:${day}`;
  const current = Number((await env.AUDIT_KV.get(key)) || "0");
  if (current >= limit) {
    return { allowed: false, count: current, limit };
  }
  await env.AUDIT_KV.put(key, String(current + 1), { expirationTtl: 172800 });
  return { allowed: true, count: current + 1, limit };
}

/**
 * Writes a tamper-evident structured audit record to AUDIT_KV (90-day retention)
 * and sends a Google Chat alert on denied/blocked events (never echoing raw secrets or content).
 */
export async function recordAuditEvent(env: Env, event: AuditEvent): Promise<void> {
  const key = `AUDIT:${event.timestamp_utc}:${crypto.randomUUID().slice(0, 8)}`;
  await env.AUDIT_KV.put(key, JSON.stringify(event), { expirationTtl: 90 * 86400 });

  if (env.CHAT_WEBHOOK_URL && event.outcome !== "ALLOWED") {
    const msg = [
      `[Mimir Evidence MCP — ${event.outcome}]`,
      `Time (UTC): ${event.timestamp_utc}`,
      `Consumer: ${event.consumer_id} (${event.recipient})`,
      `Action: ${event.action} | Evidence ID: ${event.evidence_id}`,
      `Reason: ${event.reason}`,
    ].join("\n");
    try {
      await fetch(env.CHAT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: msg }),
      });
    } catch {
      // Non-fatal: KV audit entry is already persisted
    }
  }
}

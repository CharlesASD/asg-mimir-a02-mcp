import { EMERGENCY_KILL_KEY } from "./policy";
import type { AuditEvent, Env } from "./types";

const AUDIT_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days

export async function isEmergencyRevoked(env: Env): Promise<boolean> {
  const flag = await env.AUDIT_KV.get(EMERGENCY_KILL_KEY);
  return flag === "true" || flag === "1";
}

export async function checkAndIncrementDailyRateLimit(
  env: Env
): Promise<{ allowed: boolean; count: number; limit: number }> {
  const limit = Math.max(1, Number.parseInt(env.DAILY_RATE_LIMIT || "50", 10) || 50);
  const todayUtc = new Date().toISOString().slice(0, 10);
  const key = `RATE:${todayUtc}`;
  const current = Number.parseInt((await env.AUDIT_KV.get(key)) || "0", 10) || 0;
  if (current >= limit) {
    return { allowed: false, count: current, limit };
  }
  const next = current + 1;
  await env.AUDIT_KV.put(key, String(next), { expirationTtl: 48 * 60 * 60 });
  return { allowed: true, count: next, limit };
}

export async function recordAuditEvent(env: Env, event: AuditEvent): Promise<void> {
  const key = `AUDIT:${event.timestamp_utc}:${crypto.randomUUID()}`;
  await env.AUDIT_KV.put(key, JSON.stringify(event), {
    expirationTtl: AUDIT_TTL_SECONDS,
  });

  // Optional Google Chat alert for security denials, revocations, or new file submissions
  if (
    env.CHAT_WEBHOOK_URL &&
    (event.outcome !== "ALLOWED" || event.action === "SUBMIT")
  ) {
    try {
      await fetch(env.CHAT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `[Mimir MCP | ${event.recipient}] ${event.action} (${event.outcome}) — ${event.target}: ${event.reason}`,
        }),
      });
    } catch {
      // Never block primary operation if webhook is unreachable
    }
  }
}

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtureDir = path.join(__dirname, "fixtures");

// Import compiled policy & audit modules (built via esbuild or tsx in CI/local)
const policyModPath = path.join(__dirname, ".build", "policy.mjs");
const auditModPath = path.join(__dirname, ".build", "audit.mjs");
const policy = await import(policyModPath);
const audit = await import(auditModPath);

const manifest = JSON.parse(
  fs.readFileSync(path.join(fixtureDir, "manifest.synthetic.json"), "utf8")
);
const validPacketText = fs.readFileSync(
  path.join(fixtureDir, "EVD-2026-0001_SYNTHETIC_Valid-Packet_v1.0.md"),
  "utf8"
);
const validSha256 = crypto.createHash("sha256").update(validPacketText, "utf8").digest("hex");
manifest.items[0].sha256 = validSha256;

const baseCtx = {
  allowedOwnerEmail: "charles@alpineshiftgroup.com",
  authorizedRecipient: "ASG-A02",
  nowMs: Date.parse("2026-12-30T12:00:00Z"),
};

function createMemoryKv() {
  const store = new Map();
  return {
    async get(k) { return store.has(k) ? store.get(k) : null; },
    async put(k, v) { store.set(k, v); },
    async delete(k) { store.delete(k); },
    _store: store,
  };
}

test("1. Actor identity rejects non-owner emails and accepts executive owner", () => {
  assert.equal(policy.validateActorIdentity("charles@alpineshiftgroup.com", "charles@alpineshiftgroup.com").allowed, true);
  assert.equal(policy.validateActorIdentity("other@alpineshiftgroup.com", "charles@alpineshiftgroup.com").code, "UNAUTHORIZED_IDENTITY");
  assert.equal(policy.validateActorIdentity("", "charles@alpineshiftgroup.com").code, "UNAUTHORIZED_IDENTITY");
});

test("2. Valid approved evidence passes governance checks and SHA-256 verification", async () => {
  const item = manifest.items[0];
  assert.equal(policy.validateEvidenceItem(item, baseCtx, "v1.0").allowed, true);
  assert.equal(await policy.verifyContentSha256(validPacketText, item.sha256), true);
});

test("3. Exact evidence-version mismatch and tampered SHA-256 are blocked", async () => {
  const item = manifest.items[0];
  assert.equal(policy.validateEvidenceItem(item, baseCtx, "v2.0").code, "VERSION_MISMATCH");
  assert.equal(await policy.verifyContentSha256(validPacketText + "\ntampered", item.sha256), false);
});

test("4. Expired evidence is automatically blocked", () => {
  assert.equal(policy.validateEvidenceItem(manifest.items[1], baseCtx).code, "EXPIRED");
});

test("5. Revoked and pending-approval evidence are blocked", () => {
  assert.equal(policy.validateEvidenceItem(manifest.items[2], baseCtx).code, "NOT_APPROVED");
  assert.equal(policy.validateEvidenceItem(manifest.items[3], baseCtx).code, "NOT_APPROVED");
});

test("6. Owner-controlled approval rejects non-owner approvers", () => {
  assert.equal(policy.validateEvidenceItem(manifest.items[4], baseCtx).code, "INVALID_APPROVER");
});

test("7. Recipient isolation blocks packets issued for other agents", () => {
  assert.equal(policy.validateEvidenceItem(manifest.items[5], baseCtx).code, "RECIPIENT_MISMATCH");
});

test("8. Classification ceiling hard-blocks Executive Only packets even if marked approved", () => {
  assert.equal(policy.validateEvidenceItem(manifest.items[6], baseCtx).code, "CLASSIFICATION_BLOCKED");
});

test("9. Path traversal filenames are hard-blocked", () => {
  assert.equal(policy.validateEvidenceItem(manifest.items[7], baseCtx).code, "UNSAFE_FILENAME");
});

test("10. Emergency revocation kill switch, daily rate limit (50/day), and KV audit logging work", async () => {
  const kv = createMemoryKv();
  const env = { AUDIT_KV: kv, DAILY_RATE_LIMIT: "2" };

  assert.equal(await audit.isEmergencyRevoked(env), false);
  await kv.put("EMERGENCY_REVOKED", "true");
  assert.equal(await audit.isEmergencyRevoked(env), true);

  assert.equal((await audit.checkAndIncrementDailyRateLimit(env)).allowed, true);
  assert.equal((await audit.checkAndIncrementDailyRateLimit(env)).allowed, true);
  assert.equal((await audit.checkAndIncrementDailyRateLimit(env)).allowed, false);

  await audit.recordAuditEvent(env, {
    timestamp_utc: "2026-12-30T12:00:00Z",
    consumer_id: "CON-006",
    recipient: "ASG-A02",
    actor_email: "charles@alpineshiftgroup.com",
    action: "DENIED",
    evidence_id: "EVD-2026-0007",
    version: "v1.0",
    outcome: "DENIED",
    reason: "CLASSIFICATION_BLOCKED",
  });
  const auditKeys = [...kv._store.keys()].filter((k) => k.startsWith("AUDIT:"));
  assert.equal(auditKeys.length, 1);
  const stored = JSON.parse(kv._store.get(auditKeys[0]));
  assert.equal(stored.outcome, "DENIED");
  assert.equal(stored.reason, "CLASSIFICATION_BLOCKED");
});

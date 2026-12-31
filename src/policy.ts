import type { EvidenceManifestItem } from "./types";

export const ALLOWED_CLASSIFICATIONS = new Set(["Public", "Internal", "Confidential"]);
export const SAFE_FILENAME_REGEX = /^[A-Za-z0-9._-]{3,140}$/;
export const EVIDENCE_ID_REGEX = /^EVD-\d{4}-\d{4}$/;
export const VERSION_REGEX = /^v\d+\.\d+$/;
export const EMERGENCY_KILL_KEY = "EMERGENCY_REVOKED";
export const DEFAULT_MAX_EVIDENCE_BYTES = 1048576; // 1 MB default

/**
 * Resolves the configured MAX_EVIDENCE_BYTES limit, falling back to 1 MB (1048576 bytes).
 */
export function resolveMaxEvidenceBytes(raw?: string): number {
  if (!raw) return DEFAULT_MAX_EVIDENCE_BYTES;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_MAX_EVIDENCE_BYTES;
  }
  return parsed;
}

/**
 * Validates that an evidence packet's UTF-8 byte length does not exceed the configured ceiling.
 */
export function validateEvidenceSize(byteLength: number, maxBytes: number): ValidationResult {
  if (!Number.isFinite(byteLength) || byteLength < 0) {
    return {
      allowed: false,
      code: "INVALID_SIZE",
      reason: "Invalid evidence byte length.",
    };
  }
  if (byteLength > maxBytes) {
    return {
      allowed: false,
      code: "EVIDENCE_TOO_LARGE",
      reason: `Evidence size (${byteLength} bytes) exceeds configured limit (${maxBytes} bytes).`,
    };
  }
  return {
    allowed: true,
    code: "OK",
    reason: "Evidence size within configured limit.",
  };
}

export interface PolicyContext {
  allowedOwnerEmail: string;
  authorizedRecipient: string;
  nowMs: number;
}

export interface ValidationResult {
  allowed: boolean;
  code: string;
  reason: string;
}

/**
 * Validates that the authenticated OAuth identity matches the single executive owner.
 */
export function validateActorIdentity(
  actorEmail: string,
  allowedOwnerEmail: string
): ValidationResult {
  if (!actorEmail || actorEmail.toLowerCase() !== allowedOwnerEmail.toLowerCase()) {
    return {
      allowed: false,
      code: "UNAUTHORIZED_IDENTITY",
      reason: "Authenticated identity does not match executive owner.",
    };
  }
  return { allowed: true, code: "OK", reason: "Owner identity verified." };
}

/**
 * Enforces all Charter v3.1 (APR-017) & Evidence-Only governance invariants on a manifest item.
 * Never reveals sensitive details in denial messages.
 */
export function validateEvidenceItem(
  item: EvidenceManifestItem,
  ctx: PolicyContext,
  expectedVersion?: string
): ValidationResult {
  if (!EVIDENCE_ID_REGEX.test(item.evidence_id || "")) {
    return { allowed: false, code: "INVALID_EVIDENCE_ID", reason: "Malformed evidence_id." };
  }
  if (!SAFE_FILENAME_REGEX.test(item.file_name || "") || item.file_name.includes("..")) {
    return { allowed: false, code: "UNSAFE_FILENAME", reason: "Unsafe or traversal filename rejected." };
  }
  if (!ALLOWED_CLASSIFICATIONS.has(item.classification)) {
    return {
      allowed: false,
      code: "CLASSIFICATION_BLOCKED",
      reason: "Classification exceeds permitted ceiling (Public, Internal, Confidential only).",
    };
  }
  if (item.approval_status !== "APPROVED_FOR_RELEASE") {
    return {
      allowed: false,
      code: "NOT_APPROVED",
      reason: "Evidence is not in APPROVED_FOR_RELEASE state.",
    };
  }
  if (!item.approved_by || item.approved_by.toLowerCase() !== ctx.allowedOwnerEmail.toLowerCase()) {
    return {
      allowed: false,
      code: "INVALID_APPROVER",
      reason: "Evidence lacks executive owner approval.",
    };
  }
  if (item.authorized_recipient !== ctx.authorizedRecipient) {
    return {
      allowed: false,
      code: "RECIPIENT_MISMATCH",
      reason: "Evidence is not authorized for this recipient.",
    };
  }
  if (!VERSION_REGEX.test(item.version || "")) {
    return { allowed: false, code: "INVALID_VERSION", reason: "Malformed version string." };
  }
  if (expectedVersion && item.version !== expectedVersion) {
    return {
      allowed: false,
      code: "VERSION_MISMATCH",
      reason: "Requested evidence version does not match approved manifest version.",
    };
  }
  const expiresMs = Date.parse(item.expires_at || "");
  if (Number.isNaN(expiresMs) || expiresMs <= ctx.nowMs) {
    return { allowed: false, code: "EXPIRED", reason: "Evidence packet has expired." };
  }
  if (!item.sha256 || !/^[a-f0-9]{64}$/i.test(item.sha256)) {
    return { allowed: false, code: "MISSING_HASH", reason: "Evidence lacks valid SHA-256 checksum." };
  }
  return { allowed: true, code: "OK", reason: "Evidence passed all governance checks." };
}

/**
 * Computes hex SHA-256 of UTF-8 text via standard Web Crypto API and compares to manifest checksum.
 */
export async function verifyContentSha256(contentText: string, expectedHex: string): Promise<boolean> {
  const bytes = new TextEncoder().encode(contentText);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const actualHex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return actualHex.toLowerCase() === expectedHex.toLowerCase();
}

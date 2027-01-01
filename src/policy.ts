export const EMERGENCY_KILL_KEY = "EMERGENCY_REVOKED";
export const DEFAULT_MAX_READ_BYTES = 26214400; // 25 MB
export const DEFAULT_MAX_SUBMIT_BYTES = 5242880; // 5 MB
export const DEFAULT_CHUNK_CHARS = 16000; // ~16 KB per MCP response
export const SAFE_SUBMIT_FILENAME_REGEX = /^[A-Za-z0-9._ -]{3,140}\.(md|txt|csv|json)$/i;

export const DRIVE_LABELS: Record<string, string> = {
  "0ABuDauAt2lVoUk9PVA": "ABT — A or B Tees",
  "0AElLBVzoe-Y6Uk9PVA": "LFG — Last Frontier Gear",
  "0AJcE5Nf9LfpjUk9PVA": "ASD — Alpine Shift Digital",
  "0AKhNaKy4859CUk9PVA": "BB — BearBirth",
  "0AN_YtTW8AvS_Uk9PVA": "ASG — Knowledge Base & SOPs",
  "0AMxT46YkWXenUk9PVA": "ASG — Technology & Systems",
  "0AJ0QkiXyIsboUk9PVA": "ASG — AI & Automation Management",
};

export const BRAND_TO_DRIVE_ID: Record<string, string> = {
  ABT: "0ABuDauAt2lVoUk9PVA",
  LFG: "0AElLBVzoe-Y6Uk9PVA",
  ASD: "0AJcE5Nf9LfpjUk9PVA",
  BB: "0AKhNaKy4859CUk9PVA",
  KB: "0AN_YtTW8AvS_Uk9PVA",
  TECH: "0AMxT46YkWXenUk9PVA",
  AI: "0AJ0QkiXyIsboUk9PVA",
};

export interface ValidationResult {
  allowed: boolean;
  code: string;
  reason: string;
}

export function parseIdSet(raw?: string): Set<string> {
  return new Set(
    (raw || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

export function resolvePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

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
 * Enforces hard Drive and subfolder boundaries (default-deny).
 * Blocks all 4 Executive Vaults, any excluded subfolder (e.g., ASD 90 — Restricted Client Records),
 * and any Drive ID not explicitly listed in PERMITTED_DRIVE_IDS.
 */
export function validateDriveBoundary(
  driveId: string | undefined,
  parentIds: string[] | undefined,
  permittedDriveIds: Set<string>,
  excludedDriveIds: Set<string>,
  excludedFolderIds: Set<string>
): ValidationResult {
  if (!driveId) {
    return {
      allowed: false,
      code: "DRIVE_NOT_PERMITTED",
      reason: "File does not belong to an authorized Shared Drive.",
    };
  }
  if (excludedDriveIds.has(driveId)) {
    return {
      allowed: false,
      code: "EXECUTIVE_VAULT_BLOCKED",
      reason: "Access to Restricted Executive Vaults is prohibited.",
    };
  }
  if (!permittedDriveIds.has(driveId)) {
    return {
      allowed: false,
      code: "DRIVE_NOT_PERMITTED",
      reason: "Shared Drive is outside the seven permitted operational drives.",
    };
  }
  for (const pid of parentIds || []) {
    if (excludedFolderIds.has(pid)) {
      return {
        allowed: false,
        code: "RESTRICTED_SUBFOLDER_BLOCKED",
        reason: "Folder is explicitly excluded from agent access.",
      };
    }
  }
  return { allowed: true, code: "OK", reason: "Drive boundary verified." };
}

export function validateSubmitFileName(fileName: string): ValidationResult {
  const trimmed = (fileName || "").trim();
  if (!trimmed || trimmed.includes("..") || trimmed.includes("/") || trimmed.includes("\\")) {
    return {
      allowed: false,
      code: "UNSAFE_FILENAME",
      reason: "Path traversal or directory separators are not allowed.",
    };
  }
  if (!SAFE_SUBMIT_FILENAME_REGEX.test(trimmed)) {
    return {
      allowed: false,
      code: "INVALID_FILENAME",
      reason: "Filename must be 3-140 safe characters ending in .md, .txt, .csv, or .json.",
    };
  }
  return { allowed: true, code: "OK", reason: "Filename valid." };
}

export function validateByteLimit(byteLength: number, maxBytes: number): ValidationResult {
  if (!Number.isFinite(byteLength) || byteLength < 0) {
    return { allowed: false, code: "INVALID_SIZE", reason: "Invalid byte length." };
  }
  if (byteLength > maxBytes) {
    return {
      allowed: false,
      code: "FILE_TOO_LARGE",
      reason: `File size (${byteLength} bytes) exceeds limit (${maxBytes} bytes).`,
    };
  }
  return { allowed: true, code: "OK", reason: "Within byte limit." };
}

export function sliceDeterministicChunk(
  fullText: string,
  chunkIndex: number,
  chunkChars: number
): {
  contentText: string;
  chunkIndex: number;
  totalChunks: number;
  hasMore: boolean;
  nextChunkIndex: number | null;
  isCompleteDocument: boolean;
} {
  const safeChunkSize = Math.max(1000, chunkChars);
  const totalChunks = Math.max(1, Math.ceil(fullText.length / safeChunkSize));
  const idx = Math.max(0, Math.min(chunkIndex, totalChunks - 1));
  const start = idx * safeChunkSize;
  const end = Math.min(fullText.length, start + safeChunkSize);
  const hasMore = idx + 1 < totalChunks;

  return {
    contentText: fullText.slice(start, end),
    chunkIndex: idx,
    totalChunks,
    hasMore,
    nextChunkIndex: hasMore ? idx + 1 : null,
    isCompleteDocument: totalChunks === 1,
  };
}

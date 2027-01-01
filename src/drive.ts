import {
  BRAND_TO_DRIVE_ID,
  DEFAULT_CHUNK_CHARS,
  DEFAULT_MAX_READ_BYTES,
  DEFAULT_MAX_SUBMIT_BYTES,
  DRIVE_LABELS,
  parseIdSet,
  resolvePositiveInt,
  sliceDeterministicChunk,
  validateByteLimit,
  validateDriveBoundary,
} from "./policy";
import type { DriveFileSummary, Env, ReadChunkResult } from "./types";

const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const DRIVE_API_BASE = "https://www.googleapis.com/drive/v3/files";
const DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3/files";
// Scope allows reading Viewer-only Shared Drives and creating new files in the Contributor Intake folder.
// Google Drive's own role permissions physically prevent edits/deletes on all 7 Operational Drives.
const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive";

export class BoundaryViolationError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "BoundaryViolationError";
    this.code = code;
  }
}

export class FileTooLargeError extends Error {
  readonly byteLength: number;
  readonly maxBytes: number;
  constructor(byteLength: number, maxBytes: number) {
    super(`File size (${byteLength} bytes) exceeds configured limit (${maxBytes} bytes).`);
    this.name = "FileTooLargeError";
    this.byteLength = byteLength;
    this.maxBytes = maxBytes;
  }
}

function base64UrlEncode(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const cleaned = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

async function getServiceAccountAccessToken(env: Env): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = base64UrlEncode(
    JSON.stringify({
      iss: env.GCP_SA_CLIENT_EMAIL,
      scope: DRIVE_SCOPE,
      aud: GOOGLE_TOKEN_URL,
      iat: nowSec,
      exp: nowSec + 3600,
    })
  );
  const signingInput = `${header}.${claim}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(env.GCP_SA_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput)
  );
  const assertion = `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;

  const resp = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
  });
  if (!resp.ok) throw new Error(`Service account token exchange failed (${resp.status}).`);
  const data = (await resp.json()) as { access_token?: string };
  if (!data.access_token) throw new Error("Missing access_token in Google OAuth response.");
  return data.access_token;
}

/**
 * Searches strictly inside the 7 permitted Operational & Brand Shared Drives.
 * Excludes trashed items, folders, and any files inside EXCLUDED_FOLDER_IDS.
 */
export async function searchPermittedDrives(
  env: Env,
  query: string,
  brand?: string,
  maxResults = 15
): Promise<DriveFileSummary[]> {
  const permitted = parseIdSet(env.PERMITTED_DRIVE_IDS);
  const excludedDrives = parseIdSet(env.EXCLUDED_DRIVE_IDS);
  const excludedFolders = parseIdSet(env.EXCLUDED_FOLDER_IDS);

  let targetDrives = [...permitted].filter((id) => !excludedDrives.has(id));
  if (brand && brand.toUpperCase() !== "ALL") {
    const mapped = BRAND_TO_DRIVE_ID[brand.toUpperCase()];
    if (!mapped || !permitted.has(mapped)) {
      throw new BoundaryViolationError("INVALID_BRAND", `Brand '${brand}' is not a permitted operational drive.`);
    }
    targetDrives = [mapped];
  }

  const token = await getServiceAccountAccessToken(env);
  const escaped = query.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  const q = `(name contains '${escaped}' or fullText contains '${escaped}') and trashed = false and mimeType != 'application/vnd.google-apps.folder'`;
  const perDriveLimit = Math.min(20, Math.max(5, Math.ceil(maxResults / targetDrives.length) + 3));

  const results: DriveFileSummary[] = [];
  await Promise.all(
    targetDrives.map(async (driveId) => {
      const url = `${DRIVE_API_BASE}?corpora=drive&driveId=${encodeURIComponent(driveId)}&q=${encodeURIComponent(q)}&fields=files(id,name,mimeType,driveId,parents,modifiedTime,size)&pageSize=${perDriveLimit}&orderBy=modifiedTime desc&supportsAllDrives=true&includeItemsFromAllDrives=true`;
      const resp = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
      if (!resp.ok) return;
      const data = (await resp.json()) as {
        files?: Array<{
          id: string;
          name: string;
          mimeType: string;
          driveId?: string;
          parents?: string[];
          modifiedTime?: string;
          size?: string;
        }>;
      };
      for (const f of data.files || []) {
        const check = validateDriveBoundary(
          f.driveId || driveId,
          f.parents,
          permitted,
          excludedDrives,
          excludedFolders
        );
        if (!check.allowed) continue;
        const parsedSize = f.size !== undefined ? Number.parseInt(f.size, 10) : undefined;
        results.push({
          file_id: f.id,
          name: f.name,
          mime_type: f.mimeType,
          drive_id: f.driveId || driveId,
          drive_label: DRIVE_LABELS[f.driveId || driveId] || (f.driveId || driveId),
          modified_time: f.modifiedTime || "",
          size_bytes: parsedSize !== undefined && Number.isFinite(parsedSize) ? parsedSize : undefined,
        });
      }
    })
  );

  results.sort((a, b) => b.modified_time.localeCompare(a.modified_time));
  return results.slice(0, Math.min(30, Math.max(1, maxResults)));
}

/**
 * Reads an authorized file by Drive file_id with hard boundary enforcement,
 * automatic Google Docs/Sheets text export, byte-limit protection, and deterministic chunking.
 */
export async function readAuthorizedFile(
  env: Env,
  fileId: string,
  chunkIndex = 0
): Promise<ReadChunkResult> {
  const permitted = parseIdSet(env.PERMITTED_DRIVE_IDS);
  const excludedDrives = parseIdSet(env.EXCLUDED_DRIVE_IDS);
  const excludedFolders = parseIdSet(env.EXCLUDED_FOLDER_IDS);
  const maxBytes = resolvePositiveInt(env.MAX_READ_BYTES, DEFAULT_MAX_READ_BYTES);
  const chunkChars = resolvePositiveInt(env.DEFAULT_CHUNK_CHARS, DEFAULT_CHUNK_CHARS);

  const token = await getServiceAccountAccessToken(env);
  const metaUrl = `${DRIVE_API_BASE}/${encodeURIComponent(fileId)}?fields=id,name,mimeType,driveId,parents,modifiedTime,size,trashed&supportsAllDrives=true`;
  const metaResp = await fetch(metaUrl, { headers: { Authorization: `Bearer ${token}` } });
  if (!metaResp.ok) throw new Error(`Drive metadata lookup failed (${metaResp.status}).`);
  const meta = (await metaResp.json()) as {
    id: string;
    name: string;
    mimeType: string;
    driveId?: string;
    parents?: string[];
    modifiedTime?: string;
    size?: string;
    trashed?: boolean;
  };

  if (meta.trashed) {
    throw new BoundaryViolationError("FILE_TRASHED", "Requested file is in Trash.");
  }

  const boundary = validateDriveBoundary(
    meta.driveId,
    meta.parents,
    permitted,
    excludedDrives,
    excludedFolders
  );
  if (!boundary.allowed) {
    throw new BoundaryViolationError(boundary.code, boundary.reason);
  }

  if (meta.size !== undefined) {
    const metaBytes = Number.parseInt(meta.size, 10);
    if (Number.isFinite(metaBytes) && !validateByteLimit(metaBytes, maxBytes).allowed) {
      throw new FileTooLargeError(metaBytes, maxBytes);
    }
  }

  // Auto-export native Google Workspace files; download raw text/Markdown/CSV/JSON via alt=media
  let downloadUrl: string;
  let exportedAs: string | undefined;
  if (meta.mimeType === "application/vnd.google-apps.document") {
    exportedAs = "text/plain";
    downloadUrl = `${DRIVE_API_BASE}/${encodeURIComponent(fileId)}/export?mimeType=text/plain&supportsAllDrives=true`;
  } else if (meta.mimeType === "application/vnd.google-apps.spreadsheet") {
    exportedAs = "text/csv";
    downloadUrl = `${DRIVE_API_BASE}/${encodeURIComponent(fileId)}/export?mimeType=text/csv&supportsAllDrives=true`;
  } else if (meta.mimeType === "application/vnd.google-apps.presentation") {
    exportedAs = "text/plain";
    downloadUrl = `${DRIVE_API_BASE}/${encodeURIComponent(fileId)}/export?mimeType=text/plain&supportsAllDrives=true`;
  } else {
    downloadUrl = `${DRIVE_API_BASE}/${encodeURIComponent(fileId)}?alt=media&supportsAllDrives=true`;
  }

  const contentResp = await fetch(downloadUrl, { headers: { Authorization: `Bearer ${token}` } });
  if (!contentResp.ok) throw new Error(`Drive file read failed (${contentResp.status}).`);
  const buf = await contentResp.arrayBuffer();
  if (!validateByteLimit(buf.byteLength, maxBytes).allowed) {
    throw new FileTooLargeError(buf.byteLength, maxBytes);
  }

  const fullText = new TextDecoder("utf-8").decode(buf);
  const sliced = sliceDeterministicChunk(fullText, chunkIndex, chunkChars);

  return {
    file_id: meta.id,
    name: meta.name,
    mime_type: meta.mimeType,
    ...(exportedAs ? { exported_as: exportedAs } : {}),
    drive_id: meta.driveId || "",
    drive_label: DRIVE_LABELS[meta.driveId || ""] || (meta.driveId || ""),
    modified_time: meta.modifiedTime || "",
    full_document_bytes: buf.byteLength,
    chunk_index: sliced.chunkIndex,
    total_chunks: sliced.totalChunks,
    has_more: sliced.hasMore,
    next_chunk_index: sliced.nextChunkIndex,
    is_complete_document: sliced.isCompleteDocument,
    truncated: false,
    content_text: sliced.contentText,
  };
}

/**
 * Create-only upload strictly into env.INTAKE_FOLDER_ID.
 * Never overwrites, modifies, or deletes existing files.
 */
export async function submitFileToIntake(
  env: Env,
  fileName: string,
  content: string,
  brand: string,
  notes?: string
): Promise<{ file_id: string; name: string; folder_id: string; size_bytes: number }> {
  const maxSubmitBytes = resolvePositiveInt(env.MAX_SUBMIT_BYTES, DEFAULT_MAX_SUBMIT_BYTES);
  const submittedAt = new Date().toISOString();
  const header = [
    "---",
    `submitted_by: ${env.AUTHORIZED_RECIPIENT} (via ${env.ALLOWED_USER_EMAIL})`,
    `submitted_at_utc: ${submittedAt}`,
    `target_brand: ${brand.toUpperCase()}`,
    ...(notes ? [`intake_notes: ${notes.replace(/\r?\n/g, " ")}`] : []),
    "---",
    "",
  ].join("\n");

  const finalBody = fileName.toLowerCase().endsWith(".json") || fileName.toLowerCase().endsWith(".csv")
    ? content
    : `${header}${content}`;

  const bodyBytes = new TextEncoder().encode(finalBody).byteLength;
  if (!validateByteLimit(bodyBytes, maxSubmitBytes).allowed) {
    throw new FileTooLargeError(bodyBytes, maxSubmitBytes);
  }

  const token = await getServiceAccountAccessToken(env);
  const boundary = `mimir_intake_${crypto.randomUUID().replace(/-/g, "")}`;
  const mimeType = fileName.toLowerCase().endsWith(".json")
    ? "application/json"
    : fileName.toLowerCase().endsWith(".csv")
      ? "text/csv"
      : fileName.toLowerCase().endsWith(".md")
        ? "text/markdown"
        : "text/plain";

  const metadata = JSON.stringify({
    name: fileName,
    parents: [env.INTAKE_FOLDER_ID],
    mimeType,
    description: `Submitted by ${env.AUTHORIZED_RECIPIENT} for Mimir classification & filing (Brand: ${brand.toUpperCase()}). ${notes || ""}`.trim(),
  });

  const multipartBody = [
    `--${boundary}`,
    "Content-Type: application/json; charset=UTF-8",
    "",
    metadata,
    `--${boundary}`,
    `Content-Type: ${mimeType}; charset=UTF-8`,
    "",
    finalBody,
    `--${boundary}--`,
  ].join("\r\n");

  const resp = await fetch(`${DRIVE_UPLOAD_BASE}?uploadType=multipart&supportsAllDrives=true&fields=id,name`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": `multipart/related; boundary=${boundary}`,
    },
    body: multipartBody,
  });
  if (!resp.ok) throw new Error(`Intake file upload failed (${resp.status}).`);
  const created = (await resp.json()) as { id: string; name: string };
  return {
    file_id: created.id,
    name: created.name,
    folder_id: env.INTAKE_FOLDER_ID,
    size_bytes: bodyBytes,
  };
}

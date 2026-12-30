import type { Env, EvidenceManifest } from "./types";

const MANIFEST_FILENAME = "A02_Evidence_Manifest.json";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const DRIVE_API_BASE = "https://www.googleapis.com/drive/v3/files";
const READONLY_SCOPE = "https://www.googleapis.com/auth/drive.readonly";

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

/**
 * Mints a short-lived Google OAuth 2.0 access token (drive.readonly) for the isolated
 * read-only Service Account using Web Crypto RS256 (zero external libraries required).
 */
async function getServiceAccountAccessToken(env: Env): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = base64UrlEncode(
    JSON.stringify({
      iss: env.GCP_SA_CLIENT_EMAIL,
      scope: READONLY_SCOPE,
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
  if (!resp.ok) {
    throw new Error(`Service account token exchange failed (${resp.status}).`);
  }
  const data = (await resp.json()) as { access_token?: string };
  if (!data.access_token) throw new Error("Missing access_token in Google OAuth response.");
  return data.access_token;
}

/**
 * Looks up a single exact filename strictly inside env.EVIDENCE_HOLDING_FOLDER_ID.
 * Never queries outside the holding folder and never requests webViewLink.
 */
async function findSingleHoldingFileId(
  token: string,
  holdingFolderId: string,
  exactFileName: string
): Promise<{ id: string; mimeType: string }> {
  const escaped = exactFileName.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  const q = `'${holdingFolderId}' in parents and name = '${escaped}' and trashed = false`;
  const url = `${DRIVE_API_BASE}?q=${encodeURIComponent(q)}&fields=files(id,name,mimeType)&pageSize=2&supportsAllDrives=true&includeItemsFromAllDrives=true`;

  const resp = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!resp.ok) throw new Error(`Drive lookup failed (${resp.status}).`);
  const data = (await resp.json()) as { files?: Array<{ id: string; name: string; mimeType: string }> };
  const files = data.files || [];
  if (files.length !== 1) {
    throw new Error("Expected exactly one matching file in evidence holding folder.");
  }
  return { id: files[0].id, mimeType: files[0].mimeType };
}

async function downloadHoldingFileText(token: string, fileId: string): Promise<string> {
  const url = `${DRIVE_API_BASE}/${encodeURIComponent(fileId)}?alt=media&supportsAllDrives=true`;
  const resp = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!resp.ok) throw new Error(`Drive media download failed (${resp.status}).`);
  return await resp.text();
}

export async function fetchEvidenceManifest(env: Env): Promise<EvidenceManifest> {
  const token = await getServiceAccountAccessToken(env);
  const file = await findSingleHoldingFileId(token, env.EVIDENCE_HOLDING_FOLDER_ID, MANIFEST_FILENAME);
  const raw = await downloadHoldingFileText(token, file.id);
  const parsed = JSON.parse(raw) as EvidenceManifest;
  if (!parsed || !Array.isArray(parsed.items)) {
    throw new Error("Invalid A02_Evidence_Manifest.json structure.");
  }
  return parsed;
}

export async function fetchEvidencePacketContent(
  env: Env,
  exactFileName: string
): Promise<{ mimeType: string; contentText: string }> {
  const token = await getServiceAccountAccessToken(env);
  const file = await findSingleHoldingFileId(token, env.EVIDENCE_HOLDING_FOLDER_ID, exactFileName);
  const contentText = await downloadHoldingFileText(token, file.id);
  return { mimeType: file.mimeType, contentText };
}

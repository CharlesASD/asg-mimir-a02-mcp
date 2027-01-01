export type AuditAction =
  | "SEARCH"
  | "READ"
  | "SUBMIT"
  | "DENIED"
  | "EMERGENCY_REVOKED"
  | "RATE_LIMITED";

export interface AuditEvent {
  timestamp_utc: string;
  consumer_id: string;
  recipient: string;
  actor_email: string;
  action: AuditAction;
  target: string;
  outcome: "ALLOWED" | "DENIED" | "BLOCKED";
  reason: string;
}

export interface DriveFileSummary {
  file_id: string;
  name: string;
  mime_type: string;
  drive_id: string;
  drive_label: string;
  modified_time: string;
  size_bytes?: number;
}

export interface ReadChunkResult {
  file_id: string;
  name: string;
  mime_type: string;
  exported_as?: string;
  drive_id: string;
  drive_label: string;
  modified_time: string;
  full_document_bytes: number;
  chunk_index: number;
  total_chunks: number;
  has_more: boolean;
  next_chunk_index: number | null;
  is_complete_document: boolean;
  truncated: false;
  content_text: string;
}

export interface Env {
  OAUTH_KV: KVNamespace;
  AUDIT_KV: KVNamespace;
  ALLOWED_USER_EMAIL: string;
  ALLOWED_WORKSPACE_DOMAIN: string;
  AUTHORIZED_RECIPIENT: string;
  CONSUMER_ID: string;
  DAILY_RATE_LIMIT: string;
  DEFAULT_CHUNK_CHARS?: string;
  MAX_READ_BYTES?: string;
  MAX_SUBMIT_BYTES?: string;
  ALLOWED_ORIGINS: string;
  PERMITTED_DRIVE_IDS: string;
  EXCLUDED_DRIVE_IDS: string;
  EXCLUDED_FOLDER_IDS?: string;
  INTAKE_FOLDER_ID: string;
  GOOGLE_OAUTH_CLIENT_ID: string;
  GOOGLE_OAUTH_CLIENT_SECRET: string;
  GCP_SA_CLIENT_EMAIL: string;
  GCP_SA_PRIVATE_KEY: string;
  CHAT_WEBHOOK_URL?: string;
}

export interface AuthProps {
  email: string;
  hostedDomain: string;
}

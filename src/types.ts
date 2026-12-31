export type AllowedClassification = "Public" | "Internal" | "Confidential";

export type ApprovalStatus =
  | "DRAFT"
  | "PENDING_APPROVAL"
  | "APPROVED_FOR_RELEASE"
  | "EXPIRED"
  | "REVOKED";

export interface EvidenceManifestItem {
  evidence_id: string;
  title: string;
  file_name: string;
  classification: string;
  source_references: string[];
  approval_status: ApprovalStatus | string;
  version: string;
  sha256: string;
  authorized_recipient: string;
  approved_by: string;
  approved_at: string;
  expires_at: string;
  limitations: string;
}

export interface EvidenceManifest {
  manifest_version: string;
  updated_at: string;
  items: EvidenceManifestItem[];
}

export interface AuditEvent {
  timestamp_utc: string;
  consumer_id: string;
  recipient: string;
  actor_email: string;
  action: "LIST" | "GET" | "DENIED" | "EMERGENCY_REVOKED" | "RATE_LIMITED";
  evidence_id: string;
  version: string;
  outcome: "ALLOWED" | "DENIED" | "BLOCKED";
  reason: string;
}

export interface Env {
  OAUTH_KV: KVNamespace;
  AUDIT_KV: KVNamespace;
  ALLOWED_USER_EMAIL: string;
  ALLOWED_WORKSPACE_DOMAIN: string;
  AUTHORIZED_RECIPIENT: string;
  CONSUMER_ID: string;
  DAILY_RATE_LIMIT: string;
  MAX_EVIDENCE_BYTES?: string;
  ALLOWED_ORIGINS: string;
  GOOGLE_OAUTH_CLIENT_ID: string;
  GOOGLE_OAUTH_CLIENT_SECRET: string;
  GCP_SA_CLIENT_EMAIL: string;
  GCP_SA_PRIVATE_KEY: string;
  EVIDENCE_HOLDING_FOLDER_ID: string;
  CHAT_WEBHOOK_URL?: string;
}

export interface AuthProps {
  email: string;
  hostedDomain: string;
}

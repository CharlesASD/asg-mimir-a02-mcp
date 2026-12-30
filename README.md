# Mimir Snowflake — ASG-A02 Evidence-Only MCP Server (`CON-006`)

Private, OAuth 2.1 authenticated, strictly read-only Streamable HTTP MCP server for **ASG-A02 — Research & Verification Agent (Alden)** under **Charter Amendment v3.1 (`APR-017`)**.

## Security Architecture Highlights
1. **Zero Broad Drive Access:** Reads strictly inside one isolated holding folder (`EVIDENCE_HOLDING_FOLDER_ID`) via a dedicated Viewer-only GCP Service Account (`drive.readonly`). Never touches any of the 11 main Shared Drives.
2. **Single Read-Only Tool (`mimir_get_approved_evidence`):** Supports `list_available` and `get_by_id` (with optional exact `expected_version`). Zero write, create, move, delete, or staging tools exist.
3. **Maintained OAuth 2.1 + Google Workspace Identity:** Powered by `@cloudflare/workers-oauth-provider` + Google Workspace OAuth 2.0 (`hd=alpineshiftgroup.com`, `email_verified=true`, `email=charles@alpineshiftgroup.com`).
4. **Exact Version & SHA-256 Integrity Validation:** Every packet is validated against `A02_Evidence_Manifest.json` for `approval_status === "APPROVED_FOR_RELEASE"`, `approved_by === "charles@alpineshiftgroup.com"`, `authorized_recipient === "ASG-A02"`, `expires_at > now`, allowed classification (`Public`, `Internal`, `Confidential`), exact `version`, and matching `sha256` checksum before release.
5. **Independent 4-Layer Emergency Revocation:**
   - **Per-packet:** Set `approval_status = "REVOKED"` in `A02_Evidence_Manifest.json`.
   - **Global Kill Switch (<15 sec):** `npx wrangler kv key put --binding=AUDIT_KV EMERGENCY_REVOKED true`.
   - **OAuth Session Cut-Off:** Clear keys in `OAUTH_KV` or disable the Worker route.
   - **Storage Cut-Off:** Remove the Service Account Viewer role on the single holding folder (zero impact on `mimirsnowflake@alpineshiftgroup.com`'s Drive access).

## Coordinated Provisioning Sequence (Run Only After Executive Approval)
1. **Generate Verified Dependency Lockfile (`package-lock.json`):**
   ```bash
   npm install --package-lock-only
   ```
   *(Because `.npmrc` enforces `save-exact=true` and `package-lock=true`, this generates cryptographic SHA-512 integrity hashes directly from the npm registry.)*
2. **Create Free-Tier Cloudflare KV Namespaces & Update `wrangler.toml`:**
   ```bash
   npx wrangler kv namespace create OAUTH_KV
   npx wrangler kv namespace create AUDIT_KV
   ```
3. **Set Required Worker Secrets (Never Commit to Git):**
   ```bash
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_ID
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_SECRET
   npx wrangler secret put GCP_SA_CLIENT_EMAIL
   npx wrangler secret put GCP_SA_PRIVATE_KEY
   npx wrangler secret put EVIDENCE_HOLDING_FOLDER_ID
   npx wrangler secret put CHAT_WEBHOOK_URL   # optional
   ```
4. **Deploy to Cloudflare Workers Free Tier ($0/mo):**
   ```bash
   npm run typecheck
   npm run deploy
   ```
5. **Connect in ChatGPT Workspace:**
   Add custom MCP server `https://mimir-a02-evidence-mcp.<your-subdomain>.workers.dev/mcp` with **OAuth** authentication and attach exclusively to **ASG-A02**.

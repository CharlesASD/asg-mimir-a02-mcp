import type { AuthRequest, OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import type { AuthProps, Env } from "./types";

const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo";

type AuthEnv = Env & { OAUTH_PROVIDER: OAuthHelpers };

/**
 * Upstream Google Workspace OAuth 2.0 handler for @cloudflare/workers-oauth-provider.
 * Enforces:
 *   1. Google Workspace hosted domain === alpineshiftgroup.com
 *   2. email_verified === true
 *   3. email === charles@alpineshiftgroup.com (single executive owner)
 */
export const googleAuthHandler = {
  async fetch(request: Request, env: AuthEnv): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/authorize") {
      const oauthReqInfo = await env.OAUTH_PROVIDER.parseAuthRequest(request);
      if (!oauthReqInfo.clientId) {
        return new Response("Invalid OAuth client request.", { status: 400 });
      }
      const stateKey = crypto.randomUUID();
      await env.OAUTH_KV.put(`AUTH_STATE:${stateKey}`, JSON.stringify(oauthReqInfo), {
        expirationTtl: 600,
      });

      const googleUrl = new URL(GOOGLE_AUTH_URL);
      googleUrl.searchParams.set("client_id", env.GOOGLE_OAUTH_CLIENT_ID);
      googleUrl.searchParams.set("redirect_uri", `${url.origin}/callback`);
      googleUrl.searchParams.set("response_type", "code");
      googleUrl.searchParams.set("scope", "openid email");
      googleUrl.searchParams.set("hd", env.ALLOWED_WORKSPACE_DOMAIN);
      googleUrl.searchParams.set("prompt", "select_account");
      googleUrl.searchParams.set("state", stateKey);

      return Response.redirect(googleUrl.toString(), 302);
    }

    if (url.pathname === "/callback") {
      const code = url.searchParams.get("code");
      const stateKey = url.searchParams.get("state");
      if (!code || !stateKey) {
        return new Response("Missing OAuth code or state.", { status: 400 });
      }

      const rawReq = await env.OAUTH_KV.get(`AUTH_STATE:${stateKey}`);
      await env.OAUTH_KV.delete(`AUTH_STATE:${stateKey}`);
      if (!rawReq) {
        return new Response("Expired or invalid OAuth state.", { status: 400 });
      }
      const oauthReqInfo = JSON.parse(rawReq) as AuthRequest;

      const tokenResp = await fetch(GOOGLE_TOKEN_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: env.GOOGLE_OAUTH_CLIENT_ID,
          client_secret: env.GOOGLE_OAUTH_CLIENT_SECRET,
          redirect_uri: `${url.origin}/callback`,
          grant_type: "authorization_code",
        }),
      });
      if (!tokenResp.ok) {
        return new Response("Google OAuth token exchange failed.", { status: 401 });
      }
      const tokenData = (await tokenResp.json()) as { access_token?: string };
      if (!tokenData.access_token) {
        return new Response("Missing Google access token.", { status: 401 });
      }

      const userResp = await fetch(GOOGLE_USERINFO_URL, {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      });
      if (!userResp.ok) {
        return new Response("Failed to verify Google identity.", { status: 401 });
      }
      const profile = (await userResp.json()) as {
        email?: string;
        email_verified?: boolean;
        hd?: string;
      };

      if (
        !profile.email_verified ||
        !profile.email ||
        profile.email.toLowerCase() !== env.ALLOWED_USER_EMAIL.toLowerCase() ||
        (profile.hd || "").toLowerCase() !== env.ALLOWED_WORKSPACE_DOMAIN.toLowerCase()
      ) {
        return new Response("Access denied: only the authorized ASG executive owner may connect.", {
          status: 403,
        });
      }

      const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
        request: oauthReqInfo,
        userId: profile.email.toLowerCase(),
        metadata: { label: "ASG Executive Owner" },
        scope: oauthReqInfo.scope,
        props: {
          email: profile.email.toLowerCase(),
          hostedDomain: profile.hd || env.ALLOWED_WORKSPACE_DOMAIN,
        } satisfies AuthProps,
      });
      return Response.redirect(redirectTo, 302);
    }

    return new Response("Not Found", { status: 404 });
  },
};

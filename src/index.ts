import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { createMcpHandler } from "agents/mcp";
import { googleAuthHandler } from "./google-auth";
import { createEvidenceMcpServer } from "./mcp";
import type { AuthProps, Env } from "./types";

function isAllowedOrigin(request: Request, env: Env): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) return true; // Non-browser server-to-server MCP clients omit Origin
  const allowed = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return allowed.includes(origin);
}

const mcpApiHandler = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext & { props?: AuthProps }): Promise<Response> {
    if (!isAllowedOrigin(request, env)) {
      return new Response(JSON.stringify({ error: "FORBIDDEN_ORIGIN" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });
    }
    const props = ctx.props || { email: "", hostedDomain: "" };
    const server = createEvidenceMcpServer(env, props);
    const handler = createMcpHandler(server, { route: "/mcp" });
    return handler(request, env, ctx);
  },
};

export default new OAuthProvider({
  apiRoute: "/mcp",
  apiHandler: mcpApiHandler as any,
  defaultHandler: googleAuthHandler as any,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
});

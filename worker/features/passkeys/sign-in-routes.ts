import { Hono } from "hono";
import { z } from "zod";

import {
  callPasskeyEndpoint,
  jsonWithCookies,
  requireUserVerification
} from "../../auth/passkey-endpoints";
import { requireAuthContext } from "../../auth/session";
import type { HonoApp, WorkerEnv } from "../../lib/env";
import { AppError } from "../../lib/errors";
import { readJson } from "../../lib/json";
import { parseWith } from "../../lib/validation";
import { enforceRateLimit } from "../../security/rate-limit";
import { recordAudit } from "../audit/service";
import { findPasskeyOwner } from "./queries";

export const passkeySignInRoutes = new Hono<HonoApp>();

const assertionSchema = z.object({
  response: z.object({ id: z.string().min(1).max(1024) }).catchall(z.unknown()),
  oauth_query: z.string().max(8192).optional()
});

passkeySignInRoutes.post("/authentication/options", async (c) => {
  await limitByAddress(c.env, c.req.raw, "passkey.options.ip", 120);
  const { data, response } = await callPasskeyEndpoint(
    c.env,
    c.req.raw,
    "generate-authenticate-options",
    { includeCookie: false }
  );
  return jsonWithCookies(requireUserVerification(data), response);
});

passkeySignInRoutes.post("/authentication", async (c) => {
  await limitByAddress(c.env, c.req.raw, "auth.ip", 60);
  const input = parseWith(assertionSchema, await readJson(c.req.raw));
  const { data, response } = await callPasskeyEndpoint(c.env, c.req.raw, "verify-authentication", {
    body: input,
    includeCookie: true
  });
  const redirect = z.object({ url: z.string() }).safeParse(data);
  return jsonWithCookies(redirect.success ? { url: redirect.data.url } : { ok: true }, response);
});

passkeySignInRoutes.post("/reauthentication/options", async (c) => {
  await requireAuthContext(c.env, c.req.raw);
  await limitByAddress(c.env, c.req.raw, "passkey.options.ip", 120);
  const { data, response } = await callPasskeyEndpoint(
    c.env,
    c.req.raw,
    "generate-authenticate-options",
    { includeCookie: true }
  );
  return jsonWithCookies(requireUserVerification(data), response);
});

passkeySignInRoutes.post("/reauthentication", async (c) => {
  const auth = await requireAuthContext(c.env, c.req.raw);
  await limitByAddress(c.env, c.req.raw, "auth.ip", 60);
  const input = parseWith(assertionSchema.omit({ oauth_query: true }), await readJson(c.req.raw));
  const audit = (outcome: "success" | "denied") =>
    recordAudit(c.env.DB, {
      correlationId: c.get("correlationId"),
      actorType: "user",
      actorId: auth.user.id,
      action: "session.reauthenticate",
      resourceType: "session",
      resourceId: auth.session.id,
      outcome,
      metadata: { method: "passkey" }
    });
  // Check the owner first, so another person's passkey never replaces this session.
  if ((await findPasskeyOwner(c.env.DB, input.response.id)) !== auth.user.id) {
    await audit("denied");
    throw new AppError("REAUTHENTICATION_FAILED", "Use a passkey for this account.", 401);
  }
  try {
    const { response } = await callPasskeyEndpoint(c.env, c.req.raw, "verify-authentication", {
      body: input,
      includeCookie: true
    });
    await audit("success");
    return jsonWithCookies({ ok: true }, response);
  } catch (error) {
    await audit("denied");
    throw error;
  }
});

async function limitByAddress(
  env: WorkerEnv,
  request: Request,
  scope: string,
  limit: number
): Promise<void> {
  await enforceRateLimit(env.DB, env.BETTER_AUTH_SECRET, {
    scope,
    subject: request.headers.get("cf-connecting-ip") ?? "unknown",
    limit,
    windowSeconds: 15 * 60
  });
}

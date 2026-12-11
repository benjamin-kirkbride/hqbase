import { Hono } from "hono";
import { z } from "zod";

import {
  callPasskeyEndpoint,
  jsonWithCookies,
  requireUserVerification
} from "../../auth/passkey-endpoints";
import {
  disablePasswordSignIn,
  enablePasswordSignIn,
  passwordSignInStatement,
  readSignInGate,
  readSignInState,
  setPasskeyPolicy
} from "../../auth/passkey-state";
import { completePasswordSetup } from "../../auth/password-setup";
import {
  type AuthContext,
  requireAuthContext,
  requireRecentSession,
  requireRole
} from "../../auth/session";
import type { HonoApp, WorkerEnv } from "../../lib/env";
import { AppError } from "../../lib/errors";
import { readJson } from "../../lib/json";
import { parseWith } from "../../lib/validation";
import { recordAudit } from "../audit/service";
import { defaultPasskeyName, listPasskeys, removePasskey, renamePasskey } from "./queries";

export const passkeyRoutes = new Hono<HonoApp>();

const passkeyNameSchema = z.string().trim().min(1).max(64);
const registrationSchema = z.object({
  response: z.record(z.string(), z.unknown()),
  name: passkeyNameSchema.optional()
});
const renameSchema = z.object({ name: passkeyNameSchema });
const passwordSignInSchema = z.object({ enabled: z.boolean() });
const policySchema = z.object({ requirePasskeys: z.boolean() });

passkeyRoutes.get("/", async (c) => {
  const auth = await requireAuthContext(c.env, c.req.raw, {
    allowPasswordSetupRequired: true,
    allowPasskeyEnrollmentRequired: true
  });
  const [passkeys, state] = await Promise.all([
    listPasskeys(c.env.DB, auth.user.id),
    readSignInState(c.env.DB, auth.user.id)
  ]);
  return c.json({
    passkeys,
    passwordSignInEnabled: state.passwordSignInEnabled,
    passkeysRequired: state.passkeysRequired
  });
});

passkeyRoutes.post("/registration/options", async (c) => {
  await requireRegistrationContext(c.env, c.req.raw);
  const { data, response } = await callPasskeyEndpoint(
    c.env,
    c.req.raw,
    "generate-register-options",
    { includeCookie: true }
  );
  return jsonWithCookies(requireUserVerification(data), response);
});

passkeyRoutes.post("/registration", async (c) => {
  const { auth, passwordSetupRequired, passkeysRequired } = await requireRegistrationContext(
    c.env,
    c.req.raw
  );
  const input = parseWith(registrationSchema, await readJson(c.req.raw));
  const { data, response } = await callPasskeyEndpoint(c.env, c.req.raw, "verify-registration", {
    body: { response: input.response, ...(input.name ? { name: input.name } : {}) },
    includeCookie: true
  });
  const passkey = z
    .object({ id: z.string(), name: z.string().nullish(), aaguid: z.string().nullish() })
    .parse(data);
  if (!passkey.name) {
    await c.env.DB.prepare("UPDATE passkey SET name = ? WHERE id = ?")
      .bind(defaultPasskeyName(passkey.aaguid), passkey.id)
      .run();
  }
  if (passkeysRequired) {
    // The workspace requires passkeys, so the new passkey replaces the password.
    await passwordSignInStatement(c.env.DB, auth.user.id, false, new Date().toISOString()).run();
    if (passwordSetupRequired) await completePasswordSetup(c.env.DB, auth.user.id);
  }
  await audit(c.env.DB, c.get("correlationId"), auth, "user.passkey.add", passkey.id, {
    passwordSignInDisabled: passkeysRequired
  });
  return jsonWithCookies({ id: passkey.id }, response, 201);
});

passkeyRoutes.patch("/:id", async (c) => {
  const auth = await requireAuthContext(c.env, c.req.raw);
  requireRecentSession(auth, undefined, "Sign in again before you rename a passkey.");
  const input = parseWith(renameSchema, await readJson(c.req.raw));
  await renamePasskey(c.env.DB, auth.user.id, c.req.param("id"), input.name);
  await audit(c.env.DB, c.get("correlationId"), auth, "user.passkey.rename", c.req.param("id"));
  return c.json({ ok: true });
});

passkeyRoutes.delete("/:id", async (c) => {
  const auth = await requireAuthContext(c.env, c.req.raw);
  requireRecentSession(auth, undefined, "Sign in again before you remove a passkey.");
  await removePasskey(c.env.DB, auth.user.id, c.req.param("id"));
  await audit(c.env.DB, c.get("correlationId"), auth, "user.passkey.remove", c.req.param("id"));
  return c.body(null, 204);
});

passkeyRoutes.put("/password-sign-in", async (c) => {
  const auth = await requireAuthContext(c.env, c.req.raw);
  requireRecentSession(auth, undefined, "Sign in again before you change how you sign in.");
  const input = parseWith(passwordSignInSchema, await readJson(c.req.raw));
  if (input.enabled && !(await enablePasswordSignIn(c.env.DB, auth.user.id))) {
    throw new AppError(
      "PASSKEYS_REQUIRED",
      "This workspace requires passkeys. Password sign-in stays off.",
      409
    );
  }
  if (!input.enabled && !(await disablePasswordSignIn(c.env.DB, auth.user.id))) {
    throw new AppError(
      "PASSKEY_REQUIRED",
      "Add a passkey before you turn password sign-in off.",
      409
    );
  }
  await audit(
    c.env.DB,
    c.get("correlationId"),
    auth,
    input.enabled ? "user.password-sign-in.enable" : "user.password-sign-in.disable",
    auth.user.id
  );
  return c.json({ passwordSignInEnabled: input.enabled });
});

passkeyRoutes.put("/policy", async (c) => {
  const auth = await requireAuthContext(c.env, c.req.raw);
  requireRole(auth, ["owner", "admin"]);
  requireRecentSession(auth, undefined, "Sign in again before you change the sign-in policy.");
  const input = parseWith(policySchema, await readJson(c.req.raw));
  if (input.requirePasskeys && (await readSignInState(c.env.DB, auth.user.id)).passkeyCount === 0) {
    throw new AppError(
      "PASSKEY_REQUIRED",
      "Add your own passkey before you require passkeys for the workspace.",
      409
    );
  }
  await setPasskeyPolicy(c.env.DB, input.requirePasskeys);
  await recordAudit(c.env.DB, {
    correlationId: c.get("correlationId"),
    actorType: "user",
    actorId: auth.user.id,
    action: "workspace.passkey-policy.update",
    resourceType: "workspace",
    resourceId: null,
    outcome: "success",
    metadata: { requirePasskeys: input.requirePasskeys }
  });
  return c.json({ requirePasskeys: input.requirePasskeys });
});

/**
 * A person can add a passkey after a recent sign-in. A person with a temporary password must first
 * choose a password, unless the workspace requires passkeys. Then the passkey replaces it.
 */
async function requireRegistrationContext(
  env: WorkerEnv,
  request: Request
): Promise<{ auth: AuthContext; passwordSetupRequired: boolean; passkeysRequired: boolean }> {
  const auth = await requireAuthContext(env, request, {
    allowPasswordSetupRequired: true,
    allowPasskeyEnrollmentRequired: true
  });
  const gate = await readSignInGate(env.DB, auth.user.id);
  if (gate.passwordSetupRequired && !gate.passkeysRequired) {
    throw new AppError(
      "PASSWORD_SETUP_REQUIRED",
      "Replace your temporary password before using this workspace.",
      403
    );
  }
  requireRecentSession(auth, undefined, "Sign in again before you add a passkey.");
  return {
    auth,
    passwordSetupRequired: gate.passwordSetupRequired,
    passkeysRequired: gate.passkeysRequired
  };
}

function audit(
  db: D1Database,
  correlationId: string,
  auth: AuthContext,
  action: string,
  resourceId: string,
  metadata: Record<string, boolean> = {}
): Promise<void> {
  return recordAudit(db, {
    correlationId,
    actorType: "user",
    actorId: auth.user.id,
    action,
    resourceType: "passkey",
    resourceId,
    outcome: "success",
    metadata
  });
}

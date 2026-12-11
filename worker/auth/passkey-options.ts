import type { PasskeyOptions } from "@better-auth/passkey";
import { APIError, createAuthMiddleware } from "better-auth/api";

import type { WorkerEnv } from "../lib/env";
import { isPasswordSignInDisabledForEmail } from "./passkey-state";

const userVerificationRequired = {
  code: "USER_VERIFICATION_REQUIRED",
  message: "Unlock the passkey with its PIN, fingerprint, or face check, then try again."
} as const;

/**
 * HQBase accepts synced passkeys and security keys. Each one must be discoverable, so the browser
 * can offer it before the person types an email, and each use must include user verification.
 */
export function passkeyPluginOptions(baseURL: string): PasskeyOptions {
  return {
    rpID: new URL(baseURL).hostname,
    rpName: "HQBase",
    origin: baseURL,
    authenticatorSelection: {
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required"
    },
    registration: {
      afterVerification: async ({ verification }) => {
        if (!verification.registrationInfo?.userVerified) {
          throw APIError.from("BAD_REQUEST", userVerificationRequired);
        }
      }
    },
    authentication: {
      afterVerification: async ({ verification }) => {
        if (!verification.authenticationInfo.userVerified) {
          throw APIError.from("UNAUTHORIZED", userVerificationRequired);
        }
      }
    }
  };
}

/**
 * Rejects email sign-in for a person who turned password sign-in off. The error matches a wrong
 * password, and the password is hashed first, so the answer and its timing do not show that the
 * account exists.
 */
export function rejectDisabledPasswordSignIn(env: WorkerEnv) {
  return createAuthMiddleware(async (ctx) => {
    if (ctx.path !== "/sign-in/email") return;
    const body = ctx.body as { email?: unknown; password?: unknown } | undefined;
    if (typeof body?.email !== "string") return;
    if (!(await isPasswordSignInDisabledForEmail(env.DB, body.email))) return;
    if (typeof body.password === "string") await ctx.context.password.hash(body.password);
    throw APIError.from("UNAUTHORIZED", {
      code: "INVALID_EMAIL_OR_PASSWORD",
      message: "Invalid email or password"
    });
  });
}

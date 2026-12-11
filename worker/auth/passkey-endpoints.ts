import type { WorkerEnv } from "../lib/env";
import { AppError } from "../lib/errors";
import { jsonResponse } from "../lib/json";
import { createAuth } from "./auth";

type PasskeyEndpoint =
  | "generate-authenticate-options"
  | "generate-register-options"
  | "verify-authentication"
  | "verify-registration";

const forwardedHeaders = ["accept", "cf-connecting-ip", "sec-fetch-mode", "user-agent"];

const knownErrors: Record<string, string> = {
  AUTHENTICATION_FAILED: "The passkey could not be verified. Try again.",
  CHALLENGE_NOT_FOUND: "The passkey request expired. Try again.",
  PASSKEY_NOT_FOUND: "HQBase does not know this passkey. Sign in with another method.",
  PREVIOUSLY_REGISTERED: "This passkey is already added.",
  USER_VERIFICATION_REQUIRED:
    "Unlock the passkey with its PIN, fingerprint, or face check, then try again."
};

/**
 * Calls a Better Auth passkey endpoint in this Worker. The public `/api/auth/passkey/*` routes are
 * closed, so HQBase applies its own session, policy, and rate-limit rules before each call.
 */
export async function callPasskeyEndpoint(
  env: WorkerEnv,
  request: Request,
  endpoint: PasskeyEndpoint,
  options: { body?: unknown; includeCookie: boolean }
): Promise<{ data: unknown; response: Response }> {
  const url = new URL(request.url);
  url.pathname = `/api/auth/passkey/${endpoint}`;
  url.search = "";
  const headers = new Headers({ origin: url.origin });
  for (const name of forwardedHeaders) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const cookie = request.headers.get("cookie");
  if (options.includeCookie && cookie) headers.set("cookie", cookie);
  if (options.body !== undefined) headers.set("content-type", "application/json");

  const response = await createAuth(env, request).handler(
    new Request(url, {
      method: options.body === undefined ? "GET" : "POST",
      headers,
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) })
    })
  );
  const data = await response
    .clone()
    .json<unknown>()
    .catch(() => null);
  if (!response.ok) throw passkeyError(data, response.status);
  return { data, response };
}

/** Returns WebAuthn options that ask the authenticator to verify the person. */
export function requireUserVerification(options: unknown): Record<string, unknown> {
  if (!options || typeof options !== "object") {
    throw new AppError("PASSKEY_OPTIONS_FAILED", "Passkey options are not available.", 502);
  }
  return { ...(options as Record<string, unknown>), userVerification: "required" };
}

export function jsonWithCookies(body: unknown, source: Response, status = 200): Response {
  const response = jsonResponse(body, { status });
  for (const cookie of source.headers.getSetCookie()) {
    response.headers.append("set-cookie", cookie);
  }
  return response;
}

function passkeyError(data: unknown, status: number): AppError {
  const code =
    data && typeof data === "object" && "code" in data && typeof data.code === "string"
      ? data.code
      : "PASSKEY_FAILED";
  if (code === "BANNED_USER") {
    return new AppError("USER_REMOVED", "This account was removed from the workspace.", 403);
  }
  return new AppError(
    `PASSKEY_${code.replace(/^PASSKEY_/, "")}`,
    knownErrors[code] ?? "The passkey request failed. Try again.",
    status >= 500 ? 502 : status
  );
}

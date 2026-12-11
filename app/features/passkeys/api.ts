import {
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  startAuthentication,
  startRegistration,
  WebAuthnAbortService,
  WebAuthnError
} from "@simplewebauthn/browser";
import { apiDelete, apiGet, apiPatch, apiPost, apiPut } from "@/lib/api-client";
import type { PasskeyList } from "./types";

export { browserSupportsWebAuthn, browserSupportsWebAuthnAutofill };

/** The person closed the browser prompt, or a newer prompt replaced it. */
export class PasskeyCancelledError extends Error {
  constructor() {
    super("Passkey sign-in was cancelled.");
    this.name = "PasskeyCancelledError";
  }
}

export async function listPasskeys(): Promise<PasskeyList> {
  return apiGet<PasskeyList>("/api/passkeys");
}

export async function addPasskey(name?: string): Promise<void> {
  const options = await apiPost<PublicKeyCredentialCreationOptionsJSON>(
    "/api/passkeys/registration/options"
  );
  const response = await withBrowserPrompt(() => startRegistration({ optionsJSON: options }));
  await apiPost("/api/passkeys/registration", { response, ...(name ? { name } : {}) });
}

export async function renamePasskey(id: string, name: string): Promise<void> {
  await apiPatch(`/api/passkeys/${encodeURIComponent(id)}`, { name });
}

export async function removePasskey(id: string): Promise<void> {
  await apiDelete(`/api/passkeys/${encodeURIComponent(id)}`);
}

export async function setPasswordSignIn(enabled: boolean): Promise<void> {
  await apiPut("/api/passkeys/password-sign-in", { enabled });
}

export async function setPasskeyPolicy(requirePasskeys: boolean): Promise<void> {
  await apiPut("/api/passkeys/policy", { requirePasskeys });
}

/**
 * Signs in with a passkey. With `autoFill`, the browser offers saved passkeys in the email field
 * and the promise waits until the person picks one. Returns the OAuth redirect, if there is one.
 */
export async function signInWithPasskey(
  options: { autoFill?: boolean } = {}
): Promise<string | null> {
  const requestOptions = await apiPost<PublicKeyCredentialRequestOptionsJSON>(
    "/api/passkeys/authentication/options"
  );
  const response = await withBrowserPrompt(() =>
    startAuthentication({
      optionsJSON: requestOptions,
      useBrowserAutofill: options.autoFill === true
    })
  );
  const oauthQuery = window.location.search.slice(1);
  const result = await apiPost<{ url?: string }>("/api/passkeys/authentication", {
    response,
    ...(oauthQuery.includes("client_id=") ? { oauth_query: oauthQuery } : {})
  });
  return typeof result.url === "string" ? result.url : null;
}

/** Confirms a recent sign-in with one of the current person's passkeys. */
export async function reauthenticateWithPasskey(): Promise<void> {
  const requestOptions = await apiPost<PublicKeyCredentialRequestOptionsJSON>(
    "/api/passkeys/reauthentication/options"
  );
  const response = await withBrowserPrompt(() =>
    startAuthentication({ optionsJSON: requestOptions })
  );
  await apiPost("/api/passkeys/reauthentication", { response });
}

export function cancelPasskeyPrompt(): void {
  WebAuthnAbortService.cancelCeremony();
}

async function withBrowserPrompt<T>(prompt: () => Promise<T>): Promise<T> {
  try {
    return await prompt();
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw new PasskeyCancelledError();
    if (error instanceof WebAuthnError) {
      if (error.code === "ERROR_CEREMONY_ABORTED") throw new PasskeyCancelledError();
      if (error.code === "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED") {
        throw new Error("This passkey is already added.");
      }
    }
    if (error instanceof Error && error.name === "NotAllowedError") {
      throw new PasskeyCancelledError();
    }
    throw new Error("The browser could not use a passkey. Try again.");
  }
}

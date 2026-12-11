// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from "vitest";

const browser = vi.hoisted(() => {
  class WebAuthnError extends Error {
    code: string;
    constructor(code: string) {
      super(code);
      this.code = code;
    }
  }
  return {
    WebAuthnAbortService: { cancelCeremony: vi.fn() },
    WebAuthnError,
    browserSupportsWebAuthn: vi.fn(() => true),
    browserSupportsWebAuthnAutofill: vi.fn(async () => true),
    startAuthentication: vi.fn(),
    startRegistration: vi.fn()
  };
});

vi.mock("@simplewebauthn/browser", () => browser);

import {
  addPasskey,
  PasskeyCancelledError,
  reauthenticateWithPasskey,
  signInWithPasskey
} from "@/features/passkeys/api";

const fetchMock = vi.fn<typeof fetch>();
vi.stubGlobal("fetch", fetchMock);

afterEach(() => {
  vi.clearAllMocks();
  window.history.replaceState(null, "", "/");
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    headers: { "content-type": "application/json" },
    status
  });
}

function requests(): Array<{ path: string; body: unknown }> {
  return fetchMock.mock.calls.map(([path, init]) => ({
    path: String(path),
    body: init?.body ? JSON.parse(String(init.body)) : undefined
  }));
}

describe("passkey browser API", () => {
  it("signs in and continues an OAuth authorization request", async () => {
    window.history.replaceState(null, "", "/?client_id=app&sig=signed");
    fetchMock
      .mockResolvedValueOnce(json({ challenge: "abc", userVerification: "required" }))
      .mockResolvedValueOnce(json({ url: "/api/auth/oauth2/authorize?client_id=app" }));
    browser.startAuthentication.mockResolvedValue({ id: "credential" });

    await expect(signInWithPasskey({ autoFill: true })).resolves.toBe(
      "/api/auth/oauth2/authorize?client_id=app"
    );
    expect(browser.startAuthentication).toHaveBeenCalledWith({
      optionsJSON: { challenge: "abc", userVerification: "required" },
      useBrowserAutofill: true
    });
    expect(requests()).toEqual([
      { path: "/api/passkeys/authentication/options", body: undefined },
      {
        path: "/api/passkeys/authentication",
        body: { response: { id: "credential" }, oauth_query: "client_id=app&sig=signed" }
      }
    ]);
  });

  it("reports a closed browser prompt as a cancellation", async () => {
    fetchMock.mockResolvedValueOnce(json({ challenge: "abc" }));
    const closed = new Error("closed");
    closed.name = "NotAllowedError";
    browser.startAuthentication.mockRejectedValue(closed);
    await expect(reauthenticateWithPasskey()).rejects.toBeInstanceOf(PasskeyCancelledError);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("adds a passkey with its name", async () => {
    fetchMock
      .mockResolvedValueOnce(json({ challenge: "abc" }))
      .mockResolvedValueOnce(json({ id: "pk_1" }, 201));
    browser.startRegistration.mockResolvedValue({ id: "credential" });
    await addPasskey("Phone");
    expect(requests()[1]).toEqual({
      path: "/api/passkeys/registration",
      body: { response: { id: "credential" }, name: "Phone" }
    });
  });

  it("explains a passkey that is already added", async () => {
    fetchMock.mockResolvedValueOnce(json({ challenge: "abc" }));
    browser.startRegistration.mockRejectedValue(
      new browser.WebAuthnError("ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED")
    );
    await expect(addPasskey()).rejects.toThrow("This passkey is already added.");
  });
});

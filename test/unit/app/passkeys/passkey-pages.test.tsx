// @vitest-environment happy-dom
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LoginPage } from "@/features/auth/login-page";
import type { CurrentUser } from "@/features/auth/types";
import { PasskeyEnrollmentPage } from "@/features/passkeys/passkey-enrollment-page";
import { SecuritySettings } from "@/features/passkeys/security-settings";
import { ApiRequestError } from "@/lib/api-client";
import { flushHookEffects, renderComponent } from "../render-hook";

const mocks = vi.hoisted(() => {
  class PasskeyCancelledError extends Error {}
  return {
    PasskeyCancelledError,
    addPasskey: vi.fn(),
    browserSupportsWebAuthn: vi.fn(() => true),
    browserSupportsWebAuthnAutofill: vi.fn(async () => false),
    cancelPasskeyPrompt: vi.fn(),
    listPasskeys: vi.fn(),
    reauthenticateWithPasskey: vi.fn(),
    removePasskey: vi.fn(),
    renamePasskey: vi.fn(),
    setPasskeyPolicy: vi.fn(),
    setPasswordSignIn: vi.fn(),
    signInWithPasskey: vi.fn()
  };
});

vi.mock("@/features/passkeys/api", () => mocks);

const user: CurrentUser = {
  defaultFromMailboxId: null,
  email: "person@gmail.com",
  id: "user-1",
  name: "Avery",
  passkeyEnrollmentRequired: true,
  passwordSetupRequired: false,
  role: "member"
};

afterEach(() => {
  document.body.replaceChildren();
  vi.clearAllMocks();
  mocks.browserSupportsWebAuthn.mockReturnValue(true);
});

describe("passkey sign-in", () => {
  it("offers passkeys on the sign-in page and in email autofill", async () => {
    mocks.signInWithPasskey.mockResolvedValue(null);
    const onLogin = vi.fn();
    const view = await renderComponent(<LoginPage onLogin={onLogin} />);
    const email = view.container.querySelector<HTMLInputElement>("#login-email");
    expect(email?.getAttribute("autocomplete")).toBe("username webauthn");

    const button = [...view.container.querySelectorAll("button")].find((candidate) =>
      candidate.textContent?.includes("Sign in with a passkey")
    );
    await flushHookEffects(() => button?.click());
    expect(mocks.signInWithPasskey).toHaveBeenCalledWith();
    expect(onLogin).toHaveBeenCalledOnce();
    await view.unmount();
    expect(mocks.cancelPasskeyPrompt).toHaveBeenCalled();
  });

  it("hides passkey sign-in when the browser cannot use passkeys", () => {
    mocks.browserSupportsWebAuthn.mockReturnValue(false);
    const html = renderToStaticMarkup(<LoginPage onLogin={() => undefined} />);
    expect(html).not.toContain("Sign in with a passkey");
  });

  it("asks a person to add a passkey when the workspace requires one", () => {
    const html = renderToStaticMarkup(
      <PasskeyEnrollmentPage
        user={{ ...user, passwordSetupRequired: true }}
        onComplete={() => undefined}
        onSignedOut={() => undefined}
      />
    );
    expect(html).toContain("Add a passkey");
    expect(html).toContain("replace your temporary password");
    expect(html).toContain("Sign out");
  });
});

describe("sign-in settings", () => {
  it("lists passkeys and shows the workspace policy only to managers", async () => {
    mocks.listPasskeys.mockResolvedValue({
      passkeys: [
        {
          backedUp: true,
          createdAt: "2026-12-01T00:00:00.000Z",
          id: "pk_1",
          name: "Work laptop",
          provider: null
        }
      ],
      passkeysRequired: false,
      passwordSignInEnabled: true
    });
    const member = await renderComponent(<SecuritySettings canManage={false} />);
    await flushHookEffects();
    expect(member.container.textContent).toContain("Work laptop");
    expect(member.container.textContent).toContain("Synced");
    expect(member.container.textContent).not.toContain("Require passkeys");
    const passwordSwitch = member.container.querySelector('[aria-label="Password sign-in"]');
    expect(passwordSwitch?.hasAttribute("disabled")).toBe(false);
    await member.unmount();

    const manager = await renderComponent(<SecuritySettings canManage />);
    await flushHookEffects();
    expect(manager.container.textContent).toContain("Require passkeys");
    await manager.unmount();
  });

  it("keeps password sign-in on until the person has a passkey", async () => {
    mocks.listPasskeys.mockResolvedValue({
      passkeys: [],
      passkeysRequired: false,
      passwordSignInEnabled: true
    });
    const view = await renderComponent(<SecuritySettings canManage={false} />);
    await flushHookEffects();
    expect(view.container.textContent).toContain("You have no passkeys.");
    expect(
      view.container.querySelector('[aria-label="Password sign-in"]')?.hasAttribute("disabled")
    ).toBe(true);
    await view.unmount();
  });

  it("asks for a recent sign-in, then retries the change", async () => {
    mocks.listPasskeys.mockResolvedValue({
      passkeys: [
        { backedUp: false, createdAt: null, id: "pk_1", name: "Key", provider: null },
        { backedUp: false, createdAt: null, id: "pk_2", name: "Phone", provider: null }
      ],
      passkeysRequired: false,
      passwordSignInEnabled: true
    });
    mocks.removePasskey
      .mockRejectedValueOnce(
        new ApiRequestError(
          "Sign in again before you remove a passkey.",
          403,
          "RECENT_AUTH_REQUIRED"
        )
      )
      .mockResolvedValueOnce(undefined);
    mocks.reauthenticateWithPasskey.mockResolvedValue(undefined);
    const view = await renderComponent(<SecuritySettings canManage={false} />);
    await flushHookEffects();
    await flushHookEffects(() =>
      view.container.querySelector<HTMLButtonElement>('[aria-label="Remove Key"]')?.click()
    );
    expect(document.body.textContent).toContain("Sign in again");

    const usePasskey = [...document.body.querySelectorAll("button")].find((button) =>
      button.textContent?.includes("Use a passkey")
    );
    await flushHookEffects(() => usePasskey?.click());
    await flushHookEffects();
    expect(mocks.reauthenticateWithPasskey).toHaveBeenCalledOnce();
    expect(mocks.removePasskey).toHaveBeenCalledTimes(2);
    expect(mocks.removePasskey).toHaveBeenLastCalledWith("pk_1");
    await view.unmount();
  });
});

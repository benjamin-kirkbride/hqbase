import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";

import { applyCurrentMigrations } from "./current-migrations";
import {
  ageSessions,
  createActiveMember,
  createOwner,
  errorCode,
  TestBrowser,
  type TestBrowser as TestBrowserType,
  userIdFor
} from "./passkey-browser";

let owner: TestBrowserType;

describe("passkeys", () => {
  beforeAll(async () => {
    await applyCurrentMigrations();
    owner = await createOwner("passkey-owner@login.example", "owner-password-123");
  });

  it("adds a passkey and signs in with it", async () => {
    const added = await owner.addPasskey({ name: "Work laptop" });
    expect(added.response.status, await added.response.clone().text()).toBe(201);

    const listed = await owner.json<{
      passkeys: Array<{ name: string; backedUp: boolean }>;
      passwordSignInEnabled: boolean;
      passkeysRequired: boolean;
    }>("/api/passkeys");
    expect(listed).toMatchObject({
      passkeys: [{ name: "Work laptop", backedUp: true }],
      passwordSignInEnabled: true,
      passkeysRequired: false
    });

    const browser = new TestBrowser();
    const signedIn = await browser.signInWithPasskey(added.passkey);
    expect(signedIn.status, await signedIn.clone().text()).toBe(200);
    await expect(signedIn.json()).resolves.toEqual({ ok: true });
    await expect(browser.json("/api/me")).resolves.toMatchObject({
      email: "passkey-owner@login.example",
      passkeyEnrollmentRequired: false
    });
    await expect(browser.json("/api/mailboxes")).resolves.toBeDefined();
  });

  it("passes an OAuth authorization request to the OAuth server after passkey sign-in", async () => {
    const { passkey } = await owner.addPasskey();
    const browser = new TestBrowser();
    const response = await browser.signInWithPasskey(passkey, {
      oauthQuery: "client_id=unknown-client&response_type=code&sig=forged"
    });
    // The OAuth provider checks the signed query before it continues the authorization.
    expect(response.status).toBe(400);
    expect([...browser.cookies.keys()].some((name) => name.includes("session_token"))).toBe(false);
  });

  it("refuses a passkey that did not verify the person", async () => {
    const unverified = await owner.addPasskey({ userVerified: false });
    expect(unverified.response.status).toBe(400);
    await expect(errorCode(unverified.response)).resolves.toBe(
      "PASSKEY_USER_VERIFICATION_REQUIRED"
    );

    const { passkey } = await owner.addPasskey();
    const browser = new TestBrowser();
    const signedIn = await browser.signInWithPasskey(passkey, { userVerified: false });
    expect(signedIn.status).toBe(401);
    await expect(errorCode(signedIn)).resolves.toBe("PASSKEY_USER_VERIFICATION_REQUIRED");
    expect([...browser.cookies.keys()].some((name) => name.includes("session_token"))).toBe(false);
  });

  it("closes the Better Auth passkey endpoints to direct requests", async () => {
    for (const [path, method] of [
      ["/api/auth/passkey/list-user-passkeys", "GET"],
      ["/api/auth/passkey/generate-register-options", "GET"],
      ["/api/auth/passkey/verify-registration", "POST"],
      ["/api/auth/passkey/generate-authenticate-options", "GET"],
      ["/api/auth/passkey/verify-authentication", "POST"],
      ["/api/auth/passkey/update-passkey", "POST"],
      ["/api/auth/passkey/delete-passkey", "POST"]
    ] as const) {
      const response = await owner.fetch(path, {
        method,
        ...(method === "POST" ? { body: {} } : {})
      });
      expect(response.status, path).toBe(403);
    }
  });

  it("requires a recent sign-in to change passkeys or password sign-in", async () => {
    const member = await createActiveMember(
      owner,
      "recent-member@gmail.com",
      "member-password-123"
    );
    const { response } = await member.browser.addPasskey();
    expect(response.status).toBe(201);
    const [passkey] = (
      await member.browser.json<{ passkeys: Array<{ id: string }> }>("/api/passkeys")
    ).passkeys;
    await ageSessions(member.id);

    const attempts = [
      member.browser.fetch("/api/passkeys/registration/options", { method: "POST" }),
      member.browser.fetch(`/api/passkeys/${passkey?.id}`, {
        body: { name: "Renamed" },
        method: "PATCH"
      }),
      member.browser.fetch(`/api/passkeys/${passkey?.id}`, { method: "DELETE" }),
      member.browser.fetch("/api/passkeys/password-sign-in", {
        body: { enabled: false },
        method: "PUT"
      })
    ];
    for (const attempt of await Promise.all(attempts)) {
      expect(attempt.status).toBe(403);
      await expect(errorCode(attempt)).resolves.toBe("RECENT_AUTH_REQUIRED");
    }
  });

  it("turns password sign-in off only with a passkey and then refuses the password", async () => {
    const email = "password-off@gmail.com";
    const password = "member-password-123";
    const member = await createActiveMember(owner, email, password);
    const noPasskey = await member.browser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: false },
      method: "PUT"
    });
    expect(noPasskey.status).toBe(409);
    await expect(errorCode(noPasskey)).resolves.toBe("PASSKEY_REQUIRED");

    const { passkey } = await member.browser.addPasskey();
    const off = await member.browser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: false },
      method: "PUT"
    });
    expect(off.status, await off.clone().text()).toBe(200);

    const wrongPassword = await new TestBrowser().signIn(email, "not-the-password-1");
    const rightPassword = await new TestBrowser().signIn(email, password);
    expect(rightPassword.status).toBe(wrongPassword.status);
    expect(await rightPassword.json()).toEqual(await wrongPassword.json());

    const changedPassword = await member.browser.fetch("/api/auth/change-password", {
      body: {
        currentPassword: password,
        newPassword: "new-password-123",
        revokeOtherSessions: true
      },
      method: "POST"
    });
    expect(changedPassword.status).toBe(403);
    expect((await member.browser.fetch("/api/passkeys")).status).toBe(200);

    const reauthenticated = await member.browser.fetch("/api/sessions/reauthenticate", {
      body: { password },
      method: "POST"
    });
    expect(reauthenticated.status).toBe(401);

    const passkeyBrowser = new TestBrowser();
    expect((await passkeyBrowser.signInWithPasskey(passkey)).status).toBe(200);
    const on = await passkeyBrowser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: true },
      method: "PUT"
    });
    expect(on.status, await on.clone().text()).toBe(200);
    expect((await new TestBrowser().signIn(email, password)).status).toBe(200);
  });

  it("keeps the last passkey while password sign-in is off", async () => {
    const member = await createActiveMember(owner, "last-passkey@gmail.com", "member-password-123");
    await member.browser.addPasskey({ name: "First" });
    await member.browser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: false },
      method: "PUT"
    });
    const [first] = (
      await member.browser.json<{ passkeys: Array<{ id: string }> }>("/api/passkeys")
    ).passkeys;

    const blocked = await member.browser.fetch(`/api/passkeys/${first?.id}`, { method: "DELETE" });
    expect(blocked.status).toBe(409);
    await expect(errorCode(blocked)).resolves.toBe("LAST_PASSKEY");

    await member.browser.addPasskey({ name: "Second" });
    const removed = await member.browser.fetch(`/api/passkeys/${first?.id}`, { method: "DELETE" });
    expect(removed.status).toBe(204);
    const remaining = await member.browser.json<{ passkeys: Array<{ id: string; name: string }> }>(
      "/api/passkeys"
    );
    expect(remaining.passkeys.map((passkey) => passkey.name)).toEqual(["Second"]);

    await member.browser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: true },
      method: "PUT"
    });
    const last = await member.browser.fetch(`/api/passkeys/${remaining.passkeys[0]?.id}`, {
      method: "DELETE"
    });
    expect(last.status).toBe(204);
  });

  it("renames and removes only the person's own passkeys", async () => {
    const first = await createActiveMember(owner, "owner-a@gmail.com", "member-password-123");
    const second = await createActiveMember(owner, "owner-b@gmail.com", "member-password-123");
    await first.browser.addPasskey({ name: "Phone" });
    const [passkey] = (
      await first.browser.json<{ passkeys: Array<{ id: string }> }>("/api/passkeys")
    ).passkeys;

    const renamed = await first.browser.fetch(`/api/passkeys/${passkey?.id}`, {
      body: { name: "  Personal phone  " },
      method: "PATCH"
    });
    expect(renamed.status).toBe(200);
    await expect(first.browser.json("/api/passkeys")).resolves.toMatchObject({
      passkeys: [{ name: "Personal phone" }]
    });

    const foreignRename = await second.browser.fetch(`/api/passkeys/${passkey?.id}`, {
      body: { name: "Taken" },
      method: "PATCH"
    });
    expect(foreignRename.status).toBe(404);
    const foreignRemove = await second.browser.fetch(`/api/passkeys/${passkey?.id}`, {
      method: "DELETE"
    });
    expect(foreignRemove.status).toBe(404);
  });

  it("confirms a sign-in again only with the person's own passkey", async () => {
    const first = await createActiveMember(owner, "reauth-a@gmail.com", "member-password-123");
    const second = await createActiveMember(owner, "reauth-b@gmail.com", "member-password-123");
    const { passkey: firstPasskey } = await first.browser.addPasskey();
    const { passkey: secondPasskey } = await second.browser.addPasskey();
    await ageSessions(first.id);
    await expect(first.browser.json("/api/sessions/recent-authentication")).resolves.toEqual({
      recent: false
    });

    const foreign = await first.browser.signInWithPasskey(secondPasskey, {
      path: "reauthentication"
    });
    expect(foreign.status).toBe(401);
    await expect(first.browser.json("/api/me")).resolves.toMatchObject({
      email: "reauth-a@gmail.com"
    });

    const own = await first.browser.signInWithPasskey(firstPasskey, { path: "reauthentication" });
    expect(own.status, await own.clone().text()).toBe(200);
    await expect(first.browser.json("/api/sessions/recent-authentication")).resolves.toEqual({
      recent: true
    });
  });

  it("refuses passkey sign-in for a removed person", async () => {
    const member = await createActiveMember(owner, "removed@gmail.com", "member-password-123");
    const { passkey } = await member.browser.addPasskey();
    await env.DB.prepare(`UPDATE "user" SET banned = 1 WHERE id = ?`).bind(member.id).run();

    const browser = new TestBrowser();
    const response = await browser.signInWithPasskey(passkey);
    expect(response.status).toBe(403);
    await expect(errorCode(response)).resolves.toBe("USER_REMOVED");
    expect(await userIdFor("removed@gmail.com")).toBe(member.id);
  });
});

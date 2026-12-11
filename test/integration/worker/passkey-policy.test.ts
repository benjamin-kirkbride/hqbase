import { env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";

import { applyCurrentMigrations } from "./current-migrations";
import {
  ageSessions,
  createActiveMember,
  createMember,
  createOwner,
  errorCode,
  TestBrowser,
  type TestBrowser as TestBrowserType,
  userIdFor
} from "./passkey-browser";

const ownerEmail = "policy-owner@login.example";
const ownerPassword = "owner-password-123";
let owner: TestBrowserType;

describe("workspace passkey policy", () => {
  beforeAll(async () => {
    await applyCurrentMigrations();
    owner = await createOwner(ownerEmail, ownerPassword);
  });

  beforeEach(async () => {
    await env.DB.prepare("DELETE FROM app_settings WHERE key = 'require_passkeys'").run();
  });

  it("lets only an owner or admin with a recent sign-in change the policy", async () => {
    const member = await createActiveMember(owner, "policy-member@gmail.com", "member-pass-123");
    const denied = await member.browser.fetch("/api/passkeys/policy", {
      body: { requirePasskeys: true },
      method: "PUT"
    });
    expect(denied.status).toBe(403);
    await expect(errorCode(denied)).resolves.toBe("FORBIDDEN");

    const withoutPasskey = await owner.fetch("/api/passkeys/policy", {
      body: { requirePasskeys: true },
      method: "PUT"
    });
    expect(withoutPasskey.status).toBe(409);
    await expect(errorCode(withoutPasskey)).resolves.toBe("PASSKEY_REQUIRED");

    const admin = await createActiveMember(
      owner,
      "policy-admin@gmail.com",
      "admin-pass-123",
      "admin"
    );
    await ageSessions(admin.id);
    const stale = await admin.browser.fetch("/api/passkeys/policy", {
      body: { requirePasskeys: true },
      method: "PUT"
    });
    expect(stale.status).toBe(403);
    await expect(errorCode(stale)).resolves.toBe("RECENT_AUTH_REQUIRED");
  });

  it("requires every person to add a passkey and then turns their password off", async () => {
    const { passkey: ownerPasskey } = await owner.addPasskey();
    const memberEmail = "policy-enroll@gmail.com";
    const memberPassword = "member-pass-123";
    const member = await createActiveMember(owner, memberEmail, memberPassword);

    const enabled = await owner.fetch("/api/passkeys/policy", {
      body: { requirePasskeys: true },
      method: "PUT"
    });
    expect(enabled.status, await enabled.clone().text()).toBe(200);
    // The owner already has a passkey, so the policy turns the owner's password off at once.
    expect((await new TestBrowser().signIn(ownerEmail, ownerPassword)).status).toBe(401);
    expect((await new TestBrowser().signInWithPasskey(ownerPasskey)).status).toBe(200);

    const blocked = await member.browser.fetch("/api/mailboxes");
    expect(blocked.status).toBe(403);
    await expect(errorCode(blocked)).resolves.toBe("PASSKEY_ENROLLMENT_REQUIRED");
    const consent = await member.browser.fetch("/api/auth/oauth2/consent", {
      body: { accept: true, oauth_query: "client_id=any", scope: "mail:read" },
      method: "POST"
    });
    expect(consent.status).toBe(403);
    await expect(errorCode(consent)).resolves.toBe("PASSKEY_ENROLLMENT_REQUIRED");
    await expect(member.browser.json("/api/me")).resolves.toMatchObject({
      passkeyEnrollmentRequired: true,
      passwordSetupRequired: false
    });

    const { response } = await member.browser.addPasskey();
    expect(response.status, await response.clone().text()).toBe(201);
    await expect(member.browser.json("/api/me")).resolves.toMatchObject({
      passkeyEnrollmentRequired: false
    });
    expect((await member.browser.fetch("/api/mailboxes")).status).toBe(200);
    expect((await new TestBrowser().signIn(memberEmail, memberPassword)).status).toBe(401);

    const passwordOn = await member.browser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: true },
      method: "PUT"
    });
    expect(passwordOn.status).toBe(409);
    await expect(errorCode(passwordOn)).resolves.toBe("PASSKEYS_REQUIRED");

    const [only] = (await member.browser.json<{ passkeys: Array<{ id: string }> }>("/api/passkeys"))
      .passkeys;
    const removeLast = await member.browser.fetch(`/api/passkeys/${only?.id}`, {
      method: "DELETE"
    });
    expect(removeLast.status).toBe(409);
    await expect(errorCode(removeLast)).resolves.toBe("LAST_PASSKEY");
  });

  it("lets an invited person replace the temporary password with a passkey", async () => {
    const email = "policy-invited@gmail.com";
    const invited = await createMember(owner, email);
    await owner.fetch("/api/passkeys/policy", { body: { requirePasskeys: true }, method: "PUT" });

    const browser = new TestBrowser();
    expect((await browser.signIn(email, invited.temporaryPassword)).status).toBe(200);
    await expect(browser.json("/api/me")).resolves.toMatchObject({
      passkeyEnrollmentRequired: true,
      passwordSetupRequired: true
    });
    const choosePassword = await browser.fetch("/api/me/password", {
      body: {
        confirmPassword: "chosen-password-123",
        currentPassword: invited.temporaryPassword,
        newPassword: "chosen-password-123"
      },
      method: "POST"
    });
    expect(choosePassword.status).toBe(403);
    await expect(errorCode(choosePassword)).resolves.toBe("PASSKEY_ENROLLMENT_REQUIRED");

    const { response } = await browser.addPasskey();
    expect(response.status, await response.clone().text()).toBe(201);
    await expect(browser.json("/api/me")).resolves.toMatchObject({
      passkeyEnrollmentRequired: false,
      passwordSetupRequired: false
    });
    expect((await new TestBrowser().signIn(email, invited.temporaryPassword)).status).toBe(401);
  });

  it("asks for a chosen password before a passkey when passkeys are optional", async () => {
    const email = "optional-invited@gmail.com";
    const invited = await createMember(owner, email);
    const browser = new TestBrowser();
    expect((await browser.signIn(email, invited.temporaryPassword)).status).toBe(200);

    const options = await browser.fetch("/api/passkeys/registration/options", { method: "POST" });
    expect(options.status).toBe(403);
    await expect(errorCode(options)).resolves.toBe("PASSWORD_SETUP_REQUIRED");
  });

  it("resets sign-in: removes passkeys and sessions and turns password sign-in on", async () => {
    const email = "reset-member@gmail.com";
    const member = await createActiveMember(owner, email, "member-pass-123");
    const { passkey } = await member.browser.addPasskey();
    await member.browser.fetch("/api/passkeys/password-sign-in", {
      body: { enabled: false },
      method: "PUT"
    });
    await owner.fetch("/api/passkeys/policy", { body: { requirePasskeys: true }, method: "PUT" });

    const reset = await owner.fetch(`/api/users/${member.id}/reset-sign-in`, { method: "POST" });
    expect(reset.status, await reset.clone().text()).toBe(200);
    const { temporaryPassword, user } = (await reset.json()) as {
      temporaryPassword: string;
      user: { passwordSetupRequired: boolean };
    };
    expect(user.passwordSetupRequired).toBe(true);
    const audit = await env.DB.prepare(
      `SELECT metadata_json FROM audit_events
       WHERE action = 'user.sign-in.reset' AND resource_id = ?
       ORDER BY rowid DESC LIMIT 1`
    )
      .bind(member.id)
      .first<{ metadata_json: string }>();
    // The test workspace has no sending mailbox, so the audit record shows that no notice went out.
    expect(JSON.parse(audit?.metadata_json ?? "{}")).toEqual({ notified: false });

    expect((await member.browser.fetch("/api/me")).status).toBe(401);
    expect((await new TestBrowser().signInWithPasskey(passkey)).status).toBe(401);
    const count = await env.DB.prepare("SELECT COUNT(*) AS count FROM passkey WHERE userId = ?")
      .bind(member.id)
      .first<{ count: number }>();
    expect(count?.count).toBe(0);

    const browser = new TestBrowser();
    expect((await browser.signIn(email, temporaryPassword)).status).toBe(200);
    await expect(browser.json("/api/me")).resolves.toMatchObject({
      passkeyEnrollmentRequired: true,
      passwordSetupRequired: true
    });
    expect((await browser.addPasskey()).response.status).toBe(201);
    expect((await browser.fetch("/api/mailboxes")).status).toBe(200);
  });

  it("limits who can reset sign-in", async () => {
    const admin = await createActiveMember(
      owner,
      "reset-admin@gmail.com",
      "admin-pass-123",
      "admin"
    );
    const ownerId = await userIdFor(ownerEmail);

    const ownerTarget = await admin.browser.fetch(`/api/users/${ownerId}/reset-sign-in`, {
      method: "POST"
    });
    expect(ownerTarget.status).toBe(403);
    await expect(errorCode(ownerTarget)).resolves.toBe("OWNER_REQUIRED");

    const self = await owner.fetch(`/api/users/${ownerId}/reset-sign-in`, { method: "POST" });
    expect(self.status).toBe(409);
    await expect(errorCode(self)).resolves.toBe("SELF_SIGN_IN_RESET");

    await ageSessions(admin.id);
    const stale = await admin.browser.fetch(`/api/users/${ownerId}/reset-sign-in`, {
      method: "POST"
    });
    expect(stale.status).toBe(403);
    await expect(errorCode(stale)).resolves.toBe("RECENT_AUTH_REQUIRED");
  });
});

import { env, SELF } from "cloudflare:test";
import { expect } from "vitest";

import { createAuth } from "../../../worker/auth/auth";
import {
  createAuthenticationResponse,
  createRegistrationResponse,
  type SoftwarePasskey
} from "./passkey-authenticator";

export const origin = "https://hqbase.test";
const ceremony = { origin, rpId: "hqbase.test" };
let addressCounter = 0;

/** Keeps cookies like a browser, so WebAuthn challenge and session cookies round-trip. */
export class TestBrowser {
  readonly cookies = new Map<string, string>();
  private readonly address = `198.51.100.${++addressCounter}`;

  async fetch(path: string, init: { method?: string; body?: unknown } = {}): Promise<Response> {
    const headers = new Headers({ origin, "cf-connecting-ip": this.address });
    if (this.cookies.size > 0) {
      headers.set(
        "cookie",
        [...this.cookies].map(([name, value]) => `${name}=${value}`).join("; ")
      );
    }
    if (init.body !== undefined) headers.set("content-type", "application/json");
    const response = await SELF.fetch(`${origin}${path}`, {
      headers,
      method: init.method ?? "GET",
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) })
    });
    this.keepCookies(response);
    return response;
  }

  keepCookies(response: Response): void {
    for (const cookie of response.headers.getSetCookie()) {
      const [pair = "", ...attributes] = cookie.split(";");
      const separator = pair.indexOf("=");
      const name = pair.slice(0, separator).trim();
      const value = pair.slice(separator + 1).trim();
      const expired = attributes.some((attribute) => /^\s*max-age=0\s*$/i.test(attribute));
      if (expired || value === "") this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  async signIn(email: string, password: string): Promise<Response> {
    return this.fetch("/api/auth/sign-in/email", {
      body: { email, password, rememberMe: false },
      method: "POST"
    });
  }

  async addPasskey(
    options: { name?: string; userVerified?: boolean } = {}
  ): Promise<{ passkey: SoftwarePasskey; response: Response }> {
    const challenge = await this.fetch("/api/passkeys/registration/options", { method: "POST" });
    expect(challenge.status, await challenge.clone().text()).toBe(200);
    const registrationOptions = (await challenge.json()) as {
      authenticatorSelection: { residentKey: string; userVerification: string };
      challenge: string;
      userVerification: string;
    };
    expect(registrationOptions.authenticatorSelection).toMatchObject({
      residentKey: "required",
      userVerification: "required"
    });
    const created = await createRegistrationResponse(registrationOptions, {
      ...ceremony,
      ...(options.userVerified === undefined ? {} : { userVerified: options.userVerified })
    });
    const response = await this.fetch("/api/passkeys/registration", {
      body: { response: created.response, ...(options.name ? { name: options.name } : {}) },
      method: "POST"
    });
    return { passkey: created.passkey, response };
  }

  async signInWithPasskey(
    passkey: SoftwarePasskey,
    options: {
      userVerified?: boolean;
      path?: "authentication" | "reauthentication";
      oauthQuery?: string;
    } = {}
  ): Promise<Response> {
    const path = options.path ?? "authentication";
    const challenge = await this.fetch(`/api/passkeys/${path}/options`, { method: "POST" });
    expect(challenge.status, await challenge.clone().text()).toBe(200);
    const authenticationOptions = (await challenge.json()) as {
      challenge: string;
      userVerification: string;
    };
    expect(authenticationOptions.userVerification).toBe("required");
    const response = await createAuthenticationResponse(passkey, authenticationOptions, {
      ...ceremony,
      ...(options.userVerified === undefined ? {} : { userVerified: options.userVerified })
    });
    return this.fetch(`/api/passkeys/${path}`, {
      body: { response, ...(options.oauthQuery ? { oauth_query: options.oauthQuery } : {}) },
      method: "POST"
    });
  }

  async json<T>(path: string): Promise<T> {
    const response = await this.fetch(path);
    expect(response.status, await response.clone().text()).toBe(200);
    return (await response.json()) as T;
  }
}

export async function createOwner(email: string, password: string): Promise<TestBrowser> {
  const response = await createAuth(env, new Request(`${origin}/api/auth/sign-up/email`)).handler(
    new Request(`${origin}/api/auth/sign-up/email`, {
      body: JSON.stringify({ email, name: "Workspace Owner", password, rememberMe: false }),
      headers: { "content-type": "application/json", origin },
      method: "POST"
    })
  );
  expect(response.status, await response.clone().text()).toBe(200);
  await env.DB.prepare(`UPDATE "user" SET role = 'owner' WHERE email = ?`).bind(email).run();
  const browser = new TestBrowser();
  browser.keepCookies(response);
  return browser;
}

export async function createMember(
  owner: TestBrowser,
  email: string,
  role: "member" | "admin" = "member"
): Promise<{ id: string; temporaryPassword: string }> {
  const response = await owner.fetch("/api/users", {
    body: { email, method: "temporary_password", name: email, role },
    method: "POST"
  });
  expect(response.status, await response.clone().text()).toBe(201);
  const result = (await response.json()) as { temporaryPassword: string; user: { id: string } };
  return { id: result.user.id, temporaryPassword: result.temporaryPassword };
}

/** Creates a member who already chose a password and returns a signed-in browser. */
export async function createActiveMember(
  owner: TestBrowser,
  email: string,
  password: string,
  role: "member" | "admin" = "member"
): Promise<{ browser: TestBrowser; id: string }> {
  const member = await createMember(owner, email, role);
  const browser = new TestBrowser();
  expect((await browser.signIn(email, member.temporaryPassword)).status).toBe(200);
  const changed = await browser.fetch("/api/me/password", {
    body: {
      confirmPassword: password,
      currentPassword: member.temporaryPassword,
      newPassword: password
    },
    method: "POST"
  });
  expect(changed.status, await changed.clone().text()).toBe(200);
  return { browser, id: member.id };
}

export async function ageSessions(userId: string): Promise<void> {
  await env.DB.prepare(`UPDATE "session" SET createdAt = ? WHERE userId = ?`)
    .bind(new Date(Date.now() - 60 * 60 * 1000).toISOString(), userId)
    .run();
}

export async function userIdFor(email: string): Promise<string> {
  const row = await env.DB.prepare(`SELECT id FROM "user" WHERE email = ?`)
    .bind(email)
    .first<{ id: string }>();
  if (!row) throw new Error(`Missing user ${email}`);
  return row.id;
}

export async function errorCode(response: Response): Promise<string | undefined> {
  const body = (await response.json()) as { error?: { code?: string }; code?: string };
  return body.error?.code ?? body.code;
}

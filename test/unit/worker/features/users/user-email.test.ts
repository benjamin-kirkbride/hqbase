import { sendPasswordSetupEmail, sendSignInResetNotice } from "@worker/features/users/email";
import type { WorkerEnv } from "@worker/lib/env";
import { describe, expect, it, vi } from "vitest";

describe("user onboarding email", () => {
  it("sends an invitation from an active workspace mailbox and records delivery", async () => {
    const send = vi.fn().mockResolvedValue({ messageId: "<invite@example.com>" });
    const run = vi.fn().mockResolvedValue({ success: true });
    const db = database({
      onboarding: { method: "email_invite", status: "pending" },
      sender: { address: "support@example.com" },
      run
    });

    await sendPasswordSetupEmail(environment(db, send), {
      user: { id: "user-1", email: "person@gmail.com", name: "Avery <Stone>" },
      url: "https://mail.example.com/api/auth/reset-password/token?callbackURL=welcome"
    });

    expect(send).toHaveBeenCalledWith(
      expect.objectContaining({
        from: { name: "HQBase", email: "support@example.com" },
        subject: "You’ve been invited to HQBase",
        to: "person@gmail.com"
      })
    );
    const message = send.mock.calls[0]?.[0] as { html: string; text: string };
    expect(message.text).toContain("This link expires in seven days");
    expect(message.html).toContain("Avery &lt;Stone&gt;");
    expect(message.html).not.toContain("Avery <Stone>");
    expect(run).toHaveBeenCalledOnce();
  });

  it("fails without exposing a link when no sending mailbox is available", async () => {
    const send = vi.fn();
    const db = database({
      onboarding: { method: "email_invite", status: "pending" },
      sender: null,
      run: vi.fn()
    });

    await expect(
      sendPasswordSetupEmail(environment(db, send), {
        user: { id: "user-1", email: "person@gmail.com", name: "Avery" },
        url: "https://mail.example.com/private-token"
      })
    ).rejects.toThrow("Connect an active sending mailbox");
    expect(send).not.toHaveBeenCalled();
  });

  it("sends established users password-reset copy without changing onboarding state", async () => {
    const send = vi.fn().mockResolvedValue({ messageId: "<reset@example.com>" });
    const run = vi.fn();
    const db = database({
      onboarding: { method: "temporary_password", status: "complete" },
      sender: { address: "support@example.com" },
      run
    });

    await sendPasswordSetupEmail(environment(db, send), {
      user: { id: "user-2", email: "person@gmail.com", name: "Avery" },
      url: "https://mail.example.com/api/auth/reset-password/token?callbackURL=recovery"
    });

    expect(send).toHaveBeenCalledWith(
      expect.objectContaining({
        subject: "Reset your HQBase password",
        to: "person@gmail.com"
      })
    );
    const message = send.mock.calls[0]?.[0] as { html: string; text: string };
    expect(message.text).toContain("A password reset was requested");
    expect(message.text).toContain("Reset password:");
    expect(run).not.toHaveBeenCalled();
  });

  it("tells a person who reset their sign-in, without the temporary password", async () => {
    const send = vi.fn().mockResolvedValue({ messageId: "<reset-notice@example.com>" });
    const db = database({
      onboarding: { method: "temporary_password", status: "pending" },
      sender: { address: "support@example.com" },
      run: vi.fn()
    });

    await expect(
      sendSignInResetNotice(environment(db, send), {
        user: { id: "user-3", email: "person@gmail.com", name: "Avery" },
        actor: { email: "admin@gmail.com", name: "Sam <Admin>" },
        resetAt: "2026-12-11T12:00:00.000Z"
      })
    ).resolves.toBe(true);

    expect(send).toHaveBeenCalledWith(
      expect.objectContaining({
        from: { name: "HQBase", email: "support@example.com" },
        subject: "Your HQBase sign-in was reset",
        to: "person@gmail.com"
      })
    );
    const message = send.mock.calls[0]?.[0] as { html: string; text: string };
    expect(message.text).toContain("Sam <Admin> (admin@gmail.com) reset your HQBase sign-in");
    expect(message.text).toContain("2026-12-11T12:00:00.000Z");
    expect(message.text).toContain("contact a workspace owner");
    expect(message.html).toContain("Sam &lt;Admin&gt;");
    expect(message.html).not.toContain("Sam <Admin>");
  });

  it("reports a reset notice that could not be sent", async () => {
    const noSender = vi.fn();
    await expect(
      sendSignInResetNotice(
        environment(
          database({
            onboarding: { method: "temporary_password", status: "pending" },
            sender: null,
            run: vi.fn()
          }),
          noSender
        ),
        {
          user: { id: "user-3", email: "person@gmail.com", name: "Avery" },
          actor: { email: "admin@gmail.com", name: "Sam" },
          resetAt: "2026-12-11T12:00:00.000Z"
        }
      )
    ).resolves.toBe(false);
    expect(noSender).not.toHaveBeenCalled();

    const failing = vi.fn().mockRejectedValue(new Error("Sending is unavailable."));
    await expect(
      sendSignInResetNotice(
        environment(
          database({
            onboarding: { method: "temporary_password", status: "pending" },
            sender: { address: "support@example.com" },
            run: vi.fn()
          }),
          failing
        ),
        {
          user: { id: "user-3", email: "person@gmail.com", name: "Avery" },
          actor: { email: "admin@gmail.com", name: "Sam" },
          resetAt: "2026-12-11T12:00:00.000Z"
        }
      )
    ).resolves.toBe(false);
  });
});

function database(input: {
  onboarding: {
    method: "email_invite" | "temporary_password";
    status: "complete" | "pending";
  };
  sender: { address: string } | null;
  run: ReturnType<typeof vi.fn>;
}): D1Database {
  return {
    prepare: vi.fn((sql: string) => {
      const statement = {
        bind: vi.fn(() => statement),
        all: vi.fn(async () => {
          const row = sql.includes("FROM mailboxes mailbox") ? input.sender : input.onboarding;
          return { results: row ? [row] : [] };
        }),
        run: input.run
      };
      return statement;
    })
  } as unknown as D1Database;
}

function environment(db: D1Database, send: ReturnType<typeof vi.fn>): WorkerEnv {
  return {
    DB: db,
    MAIL_SENDER: { send } as unknown as SendEmail
  } as WorkerEnv;
}

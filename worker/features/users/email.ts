import { and, eq, sql } from "drizzle-orm";

import { createDatabase, getRow } from "../../db/drizzle";
import { userOnboarding } from "../../db/schema";
import type { WorkerEnv } from "../../lib/env";
import { AppError } from "../../lib/errors";

type PasswordEmailUser = {
  id: string;
  email: string;
  name: string;
};

export async function sendPasswordSetupEmail(
  env: WorkerEnv,
  input: { user: PasswordEmailUser; url: string }
): Promise<void> {
  const [sender, onboarding] = await Promise.all([
    invitationSender(env.DB),
    getRow<{
      method: "email_invite" | "temporary_password";
      status: "pending" | "complete";
    }>(env.DB, sql`SELECT method, status FROM user_onboarding WHERE user_id = ${input.user.id}`)
  ]);
  if (!sender) {
    throw new AppError(
      "INVITATION_SENDER_UNAVAILABLE",
      "Connect an active sending mailbox before inviting users.",
      409
    );
  }

  const invitation = onboarding?.method === "email_invite" && onboarding.status === "pending";
  const action = invitation ? "Accept invitation" : "Reset password";
  const subject = invitation ? "You’ve been invited to HQBase" : "Reset your HQBase password";
  const greeting = input.user.name.trim() ? `Hi ${input.user.name.trim()},` : "Hi,";
  const text = [
    greeting,
    "",
    invitation
      ? "You’ve been invited to join an HQBase workspace."
      : "A password reset was requested for your HQBase account.",
    `${action}: ${input.url}`,
    "",
    "This link expires in seven days and can only be used once."
  ].join("\n");

  await env.MAIL_SENDER.send({
    from: { name: "HQBase", email: sender },
    to: input.user.email,
    subject,
    text,
    html: passwordEmailHtml({ action, greeting, invitation, url: input.url })
  });

  if (invitation) {
    const timestamp = new Date().toISOString();
    await createDatabase(env.DB)
      .update(userOnboarding)
      .set({ invitationSentAt: timestamp, updatedAt: timestamp })
      .where(and(eq(userOnboarding.userId, input.user.id), eq(userOnboarding.status, "pending")))
      .run();
  }
}

/**
 * Tells a person that someone reset their sign-in. The person who resets sign-in receives a
 * temporary password for the account, so this notice keeps a takeover from staying silent. It does
 * not contain the temporary password. Returns false when no sending mailbox is ready or the send
 * fails; the reset stays in effect and the audit record shows the result.
 */
export async function sendSignInResetNotice(
  env: WorkerEnv,
  input: {
    user: PasswordEmailUser;
    actor: { email: string; name: string };
    resetAt: string;
  }
): Promise<boolean> {
  const sender = await invitationSender(env.DB);
  if (!sender) return false;

  const greeting = input.user.name.trim() ? `Hi ${input.user.name.trim()},` : "Hi,";
  const actor = input.actor.name.trim()
    ? `${input.actor.name.trim()} (${input.actor.email})`
    : input.actor.email;
  const lines = [
    `${actor} reset your HQBase sign-in at ${input.resetAt}.`,
    "HQBase removed your passkeys and signed you out everywhere. The person who reset your sign-in received a temporary password for your account.",
    "If you did not expect this, contact a workspace owner now."
  ];
  try {
    await env.MAIL_SENDER.send({
      from: { name: "HQBase", email: sender },
      to: input.user.email,
      subject: "Your HQBase sign-in was reset",
      text: [greeting, "", ...lines].join("\n"),
      html: [greeting, ...lines].map((line) => `<p>${escapeHtml(line)}</p>`).join("\n")
    });
    return true;
  } catch {
    return false;
  }
}

async function invitationSender(db: D1Database): Promise<string | null> {
  const row = await getRow<{ address: string }>(
    db,
    sql`SELECT mailbox.address
       FROM mailboxes mailbox
       JOIN mail_domains domain ON domain.id = mailbox.mail_domain_id
       WHERE mailbox.is_active = 1
         AND mailbox.deleted_at IS NULL
         AND domain.is_enabled = 1
         AND domain.sending_status = 'ready'
       ORDER BY mailbox.created_at ASC, mailbox.address ASC
       LIMIT 1`
  );
  return row?.address ?? null;
}

function passwordEmailHtml(input: {
  action: string;
  greeting: string;
  invitation: boolean;
  url: string;
}): string {
  const description = input.invitation
    ? "You’ve been invited to join an HQBase workspace."
    : "A password reset was requested for your HQBase account.";
  return `<p>${escapeHtml(input.greeting)}</p>
<p>${escapeHtml(description)}</p>
<p><a href="${escapeHtml(input.url)}">${escapeHtml(input.action)}</a></p>
<p>This link expires in seven days and can only be used once.</p>`;
}

function escapeHtml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (character) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character] ??
      character
  );
}

import { passwordSignInStatement } from "../../auth/passkey-state";
import {
  createManagedUser,
  requestPasswordSetupEmail,
  setManagedUserPassword
} from "../../auth/user-actions";
import type { WorkerEnv } from "../../lib/env";
import { AppError } from "../../lib/errors";
import type { WorkspaceRole } from "../../lib/validation";
import { assertLoginEmailOutsideWorkspace } from "../../security/login-email";

import { clearInvitationSentAt, createUserOnboarding, findWorkspaceUser } from "./queries";
import type { UserOnboardingMethod, WorkspaceUser } from "./types";

type CreateWorkspaceUserInput = {
  name: string;
  email: string;
  role: WorkspaceRole;
  method: UserOnboardingMethod;
};

export type CreateWorkspaceUserResult = {
  user: WorkspaceUser;
  temporaryPassword?: string;
};

export async function createWorkspaceUser(
  env: WorkerEnv,
  request: Request,
  actorId: string,
  input: CreateWorkspaceUserInput
): Promise<CreateWorkspaceUserResult> {
  await assertLoginEmailOutsideWorkspace(env.DB, input.email);
  const temporaryPassword =
    input.method === "temporary_password" ? generateTemporaryPassword() : undefined;
  const user = await createManagedUser(env, request, {
    email: input.email,
    name: input.name,
    role: input.role,
    ...(temporaryPassword ? { password: temporaryPassword } : {})
  });
  await createUserOnboarding(env.DB, {
    userId: user.id,
    method: input.method,
    createdBy: actorId
  });

  if (input.method === "email_invite") {
    await deliverInvitation(env, request, user.id, user.email);
  }

  const workspaceUser = await findWorkspaceUser(env.DB, user.id);
  if (!workspaceUser) {
    throw new AppError("USER_NOT_FOUND", "Created user could not be loaded.", 500);
  }
  return {
    user: workspaceUser,
    ...(temporaryPassword ? { temporaryPassword } : {})
  };
}

export async function resendWorkspaceInvitation(
  env: WorkerEnv,
  request: Request,
  userId: string
): Promise<WorkspaceUser> {
  const user = await findWorkspaceUser(env.DB, userId);
  if (!user) throw new AppError("USER_NOT_FOUND", "User not found.", 404);
  if (user.onboardingMethod !== "email_invite" || !user.passwordSetupRequired) {
    throw new AppError(
      "INVITATION_NOT_PENDING",
      "Only pending email invitations can be resent.",
      409
    );
  }

  await clearInvitationSentAt(env.DB, user.id);
  await deliverInvitation(env, request, user.id, user.email);
  const updated = await findWorkspaceUser(env.DB, user.id);
  if (!updated) throw new AppError("USER_NOT_FOUND", "User not found.", 404);
  return updated;
}

export async function regenerateTemporaryPassword(
  env: WorkerEnv,
  request: Request,
  userId: string
): Promise<{ user: WorkspaceUser; temporaryPassword: string }> {
  const user = await findWorkspaceUser(env.DB, userId);
  if (!user) throw new AppError("USER_NOT_FOUND", "User not found.", 404);
  if (user.onboardingMethod !== "temporary_password" || !user.passwordSetupRequired) {
    throw new AppError(
      "TEMPORARY_PASSWORD_NOT_PENDING",
      "A temporary password can only be regenerated before password setup is complete.",
      409
    );
  }
  const temporaryPassword = generateTemporaryPassword();
  await setManagedUserPassword(env, request, user.id, temporaryPassword);
  return { user, temporaryPassword };
}

/**
 * Recovers a person who lost their passkeys or password. HQBase removes every passkey, sign-in
 * session, and offline grant, turns password sign-in on, and issues a temporary password. If the
 * workspace requires passkeys, the person adds a new passkey after the next sign-in.
 */
export async function resetUserSignIn(
  env: WorkerEnv,
  request: Request,
  actorId: string,
  userId: string
): Promise<{ user: WorkspaceUser; temporaryPassword: string }> {
  const temporaryPassword = generateTemporaryPassword();
  await setManagedUserPassword(env, request, userId, temporaryPassword);
  const timestamp = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM passkey WHERE userId = ?").bind(userId),
    passwordSignInStatement(env.DB, userId, true, timestamp),
    env.DB.prepare(
      `INSERT INTO user_onboarding
       (user_id, method, status, created_by, invitation_sent_at, completed_at, created_at, updated_at)
       VALUES (?, 'temporary_password', 'pending', ?, NULL, NULL, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         method = 'temporary_password',
         status = 'pending',
         created_by = excluded.created_by,
         invitation_sent_at = NULL,
         completed_at = NULL,
         updated_at = excluded.updated_at`
    ).bind(userId, actorId, timestamp, timestamp),
    env.DB.prepare(
      "DELETE FROM verification WHERE value = ? AND identifier LIKE 'reset-password:%'"
    ).bind(userId),
    env.DB.prepare("DELETE FROM oauthAccessToken WHERE userId = ?").bind(userId),
    env.DB.prepare("DELETE FROM oauthRefreshToken WHERE userId = ?").bind(userId),
    env.DB.prepare("DELETE FROM oauthConsent WHERE userId = ?").bind(userId),
    env.DB.prepare("DELETE FROM deviceCode WHERE userId = ?").bind(userId),
    env.DB.prepare('DELETE FROM "session" WHERE userId = ?').bind(userId)
  ]);
  const user = await findWorkspaceUser(env.DB, userId);
  if (!user) throw new AppError("USER_NOT_FOUND", "User not found.", 404);
  return { user, temporaryPassword };
}

async function deliverInvitation(
  env: WorkerEnv,
  request: Request,
  userId: string,
  email: string
): Promise<void> {
  await requestPasswordSetupEmail(env, request, email);
  const delivered = await findWorkspaceUser(env.DB, userId);
  if (!delivered?.invitationSentAt) {
    throw new AppError(
      "INVITATION_DELIVERY_FAILED",
      "The user was created, but HQBase could not send the invitation. Try resending it.",
      502
    );
  }
}

export function generateTemporaryPassword(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  const random = btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
  return `Hq!${random}`;
}

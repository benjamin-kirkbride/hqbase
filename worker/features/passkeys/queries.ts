import { getAuthenticatorName } from "@better-auth/passkey";

import { passkeyPolicySettingKey } from "../../auth/passkey-state";
import { AppError } from "../../lib/errors";

export type PasskeySummary = {
  id: string;
  name: string;
  createdAt: string | null;
  backedUp: boolean;
  provider: string | null;
};

type PasskeyRow = {
  id: string;
  name: string | null;
  createdAt: string | null;
  backedUp: number;
  aaguid: string | null;
};

export async function listPasskeys(db: D1Database, userId: string): Promise<PasskeySummary[]> {
  const rows = await db
    .prepare(
      `SELECT id, name, createdAt, backedUp, aaguid
       FROM passkey WHERE userId = ? ORDER BY createdAt, id`
    )
    .bind(userId)
    .all<PasskeyRow>();
  return rows.results.map(toSummary);
}

export async function findPasskeyOwner(
  db: D1Database,
  credentialId: string
): Promise<string | null> {
  const row = await db
    .prepare("SELECT userId FROM passkey WHERE credentialID = ?")
    .bind(credentialId)
    .first<{ userId: string }>();
  return row?.userId ?? null;
}

export async function renamePasskey(
  db: D1Database,
  userId: string,
  passkeyId: string,
  name: string
): Promise<void> {
  const result = await db
    .prepare("UPDATE passkey SET name = ? WHERE id = ? AND userId = ?")
    .bind(name, passkeyId, userId)
    .run();
  if ((result.meta.changes ?? 0) === 0) throw passkeyNotFound();
}

/**
 * Removes one passkey. The last passkey stays while password sign-in is off or while the workspace
 * requires passkeys, so the person always keeps a way to sign in.
 */
export async function removePasskey(
  db: D1Database,
  userId: string,
  passkeyId: string
): Promise<void> {
  const result = await db
    .prepare(
      `DELETE FROM passkey
       WHERE id = ?1 AND userId = ?2
         AND (
           (SELECT COUNT(*) FROM passkey WHERE userId = ?2) > 1
           OR (
             COALESCE(
               (SELECT password_sign_in_enabled FROM user_sign_in_settings WHERE user_id = ?2),
               1
             ) = 1
             AND NOT EXISTS (
               SELECT 1 FROM app_settings WHERE key = ?3 AND value_json = 'true'
             )
           )
         )`
    )
    .bind(passkeyId, userId, passkeyPolicySettingKey)
    .run();
  if ((result.meta.changes ?? 0) > 0) return;
  const exists = await db
    .prepare("SELECT 1 AS found FROM passkey WHERE id = ? AND userId = ?")
    .bind(passkeyId, userId)
    .first<{ found: number }>();
  if (!exists) throw passkeyNotFound();
  throw new AppError(
    "LAST_PASSKEY",
    "Add another passkey or turn password sign-in on before you remove this passkey.",
    409
  );
}

export function defaultPasskeyName(aaguid: string | null | undefined): string {
  return getAuthenticatorName(aaguid) ?? "Passkey";
}

function toSummary(row: PasskeyRow): PasskeySummary {
  return {
    id: row.id,
    name: row.name?.trim() || defaultPasskeyName(row.aaguid),
    createdAt: row.createdAt,
    backedUp: row.backedUp === 1,
    provider: getAuthenticatorName(row.aaguid) ?? null
  };
}

function passkeyNotFound(): AppError {
  return new AppError("PASSKEY_NOT_FOUND", "Passkey not found.", 404);
}

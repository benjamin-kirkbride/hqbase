import { z } from "zod";

import { getSetting } from "../db/client";

export const passkeyPolicySettingKey = "require_passkeys";

export type SignInGate = {
  passwordSetupRequired: boolean;
  passkeyEnrollmentRequired: boolean;
  passkeysRequired: boolean;
};

export type SignInState = {
  passkeyCount: number;
  passwordSignInEnabled: boolean;
  passkeysRequired: boolean;
};

export async function isPasskeyPolicyEnabled(db: D1Database): Promise<boolean> {
  return (await getSetting(db, passkeyPolicySettingKey, z.boolean())) ?? false;
}

/** Reads every sign-in requirement for one person in one query. */
export async function readSignInGate(db: D1Database, userId: string): Promise<SignInGate> {
  const row = await db
    .prepare(
      `SELECT
         (SELECT status FROM user_onboarding WHERE user_id = ?1) AS onboarding_status,
         (SELECT value_json FROM app_settings WHERE key = ?2) AS policy,
         (SELECT COUNT(*) FROM passkey WHERE userId = ?1) AS passkeys`
    )
    .bind(userId, passkeyPolicySettingKey)
    .first<{ onboarding_status: string | null; policy: string | null; passkeys: number }>();
  const passkeysRequired = row?.policy === "true";
  return {
    passwordSetupRequired: row?.onboarding_status === "pending",
    passkeyEnrollmentRequired: passkeysRequired && (row?.passkeys ?? 0) === 0,
    passkeysRequired
  };
}

export async function readSignInState(db: D1Database, userId: string): Promise<SignInState> {
  const row = await db
    .prepare(
      `SELECT
         (SELECT COUNT(*) FROM passkey WHERE userId = ?1) AS passkeys,
         COALESCE(
           (SELECT password_sign_in_enabled FROM user_sign_in_settings WHERE user_id = ?1),
           1
         ) AS password_enabled,
         (SELECT value_json FROM app_settings WHERE key = ?2) AS policy`
    )
    .bind(userId, passkeyPolicySettingKey)
    .first<{ passkeys: number; password_enabled: number; policy: string | null }>();
  return {
    passkeyCount: row?.passkeys ?? 0,
    passwordSignInEnabled: (row?.password_enabled ?? 1) === 1,
    passkeysRequired: row?.policy === "true"
  };
}

export async function isPasswordSignInDisabledForEmail(
  db: D1Database,
  email: string
): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT settings.password_sign_in_enabled AS enabled
       FROM "user" person
       JOIN user_sign_in_settings settings ON settings.user_id = person.id
       WHERE lower(person.email) = lower(?)`
    )
    .bind(email)
    .first<{ enabled: number }>();
  return row?.enabled === 0;
}

export function passwordSignInStatement(
  db: D1Database,
  userId: string,
  enabled: boolean,
  timestamp: string
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO user_sign_in_settings (user_id, password_sign_in_enabled, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         password_sign_in_enabled = excluded.password_sign_in_enabled,
         updated_at = excluded.updated_at`
    )
    .bind(userId, enabled ? 1 : 0, timestamp);
}

/** Turns password sign-in off only while the person still has a passkey. */
export async function disablePasswordSignIn(db: D1Database, userId: string): Promise<boolean> {
  const result = await db
    .prepare(
      `INSERT INTO user_sign_in_settings (user_id, password_sign_in_enabled, updated_at)
       SELECT ?1, 0, ?2
       WHERE EXISTS (SELECT 1 FROM passkey WHERE userId = ?1)
       ON CONFLICT(user_id) DO UPDATE SET
         password_sign_in_enabled = 0,
         updated_at = excluded.updated_at`
    )
    .bind(userId, new Date().toISOString())
    .run();
  return (result.meta.changes ?? 0) > 0;
}

/** Turns password sign-in on only while the workspace does not require passkeys. */
export async function enablePasswordSignIn(db: D1Database, userId: string): Promise<boolean> {
  const result = await db
    .prepare(
      `INSERT INTO user_sign_in_settings (user_id, password_sign_in_enabled, updated_at)
       SELECT ?1, 1, ?2
       WHERE NOT EXISTS (
         SELECT 1 FROM app_settings WHERE key = ?3 AND value_json = 'true'
       )
       ON CONFLICT(user_id) DO UPDATE SET
         password_sign_in_enabled = 1,
         updated_at = excluded.updated_at`
    )
    .bind(userId, new Date().toISOString(), passkeyPolicySettingKey)
    .run();
  return (result.meta.changes ?? 0) > 0;
}

/**
 * Stores the workspace passkey policy. When the policy turns on, password sign-in turns off for
 * each person who already has a passkey. People without a passkey add one at their next sign-in.
 */
export async function setPasskeyPolicy(db: D1Database, enabled: boolean): Promise<void> {
  const timestamp = new Date().toISOString();
  const statements = [
    db
      .prepare(
        `INSERT INTO app_settings (key, value_json, created_at, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           value_json = excluded.value_json,
           updated_at = excluded.updated_at`
      )
      .bind(passkeyPolicySettingKey, JSON.stringify(enabled), timestamp, timestamp)
  ];
  if (enabled) {
    statements.push(
      db
        .prepare(
          `INSERT INTO user_sign_in_settings (user_id, password_sign_in_enabled, updated_at)
           SELECT DISTINCT userId, 0, ? FROM passkey WHERE true
           ON CONFLICT(user_id) DO UPDATE SET
             password_sign_in_enabled = 0,
             updated_at = excluded.updated_at`
        )
        .bind(timestamp)
    );
  }
  await db.batch(statements);
}

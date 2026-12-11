-- Passkey credentials and the password sign-in choice for each person.

-- Better Auth's passkey plugin owns this table. Column names follow the plugin schema.
CREATE TABLE passkey (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT,
  publicKey TEXT NOT NULL,
  userId TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  credentialID TEXT NOT NULL,
  counter INTEGER NOT NULL,
  deviceType TEXT NOT NULL,
  backedUp INTEGER NOT NULL,
  transports TEXT,
  createdAt TEXT,
  aaguid TEXT
);

CREATE INDEX passkey_userId_idx
ON passkey(userId);

CREATE UNIQUE INDEX passkey_credentialID_uidx
ON passkey(credentialID);

-- A missing row means that password sign-in is on.
CREATE TABLE user_sign_in_settings (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  password_sign_in_enabled INTEGER NOT NULL DEFAULT 1
    CHECK (password_sign_in_enabled IN (0, 1)),
  updated_at TEXT NOT NULL
);

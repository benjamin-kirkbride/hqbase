// A small software WebAuthn authenticator for integration tests. It makes real "none"
// attestation registrations and ES256 assertions, so the server runs its full verification.

type CborValue = number | string | Uint8Array | Map<CborValue, CborValue> | Record<string, unknown>;

const encoder = new TextEncoder();

export type SoftwarePasskey = {
  credentialId: string;
  privateKey: CryptoKey;
};

export type CeremonyOptions = {
  origin: string;
  rpId: string;
  userVerified?: boolean;
};

export async function createRegistrationResponse(
  options: { challenge: string },
  ceremony: CeremonyOptions
): Promise<{ passkey: SoftwarePasskey; response: Record<string, unknown> }> {
  const keyPair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify"
  ])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const credentialBytes = crypto.getRandomValues(new Uint8Array(32));
  const credentialId = toBase64Url(credentialBytes);
  const coseKey = new Map<CborValue, CborValue>([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, fromBase64Url(jwk.x ?? "")],
    [-3, fromBase64Url(jwk.y ?? "")]
  ]);
  const authenticatorData = concat(
    await sha256(encoder.encode(ceremony.rpId)),
    // UP, UV when requested, BE, BS, and AT.
    new Uint8Array([0x01 | (ceremony.userVerified === false ? 0 : 0x04) | 0x08 | 0x10 | 0x40]),
    new Uint8Array(4),
    new Uint8Array(16),
    new Uint8Array([0, credentialBytes.length]),
    credentialBytes,
    encodeCbor(coseKey)
  );
  const clientDataJSON = clientData("webauthn.create", options.challenge, ceremony.origin);
  const attestationObject = encodeCbor(
    new Map<CborValue, CborValue>([
      ["fmt", "none"],
      ["attStmt", new Map()],
      ["authData", authenticatorData]
    ])
  );
  return {
    passkey: { credentialId, privateKey: keyPair.privateKey },
    response: {
      id: credentialId,
      rawId: credentialId,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        attestationObject: toBase64Url(attestationObject),
        transports: ["internal"]
      }
    }
  };
}

export async function createAuthenticationResponse(
  passkey: SoftwarePasskey,
  options: { challenge: string },
  ceremony: CeremonyOptions
): Promise<Record<string, unknown>> {
  const authenticatorData = concat(
    await sha256(encoder.encode(ceremony.rpId)),
    new Uint8Array([0x01 | (ceremony.userVerified === false ? 0 : 0x04) | 0x08 | 0x10]),
    new Uint8Array(4)
  );
  const clientDataJSON = clientData("webauthn.get", options.challenge, ceremony.origin);
  const signed = concat(authenticatorData, await sha256(clientDataJSON));
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkey.privateKey, signed)
  );
  return {
    id: passkey.credentialId,
    rawId: passkey.credentialId,
    type: "public-key",
    clientExtensionResults: {},
    response: {
      clientDataJSON: toBase64Url(clientDataJSON),
      authenticatorData: toBase64Url(authenticatorData),
      signature: toBase64Url(derSignature(signature))
    }
  };
}

function clientData(type: string, challenge: string, origin: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
}

async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
    const trimmed = bytes.slice(start);
    const value = (trimmed[0] ?? 0) & 0x80 ? concat(new Uint8Array([0]), trimmed) : trimmed;
    return concat(new Uint8Array([0x02, value.length]), value);
  };
  const body = concat(integer(raw.slice(0, 32)), integer(raw.slice(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

function encodeCbor(value: CborValue): Uint8Array {
  if (typeof value === "number") {
    return value >= 0 ? header(0, value) : header(1, -1 - value);
  }
  if (typeof value === "string") {
    const bytes = encoder.encode(value);
    return concat(header(3, bytes.length), bytes);
  }
  if (value instanceof Uint8Array) return concat(header(2, value.length), value);
  const entries =
    value instanceof Map
      ? [...value.entries()]
      : (Object.entries(value) as [CborValue, CborValue][]);
  return concat(
    header(5, entries.length),
    ...entries.flatMap(([key, item]) => [encodeCbor(key), encodeCbor(item)])
  );
}

function header(major: number, length: number): Uint8Array {
  if (length < 24) return new Uint8Array([(major << 5) | length]);
  if (length < 256) return new Uint8Array([(major << 5) | 24, length]);
  return new Uint8Array([(major << 5) | 25, length >> 8, length & 0xff]);
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function toBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

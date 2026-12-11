export type Passkey = {
  id: string;
  name: string;
  createdAt: string | null;
  backedUp: boolean;
  provider: string | null;
};

export type PasskeyList = {
  passkeys: Passkey[];
  passwordSignInEnabled: boolean;
  passkeysRequired: boolean;
};

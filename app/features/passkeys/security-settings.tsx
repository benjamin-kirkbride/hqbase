import * as React from "react";
import { PiFingerprint, PiPencilSimple, PiPlus, PiTrash } from "react-icons/pi";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { SettingsSection } from "@/features/settings/settings-section";
import {
  addPasskey,
  browserSupportsWebAuthn,
  listPasskeys,
  PasskeyCancelledError,
  removePasskey,
  renamePasskey,
  setPasskeyPolicy,
  setPasswordSignIn
} from "./api";
import { useRecentSignIn } from "./reauthentication-dialog";
import { RenamePasskeyDialog } from "./rename-passkey-dialog";
import type { Passkey, PasskeyList } from "./types";

export function SecuritySettings({ canManage }: { canManage: boolean }): React.ReactElement {
  const [state, setState] = React.useState<PasskeyList | null>(null);
  const [busy, setBusy] = React.useState<string | null>(null);
  const [renaming, setRenaming] = React.useState<Passkey | null>(null);
  const [supported] = React.useState(() => browserSupportsWebAuthn());
  const recentSignIn = useRecentSignIn();

  const refresh = React.useCallback(async () => {
    setState(await listPasskeys());
  }, []);

  React.useEffect(() => {
    void refresh().catch((error: unknown) => {
      toast.error(error instanceof Error ? error.message : "Passkeys could not load.");
    });
  }, [refresh]);

  async function perform(key: string, action: () => Promise<void>, success: string) {
    setBusy(key);
    try {
      await recentSignIn.run(async () => {
        await action();
        await refresh();
        toast.success(success);
      });
    } catch (error) {
      if (!(error instanceof PasskeyCancelledError)) {
        toast.error(error instanceof Error ? error.message : "The change failed.");
      }
    } finally {
      setBusy(null);
    }
  }

  if (!state) {
    return (
      <div className="flex justify-center py-10">
        <Spinner />
      </div>
    );
  }

  const passwordLocked = state.passwordSignInEnabled
    ? state.passkeys.length === 0
    : state.passkeysRequired;
  return (
    <div className="flex flex-col gap-10">
      <SettingsSection
        description="Sign in with the screen lock of a device or a security key"
        title="Passkeys"
        action={
          <Button
            disabled={!supported || busy !== null}
            type="button"
            variant="outline"
            onClick={() => void perform("add", () => addPasskey(), "Passkey added.")}
          >
            {busy === "add" ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <PiPlus aria-hidden="true" data-icon="inline-start" />
            )}
            Add passkey
          </Button>
        }
      >
        {!supported ? (
          <p className="text-sm text-muted-foreground">This browser cannot use passkeys.</p>
        ) : null}
        <ul className="divide-y border-y text-sm">
          {state.passkeys.length === 0 ? (
            <li className="py-4 text-muted-foreground">You have no passkeys.</li>
          ) : null}
          {state.passkeys.map((passkey) => (
            <li className="flex items-center justify-between gap-4 py-3" key={passkey.id}>
              <div className="flex min-w-0 items-center gap-3">
                <PiFingerprint aria-hidden="true" className="size-5 shrink-0" />
                <div className="min-w-0">
                  <p className="truncate font-medium">{passkey.name}</p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    {passkey.createdAt
                      ? `Added ${new Date(passkey.createdAt).toLocaleDateString()}`
                      : "Added"}
                  </p>
                </div>
                {passkey.backedUp ? <Badge variant="secondary">Synced</Badge> : null}
              </div>
              <div className="flex shrink-0 gap-1">
                <Button
                  aria-label={`Rename ${passkey.name}`}
                  disabled={busy !== null}
                  size="icon"
                  type="button"
                  variant="ghost"
                  onClick={() => setRenaming(passkey)}
                >
                  <PiPencilSimple aria-hidden="true" />
                </Button>
                <Button
                  aria-label={`Remove ${passkey.name}`}
                  disabled={busy !== null}
                  size="icon"
                  type="button"
                  variant="ghost"
                  onClick={() =>
                    void perform(
                      passkey.id,
                      () => removePasskey(passkey.id),
                      `${passkey.name} was removed.`
                    )
                  }
                >
                  {busy === passkey.id ? <Spinner /> : <PiTrash aria-hidden="true" />}
                </Button>
              </div>
            </li>
          ))}
        </ul>
      </SettingsSection>

      <SettingsSection description="Sign in with your login email and password" title="Password">
        <div className="flex items-center justify-between gap-6 border-y py-4 text-sm">
          <div>
            <p className="font-medium">Password sign-in</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {state.passkeysRequired
                ? "This workspace requires passkeys, so password sign-in is off."
                : state.passkeys.length === 0
                  ? "Add a passkey before you turn password sign-in off."
                  : "Turn this off to sign in only with your passkeys. A stolen password then cannot open your account."}
            </p>
          </div>
          <Switch
            aria-label="Password sign-in"
            checked={state.passwordSignInEnabled}
            disabled={busy !== null || passwordLocked}
            onCheckedChange={(checked) =>
              void perform(
                "password",
                () => setPasswordSignIn(checked),
                checked ? "Password sign-in is on." : "Password sign-in is off."
              )
            }
          />
        </div>
      </SettingsSection>

      {canManage ? (
        <SettingsSection
          description="Rules for every person in this workspace"
          title="Workspace sign-in"
        >
          <div className="flex items-center justify-between gap-6 border-y py-4 text-sm">
            <div>
              <p className="font-medium">Require passkeys</p>
              <p className="mt-1 text-xs text-muted-foreground">
                Each person, owners included, must add a passkey at the next sign-in. Password
                sign-in then turns off for them. Reset sign-in in People if someone loses their
                passkeys.
              </p>
            </div>
            <Switch
              aria-label="Require passkeys"
              checked={state.passkeysRequired}
              disabled={busy !== null}
              onCheckedChange={(checked) =>
                void perform(
                  "policy",
                  () => setPasskeyPolicy(checked),
                  checked ? "Passkeys are required." : "Passkeys are optional."
                )
              }
            />
          </div>
        </SettingsSection>
      ) : null}

      <RenamePasskeyDialog
        passkey={renaming}
        onClose={() => setRenaming(null)}
        onRename={(passkey, name) =>
          perform(passkey.id, () => renamePasskey(passkey.id, name), "Passkey renamed.")
        }
      />
      {recentSignIn.dialog}
    </div>
  );
}

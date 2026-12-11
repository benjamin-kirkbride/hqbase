import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { signOut } from "@/features/auth/api";
import { PasswordShell } from "@/features/auth/password-shell";
import type { CurrentUser } from "@/features/auth/types";
import { ApiRequestError } from "@/lib/api-client";
import { addPasskey, browserSupportsWebAuthn, PasskeyCancelledError } from "./api";

/** Shown when the workspace requires passkeys and the person has none yet. */
export function PasskeyEnrollmentPage({
  user,
  onComplete,
  onSignedOut
}: {
  user: CurrentUser;
  onComplete: () => void;
  onSignedOut: () => void;
}): React.ReactElement {
  const [pending, setPending] = React.useState(false);
  const [signInAgain, setSignInAgain] = React.useState(false);
  const supported = React.useMemo(() => browserSupportsWebAuthn(), []);

  async function handleAdd() {
    setPending(true);
    try {
      await addPasskey();
      toast.success("Passkey added.");
      onComplete();
    } catch (error) {
      if (error instanceof ApiRequestError && error.code === "RECENT_AUTH_REQUIRED") {
        setSignInAgain(true);
      } else if (!(error instanceof PasskeyCancelledError)) {
        toast.error(error instanceof Error ? error.message : "The passkey was not added.");
      }
    } finally {
      setPending(false);
    }
  }

  async function handleSignOut() {
    await signOut();
    onSignedOut();
  }

  const description = user.passwordSetupRequired
    ? `Signed in as ${user.email}. This workspace requires a passkey. Add one to replace your temporary password.`
    : `Signed in as ${user.email}. This workspace requires a passkey. After you add one, you sign in with it and not with your password.`;

  return (
    <PasswordShell
      description={description}
      title="Add a passkey"
      footer={
        <Button onClick={() => void handleSignOut()} type="button" variant="ghost">
          Sign out
        </Button>
      }
    >
      <div className="flex flex-col gap-4 text-sm text-muted-foreground">
        <p>
          A passkey uses the screen lock of this device or a security key. A password manager can
          also keep it in sync between your devices.
        </p>
        {!supported ? (
          <p className="text-destructive" role="alert">
            This browser cannot use passkeys. Open HQBase in a current browser.
          </p>
        ) : null}
        {signInAgain ? (
          <p role="alert">For your security, sign in again before you add a passkey.</p>
        ) : null}
        {signInAgain ? (
          <Button
            className="h-11 rounded-full"
            onClick={() => void handleSignOut()}
            type="button"
            variant="liquidGlass"
          >
            Sign in again
          </Button>
        ) : (
          <Button
            className="h-11 rounded-full"
            disabled={pending || !supported}
            onClick={() => void handleAdd()}
            type="button"
            variant="liquidGlass"
          >
            {pending ? <Spinner data-icon="inline-start" /> : null}
            Add a passkey
          </Button>
        )}
      </div>
    </PasswordShell>
  );
}

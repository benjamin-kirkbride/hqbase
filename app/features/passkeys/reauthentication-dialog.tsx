import * as React from "react";
import { PiFingerprint } from "react-icons/pi";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { reauthenticate } from "@/features/settings/cloudflare-authorization-api";
import { ApiRequestError } from "@/lib/api-client";
import { browserSupportsWebAuthn, PasskeyCancelledError, reauthenticateWithPasskey } from "./api";

/** Confirms the sign-in with a passkey. Use it next to a password confirmation form. */
export function PasskeyConfirmButton({
  disabled,
  onConfirmed,
  onError
}: {
  disabled?: boolean;
  onConfirmed: () => void | Promise<void>;
  onError: (message: string) => void;
}): React.ReactElement | null {
  const [pending, setPending] = React.useState(false);
  const [supported] = React.useState(() => browserSupportsWebAuthn());
  if (!supported) return null;

  async function confirm() {
    setPending(true);
    try {
      await reauthenticateWithPasskey();
      await onConfirmed();
    } catch (error) {
      if (!(error instanceof PasskeyCancelledError)) {
        onError(error instanceof Error ? error.message : "Sign-in confirmation failed.");
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <Button
      disabled={disabled || pending}
      type="button"
      variant="outline"
      onClick={() => void confirm()}
    >
      {pending ? (
        <Spinner data-icon="inline-start" />
      ) : (
        <PiFingerprint aria-hidden="true" data-icon="inline-start" />
      )}
      Use a passkey
    </Button>
  );
}

/**
 * Runs an action that needs a recent sign-in. When the server asks for one, a dialog confirms the
 * sign-in with a passkey or the password, and then the action runs again.
 */
export function useRecentSignIn(): {
  dialog: React.ReactElement;
  run: (action: () => Promise<void>) => Promise<void>;
} {
  const [pendingAction, setPendingAction] = React.useState<(() => Promise<void>) | null>(null);

  const run = React.useCallback(async (action: () => Promise<void>) => {
    try {
      await action();
    } catch (error) {
      if (error instanceof ApiRequestError && error.code === "RECENT_AUTH_REQUIRED") {
        setPendingAction(() => action);
        return;
      }
      throw error;
    }
  }, []);

  const dialog = (
    <ReauthenticationDialog
      open={pendingAction !== null}
      onOpenChange={(open) => {
        if (!open) setPendingAction(null);
      }}
      onConfirmed={async () => {
        const action = pendingAction;
        setPendingAction(null);
        try {
          await action?.();
        } catch (error) {
          toast.error(error instanceof Error ? error.message : "The change failed.");
        }
      }}
    />
  );
  return { dialog, run };
}

function ReauthenticationDialog({
  open,
  onConfirmed,
  onOpenChange
}: {
  open: boolean;
  onConfirmed: () => Promise<void>;
  onOpenChange: (open: boolean) => void;
}): React.ReactElement {
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [pending, setPending] = React.useState(false);

  React.useEffect(() => {
    if (!open) {
      setPassword("");
      setError(null);
    }
  }, [open]);

  async function confirmPassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      await reauthenticate(password);
      await onConfirmed();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Sign-in confirmation failed.");
    } finally {
      setPending(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !pending && onOpenChange(next)}>
      <DialogContent className="w-[min(92vw,480px)]">
        <DialogHeader>
          <DialogTitle>Sign in again</DialogTitle>
          <DialogDescription>
            Confirm that it is you before you change how you sign in.
          </DialogDescription>
        </DialogHeader>
        <form className="flex flex-col gap-4" onSubmit={(event) => void confirmPassword(event)}>
          <label
            className="flex flex-col gap-2 text-xs text-muted-foreground"
            htmlFor="recent-sign-in-password"
          >
            Password
            <Input
              autoComplete="current-password"
              id="recent-sign-in-password"
              required
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          {error ? (
            <p className="text-sm text-destructive" role="alert">
              {error}
            </p>
          ) : null}
          <DialogFooter className="gap-2">
            <DialogClose asChild>
              <Button disabled={pending} type="button" variant="ghost">
                Cancel
              </Button>
            </DialogClose>
            <PasskeyConfirmButton disabled={pending} onConfirmed={onConfirmed} onError={setError} />
            <Button disabled={pending} type="submit">
              {pending ? <Spinner data-icon="inline-start" /> : null}
              Confirm password
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

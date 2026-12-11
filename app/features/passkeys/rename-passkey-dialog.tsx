import * as React from "react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import type { Passkey } from "./types";

export function RenamePasskeyDialog({
  passkey,
  onClose,
  onRename
}: {
  passkey: Passkey | null;
  onClose: () => void;
  onRename: (passkey: Passkey, name: string) => Promise<void>;
}): React.ReactElement {
  const [name, setName] = React.useState("");

  React.useEffect(() => {
    setName(passkey?.name ?? "");
  }, [passkey]);

  return (
    <Dialog open={passkey !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="w-[min(92vw,420px)]">
        <DialogHeader>
          <DialogTitle>Rename passkey</DialogTitle>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (!passkey) return;
            onClose();
            void onRename(passkey, name.trim());
          }}
        >
          <label
            className="flex flex-col gap-2 text-xs text-muted-foreground"
            htmlFor="passkey-name"
          >
            Name
            <Input
              autoFocus
              id="passkey-name"
              maxLength={64}
              required
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </label>
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="outline">
                Cancel
              </Button>
            </DialogClose>
            <Button disabled={name.trim().length === 0} type="submit">
              Save
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

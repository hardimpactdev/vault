# SSH grace period

Reviews 44 and 56 asked for Touch ID at every signature. `ssh -J`, `scp` and forwarded sessions ask
for several in a row, and each panel took the keyboard. One approval now covers a short, visible
and revocable period.

## What one approval allows

A Touch ID or master password approval for a **verified** client starts one `SSHGrace`. It names the
key, the client's validated signer, the vault's authorization generation, the key's item revision
and the agent's epoch, and it ends 60 seconds later. Follow-ups do not extend it. There is one grace
at a time; a new approval replaces it. The panel says so before you approve.

These never start grace: an unlock, listing keys, and a client whose signature Vault could not
validate. Such a client still needs an approval for each signature.

`MacSSHAgent.signInGrace` is the only way to a signature without an approval. Right before the
answer it checks that the vault may release credentials, the key is still eligible, all of the
values above still match, the clock is before the end, and the native request is still pending. A
countdown that ends, **Sign now** and a local follow-up all go through it.

## Forwarded requests

A forwarded follow-up waits 5 seconds, or until one second before its native deadline if that is
sooner. It needs at least 5 seconds of grace, so its countdown never runs past the end. A countdown
is always in sight: it does not start while a Touch ID panel is open, and a Touch ID panel for
another request waits until no countdown runs. While one runs, further forwarded requests for the
same key and client join it, also past a queued request that needs Touch ID, so one Cancel denies
them all. That can hold the queued panel back, but never beyond the end of the minute, because every
countdown ends before it. Once none runs, a forwarded request does not start one ahead of the queue.

## Ending it

End grace, Cancel, lock, sleep, screen lock, a changed or removed key, a changed authorization, the
end of the minute and stopping the agent all clear grace and deny every waiting request.

A Touch ID panel closes the popover and the flyout when it opens, and only then. Local signatures in
grace go on while a panel for another key is undecided, so they still show, and the flyout still
opens and can end that grace without a decision on the panel.

## What stays in memory

The popover and Recent SSH show hosts and key names. Both types are not `Codable`, nothing writes
them to preferences or the log, and lock clears them. The stored access history is unchanged: the
client, the operation and the outcome.

## Accepted limits

- The signer is the socket peer. For most tools that is Apple's `ssh`, so for that minute **any
  process of this user that runs `/usr/bin/ssh` can use the approved key**, not only the app named in
  the panel. The app's name is a display hint and is not part of the check. The draining icon, the
  popover for each signature and End grace are the controls.
- A tunnel that omits OpenSSH's session binding looks local (review 56), so it signs without the
  5 second wait.
- Physical Touch ID, focus with a real terminal, and App Nap need a check on a real Mac.

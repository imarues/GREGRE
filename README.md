# DualGram Manager V4 — LoginSafe

Feather build with three separate managed dylibs:

- `DualGramManager.dylib`
- `Beegram.dylib`
- `RyukGram.dylib`

## V4 behavior

### Login protection

When Instagram has no restored user session, the manager automatically enters **Login Protection**:

- Saved Beegram preference stays OFF.
- Saved RyukGram preference stays OFF.
- Beegram is activated **temporarily in the current process** because testing showed Beegram makes Instagram login stable.
- RyukGram is never activated before a valid Instagram `activeUserSession` exists.

The manager uses Beegram's `BeegramSessionUtils +activeUserSession` helper to detect a real Instagram session. It requires a stable session for multiple checks, then waits several more seconds so Instagram can persist the login.

After login is confirmed:

1. Beegram preference is forced OFF.
2. RyukGram preference is forced OFF.
3. Login Protection is marked complete.
4. Instagram closes **once**. This is intentional: runtime hooks cannot be safely undone in-place.
5. Reopen Instagram: both tweaks are truly OFF.

### RyukGram session-safe startup

RyukGram is not started during the earliest app launch anymore. If you later enable RyukGram from the three-finger panel, on the next launch the manager waits until Instagram restores an active user session, adds a short grace period, then activates RyukGram. This prevents RyukGram from interfering with account/session restoration.

### Future logout

If both tweaks are OFF and the manager no longer sees an Instagram session after a foreground grace period, it automatically returns to Login Protection so the next login again gets temporary Beegram protection.

## Panel

Touch the screen with three fingers at the same time. Changes normally apply after closing/reopening Instagram.

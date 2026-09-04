# Feather usage — V4 LoginSafe

Build with GitHub Actions. From the generated artifact, add **all three generated files** to Feather > Tweaks:

1. `DualGramManager.dylib`
2. `Beegram.dylib`
3. `RyukGram.dylib`

Use the generated managed Beegram/RyukGram files, not the original uploaded binaries.

## First login / logged-out state

Leave the panel switches OFF. The manager automatically turns Beegram on **temporarily** for login safety while keeping RyukGram blocked.

After Instagram successfully restores the account session, the app intentionally closes once after a short safety delay. Reopen it; both Beegram and RyukGram preferences will be OFF.

## After login

Open the panel with three fingers and choose what you want. Beegram may start normally at launch. RyukGram is automatically delayed until the Instagram account session has been restored, so it does not run during the fragile login/session-recovery phase.

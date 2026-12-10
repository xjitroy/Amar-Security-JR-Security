# Shizuku download button — binding instruction from Jit (6 Dec 2026, 21:32 IST)

Jit provided the official Shizuku Play Store link: https://play.google.com/store/apps/details?id=moe.shizuku.privileged.api

## Requirement

At the **very top of the app (Home screen top area, inside the connection-status card above the two priority tiles)** there is a clear, well-placed **Shizuku download button**:

- **Shizuku not installed:** button labelled "Shizuku ডাউনলোড করো" / "Download Shizuku" (language-aware). Tap → opens the Play Store listing for `moe.shizuku.privileged.api` (try `market://details?id=moe.shizuku.privileged.api` first, fall back to the https Play Store URL). One tap, straight to download.
- **Installed but not running:** button becomes "Shizuku চালু করো" — opens the Shizuku app so the user can start it (Wireless Debugging pairing guidance follows in onboarding).
- **Running but not authorized:** button becomes "অনুমতি দাও" — triggers the Shizuku permission request.
- **Authorized & connected:** button is replaced by the green connected status (no download button needed); a small "Shizuku" status chip remains.

## Rules

- The button lives at the top of Home permanently in the connection area — always visible until connected, never buried in Settings.
- Detection uses the real Shizuku state (package presence + binder ping + permission check) — no fake states.
- This is part of F014 (Shizuku onboarding/reconnect), Batch 1. The full onboarding guide (pairing steps) remains available from the same card.
- No other download prompts/ads. The Play Store is the only external link for this.

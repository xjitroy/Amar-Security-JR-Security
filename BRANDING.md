# Branding — binding instruction from Jit (6 Dec 2026, 21:03 IST)

The app carries **two names everywhere** (all regions, including Play Store):

- **Main name: "Amar Security"** — capital A, capital S ("Amar Security", exactly this casing). This is the primary name globally, not India-only.
- **Companion name: "JR Security"** — always shown together with the main name, in smaller type.

## Where both names appear

1. **Splash / first-open screen:** "Amar Security" large and prominent; "JR Security" directly below/near it, noticeably smaller. This is the default logo presentation on first open.
2. **App icon:** logo mark designed around the dual-name identity (final mark to be approved by Jit from concepts; recreate as vector/adaptive icon in the build).
3. **Home header / About / Settings:** "Amar Security" primary, "JR Security" as the smaller companion line.
4. **Play Store listing:** title carries "Amar Security" as the main name with "JR Security" present as the companion brand (e.g., "Amar Security — JR Security" style presentation within store title limits; full dual naming in listing graphics/description).
5. **Exports, reports, share text:** dual naming consistent with the above hierarchy.

## Master logo (provided by Jit, 6 Dec 2026 21:05 IST)

- File: `branding/amar-security-logo-master.png` (1254×1254, Jit's original file, re-sent 6 Dec 2026 21:31 IST). Ornate metallic teal emblem: shield with large "A", swoosh, padlock-shield, laurel leaves, ribbon banner reading **Amar Security** (large) with **JR Security** smaller beneath, star below.
- **Use this exact artwork everywhere** (Jit, 6 Dec 2026 21:06 IST: "exactly সেটাই use করো") — splash / first-open screen, app icon, About screen, Play Store feature graphic and listing artwork, exports/share cards. Do not redraw, simplify, or substitute the emblem. (A simplified icon derivative was generated earlier the same evening; Jit overrode it — do not use `amar-security-icon-simplified.webp`.)
- **No white background** (Jit, 6 Dec 2026 21:31 IST: "সাদা ব্যাকগ্রাউন্ড থাকবে না"): the original file has white baked in (RGB, no alpha). Production asset `branding/amar-security-logo-transparent.png` is the same artwork with only the white background removed (edge-connected flood fill; emblem pixels untouched). Use the transparent asset on the app's dark surfaces (splash, icon, About). Never place the emblem on a white box/background.
- App icon: the exact emblem (transparent asset) as adaptive-icon foreground on a matching deep green-black background; monochrome themed variant may use the shield silhouette only where Android requires a single-color glyph.
- Splash animation (Jit, 6 Dec 2026 21:07 IST, via screenshot instruction): the emblem's original design stays unchanged; on app open it plays **once** — light 3D tilt settling into place, a soft light-shine sweep across the emblem, and a smooth fade-in. Not a looping/permanent animation. Respects reduced-motion settings (plain fade).

## Design direction

- Premium, minimal, trustworthy — consistent with the existing design system (teal accent #087F68 light / #65D9B9 dark, quiet surfaces, no gradients/glass in UI). The metallic emblem is the brand artwork; UI surfaces stay quiet so the emblem stands out.
- "Amar Security" wordmark: strong, clean sans; "JR Security" smaller, lighter weight, same family.
- Bengali secondary language keeps the same dual naming (names stay in Latin script as brand names; surrounding UI localizes).

## Rules

- Never drop either name. Never show "JR Security" larger than "Amar Security".
- Casing is fixed: **Amar Security** (A and S capital), **JR Security** (JR capital, S capital).
- Internal code/project name may remain app-control-pro; all user-facing branding follows this file.
- Jit approves the final logo mark before it is locked into the build.

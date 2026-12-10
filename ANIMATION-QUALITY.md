# Animation & smoothness quality bar (Jit, 6 Dec 2026 21:05 IST)

Jit's instruction: the app must feel smooth, reliable and professional throughout — animations, transitions and polish are part of the product, not an afterthought. Apply in every batch that touches UI; verify in Batch 6 polish pass.

## Standards

- **Motion language:** 150–220ms transitions, Material 3 easing (emphasized decelerate for entrances), no bounce/overshoot except subtle success feedback. Consistent across screens.
- **Splash (Jit, 6 Dec 2026 21:07 IST; softened 21:38 IST):** the exact master emblem (transparent asset on dark), design unchanged, plays a one-time opening animation on app open: **gentle** 3D tilt (small angles only, ~5° rotationX / ~4° rotationY settling to flat, no big swing), a **soft, low-opacity** light-shine sweep across the emblem, and a smooth fade-in. Plays once only — never loops. Total ≤ ~1.2s, never blocks app start; reduced motion → plain fade only. Implement with Compose graphicsLayer (rotationX/rotationY + cameraDistance) and a gradient shine overlay masked to the emblem, or equivalent; keep it GPU-cheap. Jit reviewed the stronger preview and asked for tilt/shine lighter — subtlety over spectacle.
- **Navigation:** shared-axis or fade-through transitions between Home/Apps/Monitor/Security/Settings; predictive back supported; list → detail uses container-transform feel (or crossfade where transform is impractical).
- **Lists:** app rows animate in with a short stagger on first load only; skeleton loaders while scanning; no layout jump when results arrive (reserve space / crossfade).
- **State changes:** background-mode and notification toggles animate their chip/segmented control; bulk operations show a smooth determinate progress with per-app result rows appearing progressively, not all at once.
- **Feedback:** success/failure states animate once (check draw-on, gentle shake only for errors needing attention); subtle haptics on confirm/complete where appropriate.
- **Performance:** 60fps target on the Vivo T4 5G; heavy work (scan, parsing, DB) off the main thread; animations never block input; no animation on low-end/reduced-motion settings beyond opacity.
- **Accessibility:** honour system animator duration scale and reduced-motion; animations never convey state alone (text/icon always present); TalkBack focus order unaffected by motion.

## Verification

- Batch 6: record frame-time/jank check on list scroll and bulk progress (host-side where possible; device numbers NOT TESTED until Jit's phone test).
- Any screen that feels abrupt (instant pop-in, layout shift, frozen progress) is a defect to fix, not polish to skip.

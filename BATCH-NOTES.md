# Batch notes from Muse traceability review (6 Dec 2026)

Traceability sheet: `~/workspace/goals/android-permission-manager-app/hidden_files/traceability.md` (183 features verified, per-feature batch + test mapping). Apply these resolutions:

1. **Notifications module (F148–F155)** belongs to **Batch 5** (with Security & power). Core notification On/Off (F009/F010) stays in Batch 1.
2. **T21/T22 (own-app security + privacy release gates)** apply from **Batch 1** onward — the Shizuku adapter and JNI boundary must satisfy them in every batch, not only at the end.
3. **F013 (transaction undo)** vs **F164 (Time Machine undo)**: F013 = undo of the last transaction's exact changed fields (Batch 1). F164 = snapshot-based restore across time (Batch 6). Keep scopes separate; do not merge.
4. **F083 / F150 (notification channels)**: implement channel handling once in Batch 3 (special access) and reuse in Batch 5 notifications module.
5. **Performance targets** (cold start ≤2s, 60fps scroll, idle overhead) have no feature IDs — measure under T18/T25 and report numbers in PROGRESS.md from Batch 1 onward.
6. **F082 (Auto-start OEM control)** is Vivo-dependent: expect Partial/Unsupported unless a verified Vivo mechanism is proven on a fixture; label honestly, never fake.

Batch feature counts (traceability): B1=20, B2=25, B3=41, B4=24, B5=49, B6=24 (total 183).

## Later binding additions (read these files too)

- `BRANDING.md` — dual name Amar Security (large) + JR Security (smaller); Jit's exact emblem everywhere incl. icon; **no white background** (use `branding/amar-security-logo-transparent.png` on dark surfaces).
- `ANIMATION-QUALITY.md` — smooth professional animation bar; splash = exact emblem, one-time 3D tilt + shine sweep + fade-in.
- `SHIZUKU-ONBOARDING.md` — Home-top Shizuku download button (Play Store `moe.shizuku.privileged.api`), state-aware (download → start → authorize → connected). Batch 1, F014.

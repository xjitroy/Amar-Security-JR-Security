# Amar Security / JR Security — persistent implementation map
Source of truth: original App-Control-Pro-Dot-Handoff-v1.1.zip, 01-Product/feature-matrix.csv and 04-Testing/TEST-PLAN.md. ZIP SHA-256: 0ee93c4e2679af85edc85137082a46b5347d22d539fd06d6605c8cccbeca3193. Original CSV SHA-256: 5b3bfcf001188c9d156703ed2635c358996136cb45053b9f7e2f10773f2540f6. Original language/architecture preference is superseded by the owner's Rust-first directive, not the functional requirements.
 
## Queue
The owner prioritizes experience, light automation, system app control, security/privacy, network intelligence and app manager, without omitting any of the 183 requirements. Original priority stays intact. Workstream order below is the new execution plan; dependency checkpoints are readiness checks for each stream, not hard prerequisites between every pair of individual rows. Implement independent slices in parallel if an authorized coding environment supports it. Do not wait for a full device test before implementing independent code.
 
| Order | Workstream | Main deliverables | Baseline unmapped |
|---|---|---|---:|
| S0 | Experience (F170–179) | Persistent EN/BN, themes, accessible controls, responsive shell, minimal home and advanced tools, reduced motion; T20/T25 | 3 |
| S1 | Core & Time Machine (F001–016, F164–169, F180–183) | P0 OEM three-mode capability, reviewed system/updated-system eligibility, approval, real read/write/undo, mixed bulk, verified restore; T01–06/T26 | 3 |
| S2 | App information & manager (F017–025, F087–099) | Force-stop/freeze/unfreeze, temporary freeze, hibernation, review/uninstall/restore, cache/data separation, APK verify/install, component control; T10/T11 | 12 |
| S3 | Security/privacy & permissions (F059–086, F124–147) | Runtime grants and exact undo, special-access evidence, security indicators, provenance/expiry/hash for offline lists, certificate and VPN/proxy evidence, privacy retention; T09/T15/T16/T21/T22/T24 | 14 |
| S4 | Power, notification & light automation (F026–058, F148–163) | Real contextual profiles, usage/diagnostics evidence, cooldown/conflict/restore, notification channel support and explicit delivery tests; T07/T08/T17–19/T23 | 19 |
| S5 | Network (F100–123) | Real TCP/UDP IPv4/IPv6 forwarding before live endpoint intelligence; UID confidence, network policy, history, optional verified lists, explicit app/IP/domain rules, safe VPN lifecycle; T12–15 | 20 |
 
S0 and S1 start first; S2–S5 independent read-only/evidence and UI work can proceed alongside. Do not enable destructive, privileged or unattended changes until the specific adapter's capability and safety requirements pass. S5 forwarding is a prerequisite for claims of complete network intelligence, not a reason to stop unrelated modules.
 
## Source and acceptance status
Use docs/feature-map.tsv as the canonical queue. Initial baseline after successful validation #77: 112 IDs with related source and 71 with no identified source; all device acceptance UNTESTED. A partial source association is not a completed feature.
- UNMAPPED: no implementation associated in the current audit.
- RELATED_SOURCE: partial code, read-only evidence, fallback or other related implementation exists; further review required.
- IMPLEMENTED: source meets the feature specification, including real actions and explicit unsupported behavior, with exact source/test evidence.
- Acceptance UNTESTED / PARTIAL / VERIFIED / UNSUPPORTED / BLOCKED. A VERIFIED record must have test IDs, device/OS build, date, sanitized expected/actual evidence. Unsupported/blocked records must explain why and fallback; not counted as verified.
 
For each iteration: select next unmet IDs by workstream/dependencies, read original requirement and tests, inspect existing implementation, implement and test real functionality, update evidence and registry, advance to independent ready work. Consolidate changes into one validation batch. A failed CI is a blocker for merging further changes in the same area, not a reason to abandon unrelated work. Do not create placeholder actions or fake results. Keep protected app dependencies, current-user scope, signature and UID identity, explicit approval and exact undo/readback. Never clear fixed flags or bypass Android security.
 
## Release gate
CI must validate the registry and Rust/Android source. Build success does not certify functionality. For final distribution, run scripts/check-feature-map.py --release, record all 26 original acceptance tests and all 183 feature dispositions. T25 includes signed APK/install verification, so perform it on an explicitly owner-approved release candidate after all functionality and pre-build gates are ready; it cannot pass before that candidate exists. No candidate may be advertised as final before T25 and the strict release gate pass. The strict owner requirement is verified functionality for all active original requirements. Owner explicitly excluded F082 direct OEM Auto-start and F123 always-on/lockdown on 2026-12-07 (docs/OWNER-SCOPE.md). All 183 original rows remain preserved; `--release` evaluates 181 active requirements and all 26 acceptance tests; `--release --original-scope` retains the original 183-feature audit. No other unsupported or blocked item is excused without explicit scope resolution. Only after implementation and pre-build acceptance readiness and explicit Bengali approval may the release candidate be built. Deliver full source, hash, evidence, changelog, license notices. No incomplete final APK. Device availability is a real blocker, not a simulated test.

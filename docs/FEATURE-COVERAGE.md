# Historical preliminary audit (superseded)

Use [feature-map.tsv](feature-map.tsv) and [EXECUTION-MAP.md](EXECUTION-MAP.md) for the current per-ID queue and counts. The historical 101/82 counts below describe the earlier baseline only.

# Preliminary source-coverage ledger

Baseline: App-Control-Pro-Dot-Handoff-v1.1.zip, original feature-matrix.csv, F001–F183 (183 requirements). Source baseline b0889fb55ded48466a0d169bd31531bf2504fa87. This is a conservative engineering mapping, not the original requirements document or a completed acceptance audit.

- 101 IDs have at least one identifiable source path for a related sub-feature, fallback, protection rule or read-only evidence; this does NOT mean complete implementation of those IDs.
- 82 IDs have no identified source mapping in this preliminary audit and require explicit review/implementation.
- 0 IDs have documented device-level acceptance certification in this repository. All 183 still need acceptance review; no final release claim.

| Area | Source evidence | IDs with related source |
|---|---|---|
| Inventory, search and selection | Inventory.kt, MainActivity.kt | F001, F002, F003, F004, F005 |
| Background / notification controls, exclusions and fallback | BackgroundProbe.kt, BackgroundChangeStore.kt, BulkBackgroundPanel.kt, NotificationReviewPanel.kt, ShizukuSetup.kt, CapabilityPanel.kt, policy.rs | F006, F007, F008, F009, F010, F011, F012, F013, F014, F015, F016 |
| App information | Inventory.kt, AppInspection.kt, UsageEvidence.kt, MainActivity.kt | F017, F018, F019, F020, F021, F022, F023, F024, F025 |
| Power profiles and protection | profiles.rs, ProtectionEvidence.kt, MainActivity.kt, ActivityHistoryPanel.kt | F026, F027, F028, F029, F040, F041 |
| Monitoring evidence | DeviceDiagnostics.kt, ActivityHistoryPanel.kt, MainActivity.kt | F044, F047, F052, F053, F054, F055 |
| Permission and special-access evidence (read-only or settings fallback) | PermissionAuditPanel.kt, Inventory.kt, BackgroundProbe.kt | F059, F060, F061, F062, F063, F064, F065, F066, F067, F068, F069, F070, F071, F072, F073, F074, F075, F077, F078, F079, F080, F081, F084, F085, F086 |
| APK archive export | ApkExport.kt, ApkExportPanel.kt | F097 |
| Historical traffic and single-app discard VPN | AppNetworkPanel.kt, network.rs, LocalFirewall.kt, FirewallPanel.kt | F103, F106, F116, F120 |
| Static security evidence | audit.rs, PermissionAuditPanel.kt, AppInspection.kt, Inventory.kt, DeviceDiagnostics.kt, CapabilityPanel.kt | F124, F127, F128, F129, F130, F131, F132, F133, F137, F138 |
| Snapshots, findings and notification counts | SnapshotStore.kt, SnapshotPanel.kt, snapshots.rs, NotificationEvidence.kt, profiles.rs, ProtectionEvidence.kt | F143, F144, F147, F148, F151, F154, F155 |
| Reversible control and recovery | BackgroundChangeStore.kt, BackgroundProbe.kt, RecoveryCenter.kt, SnapshotPanel.kt | F160, F162, F163, F164, F165, F166, F168, F169 |
| App experience and documentation | MainActivity.kt, BrandMotion.kt, ActivityHistoryPanel.kt, docs/STATUS.md | F170, F172, F175, F176, F177, F178, F179 |
| System-app protection and exclusion evidence only | ProtectionEvidence.kt, classification.rs, MainActivity.kt | F181, F183 |

## IDs without source mapping in this preliminary audit

F030, F031, F032, F033, F034, F035, F036, F037, F038, F039, F042, F043, F045, F046, F048, F049, F050, F051, F056, F057, F058, F076, F082, F083, F087, F088, F089, F090, F091, F092, F093, F094, F095, F096, F098, F099, F100, F101, F102, F104, F105, F107, F108, F109, F110, F111, F112, F113, F114, F115, F117, F118, F119, F121, F122, F123, F125, F126, F134, F135, F136, F139, F140, F141, F142, F145, F146, F149, F150, F152, F153, F156, F157, F158, F159, F161, F167, F171, F173, F174, F180, F182.

## Release blockers

Related source is insufficient for OEM Always Allow/Smart Control/Restricted parity, direct app-level notification on/off with exact undo, full system-app dependency qualification and approved inclusion, automation, general forwarding firewall, exact backup restore, full translations, and real device verification. Use the original matrix's acceptance criteria and test IDs, not this mapping alone. Do not treat build success as functionality certification. Do not assemble a final APK while requirements remain unresolved or without owner approval.

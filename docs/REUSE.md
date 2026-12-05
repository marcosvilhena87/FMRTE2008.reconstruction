# Reuse inventory — 2026-12-05

| Source | Observation | Disposition |
|---|---|---|
| FMRTE2008 @ cac57cad924126c40d4a7afdcc79fb1e4ffe22de | 23 files: executable, config, two language XMLs, 19 images | Reference only; SHA-256 recorded in R00.4, independent cross-check and rights pending |
| FMRTE2008.decompilation @ da024bc2d1e3a540619329f4f9b648bddbc1dec2 | README only on main; OR00.7, DC00.2-P documented | Governance reference; gates remain pending |
| FMRTE2008.reverse_engineering | API reports empty | Prior implementation not recovered |
| FMRTE.2008 | API reports empty | Prior WPF implementation not recovered |
| FM2008.mapping | API returns 404 | Availability unknown; no approved maps |

No code, binaries or assets imported. Historical IL catalog, WPF code, fixtures and tests require recovery, provenance, rights and validation before reuse. Git blob SHA for FMRTE.exe: 2b156045198cc43e6314301a3799ef6d15756a7d (not a raw-file SHA-256). Size: 649728 bytes. Non-default branches and PR artifacts have not been exhaustively audited.

## R00.5 — recovery audit (2026-12-05)
Recovered by reference: [preparatory branch](https://github.com/marcosvilhena87/FMRTE2008.decompilation/tree/d10bc9af522b0e3a87a3eabd18ea2ae79f0664c1), 61 files, open draft PR #2. See [file inventory](../evidence/R00.5/recovery.json).

| Package | Files | Disposition |
|---|---:|---|
| DC00.2-P | 23 | Candidate: schemas, validators, synthetic fixtures; review before reuse |
| DC00.2-P-C | 10 | Candidate: harness, synthetic fixtures; review before reuse |
| DC00.2-P-C2 | 9 | Candidate: structural IL and evidence libraries; limited synthetic scope |
| DC00.2-P-C3.1 | 6 | Candidate: synthetic runner; historical results only |
| DC00.2-P-C3.1-R1 | 12 | Candidate: revised synthetic tests; historical results only |
| Root README | 1 | Reference only |

Historical reports: 34 controls and 9 revision tests; not rerun. 4 structural, 7 signed-gate and 29 external cases outside C3.1-R1. No original target code, WPF implementation, real player maps or previous reverse-engineering catalog recovered. Tags inaccessible; local backups not searched. No code imported, no gates overridden, no PR merged. The earlier preliminary inventory is superseded where it reported decompilation artifacts as not recovered.

# blind-01, fixed build — separate freeze, **not blind**

Posted on the invitation in ogasurfproject-jpg/horizon-shield#60 (2026-11-26): "If you post a fixed build as its own freeze, we will run it against the same inputs and report it as a separate result, not blind."

## What this is

The same 48 held-out inputs, settled again with one change to the implementation: `body_digest()` now excludes internal keys, not only the anchor.

```diff
-    body = {k: v for k, v in record.items() if k != "anchor"}
+    body = {k: v for k, v in record.items() if k != "anchor" and not k.startswith("_")}
```

Without it, `_sha` was already inside the record when the body digest was taken, so the `revocation_sha256` carried by a delivery ack could never match and the revocation was never applied — the cause of b27 and b45, confirmed in #60 on 2026-11-26.

## Why this is not blind

The answers for blind-01 were opened on 2026-11-21. **The one-line fix was diagnosed from the code path, not from those answers** (`body_digest()` at L367-369, the two record-building sites at L1392-1393 / L1414-1415, the ack match at L1061-1062), but the re-run below was made when the expected outputs were already public. Treat it as a corrected build, not as a blind result. The original blind-01 result stands as reported: 48/48 against `SHA256SUMS.out`, 45/48 on the eight core fields.

## Provenance

| item | value |
|---|---|
| inputs | `workers/hs-ledger/nenrin/musubi-v0/settle-core-blind-01/inputs/` at ogasurfproject-jpg/horizon-shield `f23867e0` |
| input integrity | `sha256sum -c SHA256SUMS` → **178/178 OK** |
| implementation | `settle-core-v0/settle_core_v0.py` in the commit that adds this file |
| public-vector regression | `--check` on the 128 vectors at the same upstream commit → **128/128 agree on the eight core fields** |
| runtime | Python 3.11.15, stdlib + `cryptography` (Ed25519); 48 inputs in 14.6 s |
| freeze digest | `dd85147b376a70ff2a91b88324562b7381d7c93133df16d3ae4b7791ba32b5d2` |
| files | `out/b01.json` … `out/b48.json`, 48 of 48 present |

Reproduce the digest:

```bash
python3 blind_compare.py freeze --outputs out      # from the blind-01 folder
```

## What changed against the published blind-01 `out/`

Exactly two files: `b27.json` and `b45.json`. All 46 others are byte-identical to `../blind-01/out/`.

## Result

**47 of 48 inputs agree on the eight core fields.** b27 and b45 now give the committed answer with no differing field.

**b48 still differs**, and it is not the same defect:

| field | expected | this build |
|---|---|---|
| `underspecified_reasons` | `["contract_not_verified", "parent_narrowing_failed"]` | `["parent_narrowing_failed"]` |
| `dispositions` | `{}` | one execution accepted |
| `event_set` | `[]` | the same execution listed |

Per §4.3, "whether the settlement is `contract_not_verified` is decided by 4.1 on the contract on its own" — the parent supplies only `parent_narrowing_failed`. So this build accepts a contract that the reference's door §4.1 refuses, and then settles events the reference never reaches. The gap is in §4.1, not in §4.3, and I have not found which check it is. I am deliberately not tuning the implementation against the published answer to close it; when I find the rule in the text I will publish another freeze the same way.

## Files

```
out/bNN.json          48 core-field outputs
SHA256SUMS.out        sha256 of each output, sorted
FREEZE.md             this file
```

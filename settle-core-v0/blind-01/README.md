# settle core v0 — blind-01 `out/` (published)

This directory holds the 48 output files my implementation produced for the
`settle-core-blind-01` held-out set, published **unmodified** after the answers were opened.
They are the files the comparison should run on.

| Item | Value |
| --- | --- |
| inputs | `workers/hs-ledger/nenrin/musubi-v0/settle-core-blind-01/` at `f23867e0` (ogasurfproject-jpg/horizon-shield) |
| answer opening | same folder, `opening/` at `f5491907` (2026-11-21T07:45:36Z) |
| implementation | this repository at `11f0a422bd66743c3133399e852868456f5e8612` |
| freeze posted | 2026-11-15 00:10 UTC, digest `1d2544e4a849343928011700bef197be68267894bd7c15e27ab1970566f85270` |
| runtime | Python 3.11.15 (stdlib + `cryptography` 46.0.7), 48/48 files, 0 errors |
| publication | these bytes were copied from the frozen working copy; no file was edited, regenerated or re-run for this commit |

`out/` was **not** touched between the freeze (11-15) and this publication: every file's mtime
predates 2026-11-15, and recomputing the freeze digest on the published copy reproduces
`1d2544e4…5270` with `files: 48 of 48 present`.

## Recompute

```bash
python3 blind_compare.py freeze --outputs out
# files: 48 of 48 present
# freeze digest 1d2544e4a849343928011700bef197be68267894bd7c15e27ab1970566f85270
```

Then, against the opened answers:

```bash
python3 blind_commit.py open --public . --expected opening/expected \
  --salts opening/SALTS.json --generator opening/blind_gen.py --seed-file opening/blind_seed.txt
python3 blind_compare.py compare --outputs out --expected opening/expected
```

## Result at the opening

**45 of 48 vectors agree** on the eight core fields. The three disagreements, stated the way
the text and the evidence support them:

| vector | reading |
| --- | --- |
| `b27`, `b45` | my implementation computes the revocation body digest over a map that includes an internal key the text does not put in that digest. The maintainer's stated cause; **I have not re-read my own code to confirm it** — treating it as my defect pending that check. |
| `b48` | the text does not read `parent_contract` in §4.1; the committed answer and both implementations agree with each other against the text. The answer for `b48` is wrong. |

Per-entry files are unedited implementation output. `SHA256SUMS.out` lists them in sorted order.

## What is not claimed here

- This is a single non-author run of a pinned text, not a conformance claim about settle core v0.
- `b27`/`b45` are recorded as suspected implementation defects; no fix is proposed in this
  publication, because a fix would change these bytes and require a separate freeze.
- `opening.sh` in the published blind set looked for `expected/` and `salts.json` at the folder
  root and reported `NOT OPENED` after the answers were in fact published under `opening/`.
  Reported as an observation, not patched here.

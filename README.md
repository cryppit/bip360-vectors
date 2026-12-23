# bip360-vectors

Extra test vectors for [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (Pay to Merkle Root,
P2MR), and two independent checkers that run them.

## The short version

BIP-360 proposes a new Bitcoin output type, P2MR (addresses starting `bc1z`), as a first step towards post-quantum
Bitcoin. A P2MR output commits to a tree of spending scripts (a "script tree"), the same way Taproot does, but without
Taproot's key-path spend. Wallets and libraries that implement it must compute the same tree hashes, address and
control blocks as everyone else, or funds go to an address nobody can spend from.

Test vectors are fixed examples with their correct outputs. They are how two implementations prove they agree. So we
asked: **if an implementation gets a rule wrong, do the BIP's vectors notice?**

We wrote two P2MR checkers from the BIP text alone, confirmed they agree with every published vector, and then broke
one rule at a time on purpose. Three broken rules still passed every published vector:

| Broken rule | Why it matters | Covered by |
|---|---|---|
| A leaf in the **left** half of a deeper tree gets its Merkle path written top-down instead of bottom-up | Every published multi-level tree has the shape `[0,[1,2]]`, so a wrong path for a left-side leaf is never exercised. The address is still right, but the control block the implementation builds for that leaf is wrong, so its spends through that leaf are rejected. No coins are lost: a correct implementation can still spend them. BIP-341's own Taproot vectors have the same gap | **This repository only** (no open pull request covers it) |
| Leaf scripts of **253 bytes or more** get a one-byte length prefix | The longest published leaf script is 69 bytes. At 253 the length prefix becomes 3 bytes. Every post-quantum key script is far past this (an ML-DSA-44 public key alone is 1,312 bytes) | bitcoin/bips **pull request 2415** (open, by bruce-104) adds a 252/253-byte vector. Both our checkers reproduce it exactly. Our ML-DSA-sized vectors add large scripts deep in a tree, and the Delving 3338 vectors below add the sizes a real backup wallet produces (374, 308 and 470 bytes) |
| An **odd leaf version** is accepted | BIP-341 leaf versions are even; nothing checks the rejection | bitcoin/bips **pull request 2394** (open) adds it to the reference implementation's own tests. Our vector puts it in the shared JSON, so every implementation can run it |

`vectors/p2mr_construction_extra.json` has 10 vectors in exactly the format of the BIP's `p2mr_construction.json`, so a
tool that reads one reads both:

| Vector | What it checks |
|---|---|
| `p2mr_left_deep_three_leaf` | Tree `[[0,1],2]`: leaves 0 and 1 have two-step Merkle paths that start at the bottom |
| `p2mr_balanced_four_leaf` | Tree `[[0,1],[2,3]]`: every leaf at depth 2, on both sides |
| `p2mr_mixed_six_leaf` | Tree `[[0,[1,2]],[[3,4],5]]`: depths 2 and 3 on both sides |
| `p2mr_leaf_script_mldsa44_key_size` | A 1,316-byte leaf script (a 1,312-byte push, the size of an ML-DSA-44 public key, then `OP_CHECKSIG`); length prefix `fd 24 05` |
| `p2mr_leaf_script_mldsa65_key_size` | A 1,956-byte leaf script (a 1,952-byte push, ML-DSA-65 size) at depth 2 in a left subtree; length prefix `fd a4 07` |
| `p2mr_3338_wallet_2of3` | A Delving 3338 backup wallet, 2 of 3: an everyday leaf of three P-521 keys (209 bytes, version 0xc4) and a backup leaf of a 16-byte salt and three SHRINCS keys (173 bytes, version 0xc6) |
| `p2mr_3338_hybrid_backup_3of3` | 3 of 3 with a SHRINCS + P-521 hybrid backup: the backup leaf is 374 bytes, length prefix `fd 76 01`. An ordinary policy past the 253-byte boundary |
| `p2mr_3338_three_part_hybrid_left_subtree` | 2 of 3 with secp256k1 parts, both leaves in a left subtree: 308 and 470 bytes, length prefixes `fd 34 01` and `fd d6 01` |
| `p2mr_3338_backup_at_depth_8` | The 374-byte backup leaf at depth 8 of a left-deep tree: a 257-byte control block (1 + 32 x 8), so a witness carrying it needs a 3-byte length prefix |
| `p2mr_odd_leaf_version_error` | Leaf version 0xc1 must be rejected |

The large scripts are byte strings of the right size, not real keys: construction only depends on the bytes and their
length. The ML-DSA-sized pushes (1,312 and 1,952 bytes) are larger than the 520 bytes a script item may be today, so
those two vectors test the commitment hashing, not whether such a leaf could be spent.

The `p2mr_3338_*` leaves follow the design in the Delving thread "Design for a Bitcoin cryptography upgrade" (topic
3338), whose output form is P2MR, laid out as anthropics/crypto-notes note 000011 (`scripts/backup/wallet.py`, MIT or
CC0) encodes it: typed keys (P-521 66 bytes, SHRINCS 48, secp256k1 32, after a key-type byte), pushes of 76 bytes or
more with OP_PUSHDATA1, k of n as CHECKSIG / CHECKSIGADD / OP_k / NUMEQUAL, and a backup leaf that starts with a
16-byte salt and OP_DROP. The proposal leaves leaf versions and key-type bytes open, so 0xc4, 0xc6 and the key-type
bytes are placeholders (that note's 0x01 and 0x02; 0x03-0x05 for the hybrids are ours). No code was copied.

## What breaks, and which file notices

`./mutate.sh` breaks `check.ts` one rule at a time and runs each vector file against it. Each cell is how many of that
file's vectors fail; 0 means the file did not notice the broken rule.

| Rule broken on purpose | BIP construction (10) | BIP PQC construction (7) | Pull request 2415 (10) | This repo (10) |
|---|---|---|---|---|
| Branch hashes not sorted | 6 | 4 | 6 | 8 |
| Control-byte parity bit not set | 8 | 6 | 8 | 9 |
| Wrong TapBranch tag | 7 | 5 | 7 | 9 |
| No length prefix in the leaf hash | 8 | 6 | 8 | 9 |
| bech32 instead of bech32m | 8 | 6 | 8 | 9 |
| Witness version 1 instead of 2 | 8 | 6 | 8 | 9 |
| **Left-subtree path written top-down** | **0** | **0** | **0** | **6** |
| **Length prefix always one byte** | **0** | **0** | 1 | 5 |
| **Odd leaf version accepted** | **0** | **0** | **0** | 1 |

## Reproduce

Needs Node 22.18 or later (it runs TypeScript directly), Python 3, curl and git. There are no packages to install.

```sh
./fetch-upstream.sh       # BIP-360 and BIP-341 vector files from bitcoin/bips 0920e60 (18 Dec 2026), plus the
                          # construction file from pull request 2415's head commit; each checked by its git blob hash
node check.ts                                         # 10 passed (BIP construction vectors)
node check.ts upstream/p2mr_pqc_construction.json     # 7 passed
node check.ts upstream/p2mr_construction_pr2415.json  # 10 passed (pull request 2415, including its 252/253-byte vector)
node check.ts vectors/p2mr_construction_extra.json    # 10 passed (this repository)
node spend-trees.ts       # the 12 spent leaves of p2mr_spending.json (leaf hash, root, control block), incl. depth 128
node bip341-cross.ts      # the 6 script trees of BIP-341's Taproot wallet vectors (leaf hashes, root, Merkle paths)
python3 -I cross.py upstream/p2mr_construction.json upstream/p2mr_pqc_construction.json \
  upstream/p2mr_construction_pr2415.json vectors/p2mr_construction_extra.json   # 37 agree, 0 differ
./mutate.sh               # the table above
node gen-vectors.ts       # rewrites vectors/p2mr_construction_extra.json byte for byte
```

## How independent is this?

- `check.ts` (TypeScript) and `cross.py` (Python) were written from the BIP-360 and BIP-341 text. The BIP's reference
  implementation (`ref-impl/python/p2mr.py`) was not read.
- They build the tree differently: `check.ts` recurses and appends each sibling on the way up; `cross.py` flattens the
  tree to routes from the root, hashes level by level, builds each path top-down and then reverses it. Each has its own
  bech32m.
- Both are by the same author, so they are not fully independent of each other. The extra vectors have not been run
  through the reference implementation or Bitcoin Core's test framework yet. That cross-check is the most useful next
  step, and is welcome from anyone.
- Construction only. The extra vectors don't cover spending. `spend-trees.ts` checks the construction side (leaf hash,
  Merkle root, control block) of the published spending vectors, not their signatures.

## Licence

MIT. The upstream vector files are fetched from bitcoin/bips and the pull request, not copied into this repository.

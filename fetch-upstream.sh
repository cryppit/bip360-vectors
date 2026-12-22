#!/bin/sh
# Fetch the BIP-360 and BIP-341 test vectors from bitcoin/bips at a pinned commit and check each file's git blob hash,
# so every comparison runs against exactly these files. Read-only; needs curl and git.
set -eu
cd "$(dirname "$0")"
mkdir -p upstream
C=0920e60638546bbb982dd5f2b7ad21a9f4617ea6   # bitcoin/bips master, 2026-12-18
D=bip-0360/ref-impl/common/tests/data
get() { # path, local name, expected git blob hash[, repo@commit]
  src="${4:-bitcoin/bips/$C}"
  curl -fsSL -o "upstream/$2" "https://raw.githubusercontent.com/$src/$1"
  got=$(git hash-object "upstream/$2")
  [ "$got" = "$3" ] || { echo "upstream/$2: blob $got, expected $3" >&2; exit 1; }
  echo "ok upstream/$2"
}
get $D/p2mr_construction.json      p2mr_construction.json          3861d025b6dcae926f84a7b49584ec41cbe45794
get $D/p2mr_pqc_construction.json  p2mr_pqc_construction.json      06f626f6c15fe071830d74df609248efe8288850
get $D/p2mr_spending.json          p2mr_spending.json              77330a1c33e163eb81d6321660c29fd069db3720
get bip-0341/wallet-test-vectors.json bip341-wallet-test-vectors.json 11261b00ba24afb90b62109505d9ca5ddd773b3b
# The same construction file as proposed in bitcoin/bips pull request 2415 (bruce-104, open on 22 Dec 2026): it adds a
# 252/253-byte CompactSize vector. Fetched from the pull request's head commit, for the cross-check in the README.
get $D/p2mr_construction.json p2mr_construction_pr2415.json 9c19497368b0f00171c85c60dd740da7a8275ebe bruce-104/bips/3da995a84b62219cc1a521294297a81cdd81aedb

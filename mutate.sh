#!/bin/sh
# Break check.ts one rule at a time and count how many vectors of each file catch it. A file that still passes every
# vector with a rule broken does not test that rule. Needs ./fetch-upstream.sh first. Writes only to a temp directory.
set -u
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
run() { # sed expression, label
  sed "$1" check.ts > "$T/m.ts"
  [ "$(cmp -s check.ts "$T/m.ts"; echo $?)" = 1 ] || { echo "MUTATION DID NOT APPLY: $2" >&2; exit 1; }
  printf '%-34s' "$2"
  for f in upstream/p2mr_construction.json upstream/p2mr_pqc_construction.json upstream/p2mr_construction_pr2415.json vectors/p2mr_construction_extra.json; do
    printf ' | %-28s %s' "$(basename "$f" .json)" "$(node "$T/m.ts" "$PWD/$f" | tail -1)"
  done
  echo
}
run 's/lt(l.hash, r.hash) ? cat(l.hash, r.hash) : cat(r.hash, l.hash)/cat(l.hash, r.hash)/' 'no lexicographic branch sort'
run 's/x.version | 1/x.version/'                                                         'control byte parity bit not set'
run "s/'TapBranch'/'TapBranchX'/"                                                        'wrong TapBranch tag'
run 's/compactSize(s.length), s/s/'                                                      'no compact size in leaf hash'
run 's/version === 0 ? 1 : 0x2bc830a3/1/'                                                'bech32 instead of bech32m'
run "s/segwitAddress('bc', 2,/segwitAddress('bc', 1,/"                                   'witness version 1'
run 's/path: \[...x.path, r.hash\]/path: [r.hash, ...x.path]/'                           'left-subtree path top-down'
run 's/if (n < 0xfd) return Uint8Array.of(n);/return Uint8Array.of(n \& 0xff);/'         'compact size always one byte'
run "s/if (t.leafVersion \& 1) throw new Error('leaf version must be even');//"          'odd leaf version accepted'

// BIP-341 wallet-test-vectors use the same TapLeaf/TapBranch tree hashing as P2MR. Compare our builder's leaf hashes,
// merkle roots and Merkle paths (control block minus the 33-byte Taproot prefix) with BIP-341's expected values.
import { readFileSync } from 'node:fs';
const mod = process.argv[2] ?? './check.ts';
process.argv[2] = new URL('./upstream/p2mr_construction.json', import.meta.url).pathname;
const ex = process.exit; (process as any).exit = () => {}; const log = console.log; console.log = () => {};
const { p2mr } = await import(mod);
console.log = log; (process as any).exit = ex;
const V = JSON.parse(readFileSync(new URL('./upstream/bip341-wallet-test-vectors.json', import.meta.url), 'utf8'));
const shape = (t: any): string => (Array.isArray(t) ? `[${shape(t[0])},${shape(t[1])}]` : String(t.id));
let ok = 0, bad = 0;
for (const v of V.scriptPubKey) {
  const t = v.given.scriptTree; if (!t) continue;
  const out = p2mr(t);
  const probs = [];
  if (JSON.stringify(out.leafHashes) !== JSON.stringify(v.intermediary.leafHashes)) probs.push('leafHashes');
  if (out.merkleRoot !== v.intermediary.merkleRoot) probs.push('merkleRoot');
  (v.expected.scriptPathControlBlocks ?? []).forEach((cb: string, i: number) => {
    if (out.scriptPathControlBlocks[i].slice(2) !== cb.slice(66)) probs.push(`path ${i}`);
  });
  if (probs.length) { bad++; log(`FAIL ${shape(t)}: ${probs.join(',')}`); } else { ok++; log(`ok   ${shape(t)}`); }
}
log(`${ok} BIP-341 trees agree, ${bad} differ`);

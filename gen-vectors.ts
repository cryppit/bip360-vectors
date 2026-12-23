// Extra P2MR construction vectors for the cases the BIP's vectors do not exercise (NOTES.md). Same schema as
// p2mr_construction.json. Deterministic: leaf keys are sha256("p2mr_extra/key/<n>").
import { writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(b).digest());
process.argv[2] = new URL('./upstream/p2mr_construction.json', import.meta.url).pathname;
const ex = process.exit; (process as any).exit = () => {}; const log = console.log; console.log = () => {};
const { p2mr } = await import('./check.ts');
console.log = log; (process as any).exit = ex;
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const key = (n: number) => hex(sha256(new TextEncoder().encode(`p2mr_extra/key/${n}`)));
const checksig = (n: number) => ({ id: n, script: `20${key(n)}ac`, leafVersion: 192 });
/** A script of exactly `len` bytes: one data push filled with key bytes, then OP_CHECKSIG (or OP_DROP OP_1 for padding). */
function sized(id: number, len: number) {
  // push header: 1 byte (<=75), 2 bytes (PUSHDATA1, <=255), 3 bytes (PUSHDATA2)
  const body = len - 1; // last byte OP_CHECKSIG
  const hdr = body - 1 <= 75 ? 1 : body - 2 <= 255 ? 2 : 3;
  const n = body - hdr;
  const data = Buffer.alloc(n);
  for (let i = 0; i < n; i += 32) Buffer.from(sha256(new TextEncoder().encode(`p2mr_extra/blob/${id}/${i}`))).copy(data, i);
  const h = hdr === 1 ? n.toString(16).padStart(2, '0') : hdr === 2 ? `4c${n.toString(16).padStart(2, '0')}` : `4d${(n & 0xff).toString(16).padStart(2, '0')}${(n >> 8).toString(16).padStart(2, '0')}`;
  const script = `${h}${data.toString('hex')}ac`;
  if (script.length / 2 !== len) throw new Error(`sized ${len} gave ${script.length / 2}`);
  return { id, script, leafVersion: 192 };
}
// Leaves shaped like the Delving 3338 design ("Design for a Bitcoin cryptography upgrade"), whose output form is P2MR,
// as anthropics/crypto-notes note 000011 encodes it (scripts/backup/wallet.py, MIT or CC0; layout only, no code copied):
// a typed key is a key-type byte then the key parts (P-521 66 bytes, SHRINCS 48, secp256k1 32), pushed with a one-byte
// length below 76 bytes and OP_PUSHDATA1 above; k of n is CHECKSIG, CHECKSIGADD..., OP_k, NUMEQUAL; a backup (PQC) leaf
// starts with a 16-byte salt and OP_DROP. Leaf versions 0xc4 (ECC) and 0xc6 (PQC) and every key-type byte are that
// note's placeholders (it names 0x01 P-521 and 0x02 SHRINCS; 0x03-0x05 for the hybrids are ours): the proposal leaves
// them open. Keys and salts are placeholder bytes of the right size: construction depends only on bytes and lengths.
const ECC = 0xc4, PQC = 0xc6;
const blob = (tag: string, n: number) => {
  const d = Buffer.alloc(n);
  for (let i = 0; i < n; i += 32) Buffer.from(sha256(new TextEncoder().encode(`p2mr_extra/3338/${tag}/${i}`))).copy(d, i);
  return d;
};
const push = (d: Buffer) => Buffer.concat([d.length < 76 ? Buffer.of(d.length) : Buffer.of(0x4c, d.length), d]);
const KEY_TYPES: Record<string, [number, number[]]> = {
  'P-521': [0x01, [66]], SHRINCS: [0x02, [48]], 'P-521 + secp256k1': [0x03, [66, 32]],
  'SHRINCS + P-521': [0x04, [48, 66]], 'SHRINCS + P-521 + secp256k1': [0x05, [48, 66, 32]],
};
function multisig(tag: string, type: string, k: number, n: number): Buffer {
  const [byte, parts] = KEY_TYPES[type];
  const keys = Array.from({ length: n }, (_, j) => Buffer.concat([Buffer.of(byte), ...parts.map((len, p) => blob(`${tag}/key${j}/part${p}`, len))]));
  const body = Buffer.concat([push(keys[0]), Buffer.of(0xac), ...keys.slice(1).flatMap((x) => [push(x), Buffer.of(0xba)])]);
  return n === 1 ? body : Buffer.concat([body, Buffer.of(0x50 + k, 0x9c)]);
}
/** An everyday (ECC) leaf, or a backup (PQC) leaf with its salt, of a stated byte length (checked). */
function leaf3338(id: number, kind: 'ecc' | 'backup', type: string, k: number, n: number, expectLen: number) {
  const ms = multisig(`${id}`, type, k, n);
  const script = kind === 'ecc' ? ms : Buffer.concat([push(blob(`${id}/salt`, 16)), Buffer.of(0x75), ms]);
  if (script.length !== expectLen) throw new Error(`leaf ${id}: ${script.length} bytes, expected ${expectLen}`);
  return { id, script: script.toString('hex'), leafVersion: kind === 'ecc' ? ECC : PQC };
}
const cs = (n: number) => compact(n);
function compact(n: number) { return n < 0xfd ? n.toString(16).padStart(2, '0') : `fd ${(n & 0xff).toString(16).padStart(2, '0')} ${(n >> 8).toString(16).padStart(2, '0')}`; }

const cases: Array<{ id: string; objective: string; tree: any }> = [
  { id: 'p2mr_left_deep_three_leaf', objective: 'Left-deep tree [[0,1],2]: leaves 0 and 1 have Merkle paths of length 2 that start at the bottom. Catches a Merkle path written top-down, which the BIP and BIP-341 vectors do not (every deeper tree there is right-deep [0,[1,2]]).', tree: [[checksig(0), checksig(1)], checksig(2)] },
  { id: 'p2mr_balanced_four_leaf', objective: 'Balanced tree [[0,1],[2,3]]: every leaf at depth 2.', tree: [[checksig(0), checksig(1)], [checksig(2), checksig(3)]] },
  { id: 'p2mr_mixed_six_leaf', objective: 'Mixed tree [[0,[1,2]],[[3,4],5]]: depths 2 and 3 on both sides.', tree: [[checksig(0), [checksig(1), checksig(2)]], [[checksig(3), checksig(4)], checksig(5)]] },
  { id: 'p2mr_leaf_script_mldsa44_key_size', objective: 'A 1,316-byte leaf script: a push of 1,312 bytes (the size of an ML-DSA-44 public key; 3-byte PUSHDATA2 header) then OP_CHECKSIG, beside a 34-byte leaf. Its leaf hash uses the compact size fd 24 05.', tree: [sized(0, 1316), checksig(1)] },
  { id: 'p2mr_leaf_script_mldsa65_key_size', objective: 'A 1,956-byte leaf script: a push of 1,952 bytes (the size of an ML-DSA-65 public key; 3-byte PUSHDATA2 header) then OP_CHECKSIG, at depth 2 in a left subtree. Its leaf hash uses the compact size fd a4 07.', tree: [[sized(0, 1956), checksig(1)], checksig(2)] },
  { id: 'p2mr_3338_wallet_2of3', objective: `Delving 3338 backup wallet, 2 of 3: an everyday ECC leaf (version 0xc4) of three P-521 keys, 209 bytes, and a backup PQC leaf (version 0xc6) of a 16-byte salt, OP_DROP and three SHRINCS keys, 173 bytes, as anthropics/crypto-notes note 000011's wallet.py builds them. Leaf versions and key-type bytes are that note's placeholders. Both leaves stay under 253 bytes (compact sizes ${cs(209)} and ${cs(173)}).`, tree: [leaf3338(0, 'ecc', 'P-521', 2, 3, 209), leaf3338(1, 'backup', 'SHRINCS', 2, 3, 173)] },
  { id: 'p2mr_3338_hybrid_backup_3of3', objective: `Delving 3338, 3 of 3 with a hybrid backup: an ECC leaf of three P-521 keys (209 bytes) and a PQC leaf of a salt and three SHRINCS + P-521 keys (115-byte typed keys, each pushed with OP_PUSHDATA1), 374 bytes. An ordinary backup policy that is past the 253-byte boundary: its leaf hash uses the compact size ${cs(374)}.`, tree: [leaf3338(0, 'ecc', 'P-521', 3, 3, 209), leaf3338(1, 'backup', 'SHRINCS + P-521', 3, 3, 374)] },
  { id: 'p2mr_3338_three_part_hybrid_left_subtree', objective: `Delving 3338, 2 of 3 with secp256k1 parts, in a left subtree [[ecc, backup], other]: an ECC leaf of three P-521 + secp256k1 keys (99-byte typed keys, each pushed with OP_PUSHDATA1), 308 bytes, and a PQC leaf of a salt and three SHRINCS + P-521 + secp256k1 keys (147-byte typed keys), 470 bytes, both at depth 2 with Merkle paths that start at the bottom. Both leaves are past 253 bytes (compact sizes ${cs(308)} and ${cs(470)}).`, tree: [[leaf3338(0, 'ecc', 'P-521 + secp256k1', 2, 3, 308), leaf3338(1, 'backup', 'SHRINCS + P-521 + secp256k1', 2, 3, 470)], checksig(2)] },
  { id: 'p2mr_3338_backup_at_depth_8', objective: 'A backup PQC leaf (salt and three SHRINCS + P-521 keys, 374 bytes) at depth 8 of a left-deep tree of nine leaves: its control block is 1 + 32 x 8 = 257 bytes, past 253, so a witness that carries it needs a 3-byte length prefix. Its Merkle path has 8 steps, from the bottom up.', tree: [[[[[[[[leaf3338(0, 'backup', 'SHRINCS + P-521', 3, 3, 374), checksig(1)], checksig(2)], checksig(3)], checksig(4)], checksig(5)], checksig(6)], checksig(7)], checksig(8)] },
];
const out = { version: 1, comment: 'Extra P2MR construction vectors (22 Dec 2026), same schema as bip-0360 p2mr_construction.json. They cover what the published vectors and the open pull requests do not: the Merkle path order of leaves in a left subtree (left-deep, balanced and mixed trees), leaf scripts the size of ML-DSA-44 and ML-DSA-65 public keys deep in a tree, an odd leaf version as an error, and (23 Dec 2026) leaves shaped like the backup wallets of the Delving 3338 design (209 to 470 bytes, past 253 for ordinary hybrid policies, and a 257-byte control block at depth 8), with placeholders for the leaf versions and key-type bytes that proposal leaves open. The 252/253-byte CompactSize boundary is left to bitcoin/bips pull request 2415, whose vector both checkers here reproduce. Generated by check.ts (written from the BIP-360/BIP-341 text) and confirmed by cross.py (Python, a different algorithm), both by the same author; not yet run through ref-impl/python/p2mr.py.', test_vectors: [] as any[] };
for (const c of cases) {
  const r = p2mr(c.tree);
  out.test_vectors.push({ id: c.id, objective: c.objective, given: { scriptTree: c.tree }, intermediary: { leafHashes: r.leafHashes, merkleRoot: r.merkleRoot }, expected: { scriptPubKey: r.scriptPubKey, bip350Address: r.bip350Address, scriptPathControlBlocks: r.scriptPathControlBlocks } });
}
out.test_vectors.push({ id: 'p2mr_odd_leaf_version_error', objective: 'A leaf version must be even (BIP-341: the low bit of the control byte is the parity bit; in P2MR it must be 1). 0xc1 as a leaf version is an error.', given: { scriptTree: { id: 0, script: `20${key(0)}ac`, leafVersion: 193 } }, intermediary: {}, expected: { error: 'leaf version must be even' } });
writeFileSync(new URL('./vectors/p2mr_construction_extra.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
log(`wrote ${out.test_vectors.length} vectors`);

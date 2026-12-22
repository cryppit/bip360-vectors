// Independent check of BIP-360 (P2MR) output construction against the BIP's own vectors
// (upstream/p2mr_construction.json, fetched by ./fetch-upstream.sh at a pinned bitcoin/bips commit). Written from the BIP-360 and BIP-341 text only; the
// reference implementation (ref-impl/python/p2mr.py) was not read, so agreement means two implementations agree.
//   node check.ts [vectors.json]
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(b).digest());

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));
const cat = (...p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
function taggedHash(tag: string, msg: Uint8Array): Uint8Array {
  const t = sha256(new TextEncoder().encode(tag));
  return sha256(cat(t, t, msg));
}
function compactSize(n: number): Uint8Array {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24);
}
const lt = (a: Uint8Array, b: Uint8Array) => { for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };

// BIP 350 bech32m.
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(v: number[]): number {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const x of v) { const b = chk >>> 25; chk = ((chk & 0x1ffffff) << 5) ^ x; for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= G[i]; }
  return chk >>> 0;
}
function segwitAddress(hrp: string, version: number, program: Uint8Array): string {
  const data = [version];
  let acc = 0, bits = 0;
  for (const x of program) { acc = (acc << 8) | x; bits += 8; while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); } }
  if (bits > 0) data.push((acc << (5 - bits)) & 31);
  const hrpx = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  const mod = polymod([...hrpx, ...data, 0, 0, 0, 0, 0, 0]) ^ (version === 0 ? 1 : 0x2bc830a3);
  const chk = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...chk].map((d) => CHARSET[d]).join('')}`;
}

type Leaf = { id: number; script: string; leafVersion: number };
type Tree = Leaf | [Tree, Tree];
type Built = { hash: Uint8Array; leaves: Array<{ id: number; leafHash: Uint8Array; version: number; path: Uint8Array[] }> };

function build(t: Tree): Built {
  if (!Array.isArray(t)) {
    if (t.leafVersion & 1) throw new Error('leaf version must be even');
    const s = unhex(t.script);
    const leafHash = taggedHash('TapLeaf', cat(Uint8Array.of(t.leafVersion), compactSize(s.length), s));
    return { hash: leafHash, leaves: [{ id: t.id, leafHash, version: t.leafVersion, path: [] }] };
  }
  const [l, r] = [build(t[0]), build(t[1])];
  const hash = taggedHash('TapBranch', lt(l.hash, r.hash) ? cat(l.hash, r.hash) : cat(r.hash, l.hash));
  return {
    hash,
    leaves: [...l.leaves.map((x) => ({ ...x, path: [...x.path, r.hash] })), ...r.leaves.map((x) => ({ ...x, path: [...x.path, l.hash] }))],
  };
}

/** A P2MR output for `tree`: OP_2 PUSH32 merkle_root, the bc1z address, and each leaf's control block (in id order). */
export function p2mr(tree: Tree | null, internalPubkey?: string) {
  if (internalPubkey !== undefined) throw new Error('P2MR does not support internal pubkeys');
  if (tree === null || tree === undefined) throw new Error('P2MR requires a script tree with at least one leaf');
  const b = build(tree);
  const leaves = [...b.leaves].sort((x, y) => x.id - y.id);
  return {
    leafHashes: leaves.map((x) => hex(x.leafHash)),
    merkleRoot: hex(b.hash),
    scriptPubKey: `5220${hex(b.hash)}`,
    bip350Address: segwitAddress('bc', 2, b.hash),
    scriptPathControlBlocks: leaves.map((x) => hex(cat(Uint8Array.of(x.version | 1), ...x.path))),
  };
}

const file = process.argv[2] ?? new URL('./upstream/p2mr_construction.json', import.meta.url).pathname;
const V = JSON.parse(readFileSync(file, 'utf8')) as { test_vectors: Array<{ id: string; given: { scriptTree: Tree | null; internalPubkey?: string }; intermediary: Record<string, unknown>; expected: Record<string, unknown> }> };
let pass = 0, fail = 0;
for (const v of V.test_vectors) {
  const problems: string[] = [];
  try {
    const got = p2mr(v.given.scriptTree, v.given.internalPubkey);
    if (v.expected.error) problems.push(`expected error "${v.expected.error}", got an output`);
    for (const k of ['leafHashes', 'merkleRoot'] as const) if (JSON.stringify(got[k]) !== JSON.stringify(v.intermediary[k])) problems.push(`${k}: ${JSON.stringify(got[k])} != ${JSON.stringify(v.intermediary[k])}`);
    for (const k of ['scriptPubKey', 'bip350Address', 'scriptPathControlBlocks'] as const) if (JSON.stringify(got[k]) !== JSON.stringify(v.expected[k])) problems.push(`${k}: ${JSON.stringify(got[k])} != ${JSON.stringify(v.expected[k])}`);
  } catch (e) {
    if ((e as Error).message !== v.expected.error) problems.push(`error "${(e as Error).message}", expected ${JSON.stringify(v.expected.error ?? 'success')}`);
  }
  if (problems.length) { fail++; console.log(`FAIL ${v.id}\n  ${problems.join('\n  ')}`); } else { pass++; console.log(`ok   ${v.id}`); }
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

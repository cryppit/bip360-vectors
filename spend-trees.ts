// Run check.ts's tree builder over every script tree in p2mr_spending.json: leaf hash, merkle root (= the spent
// scriptPubKey's program) and control block for the spent leaf. Construction only; signatures are not checked here.
import { readFileSync } from 'node:fs';
const mod = process.argv[2] ?? './check.ts';
process.argv[2] = new URL('./upstream/p2mr_construction.json', import.meta.url).pathname; // check.ts runs its own vectors on import
const origExit = process.exit; (process as any).exit = () => {};
const origLog = console.log; console.log = () => {};
const { p2mr } = await import(mod);
console.log = origLog; (process as any).exit = origExit;
const S = JSON.parse(readFileSync(new URL('./upstream/p2mr_spending.json', import.meta.url), 'utf8'));
let ok = 0, bad = 0, maxScript = 0, maxCb = 0;
const walk = (t: any): void => { if (!t) return; if (Array.isArray(t)) { t.forEach(walk); return; } maxScript = Math.max(maxScript, t.script.length / 2); };
for (const g of S.scriptPathSpending) for (const inp of g.inputSpending) {
  const t = inp.given.scriptTree; if (!t) continue;
  walk(t);
  const out = p2mr(t);
  const ids: number[] = []; const collect = (x: any): void => { if (Array.isArray(x)) x.forEach(collect); else ids.push(x.id); }; collect(t);
  const k = [...ids].sort((a, b) => a - b).indexOf(inp.given.leafId);
  const exp = inp.intermediary;
  const probs = [];
  if (exp.leafHash && out.leafHashes[k] !== exp.leafHash) probs.push('leafHash');
  if (exp.merkleRoot && out.merkleRoot !== exp.merkleRoot) probs.push('merkleRoot');
  if (exp.controlBlock && out.scriptPathControlBlocks[k] !== exp.controlBlock) probs.push('controlBlock');
  maxCb = Math.max(maxCb, (exp.controlBlock ?? '').length / 2);
  if (probs.length) { bad++; origLog(`FAIL input ${inp.given.txinIndex}: ${probs.join(',')}`); } else ok++;
}
origLog(`${ok} spent leaves agree, ${bad} differ; longest leaf script ${maxScript} bytes; longest control block ${maxCb} bytes`);

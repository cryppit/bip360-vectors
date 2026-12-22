# Second, independent P2MR construction check (Python, different algorithm from check.ts): the tree is first
# flattened to (leaf, route) pairs where route is the list of left/right turns from the root; hashes are computed
# bottom-up from a dict of subtree hashes keyed by route, and each Merkle path is built top-down from the route and
# then reversed. bech32m from the BIP-350 description.
import hashlib, json, sys

def th(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

def cs(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + n.to_bytes(2, 'little')
    return b'\xfe' + n.to_bytes(4, 'little')

def flatten(t, route=()):
    if isinstance(t, list):
        return flatten(t[0], route + (0,)) + flatten(t[1], route + (1,))
    return [(t, route)]

def build(tree):
    if tree is None: raise ValueError('P2MR requires a script tree with at least one leaf')
    leaves = flatten(tree)
    h = {}
    for leaf, route in leaves:
        if leaf['leafVersion'] % 2: raise ValueError('leaf version must be even')
        s = bytes.fromhex(leaf['script'])
        h[route] = th('TapLeaf', bytes([leaf['leafVersion']]) + cs(len(s)) + s)
    depth = max(len(r) for _, r in leaves)
    for d in range(depth, 0, -1):
        parents = {r[:-1] for r in h if len(r) == d}
        for p in parents:
            a, b = h[p + (0,)], h[p + (1,)]
            h[p] = th('TapBranch', a + b if a < b else b + a)
    root = h[()]
    out = []
    for leaf, route in sorted(leaves, key=lambda x: x[0]['id']):
        path_top_down = [h[route[:i] + (1 - route[i],)] for i in range(len(route))]
        out.append((leaf, h[route], bytes([leaf['leafVersion'] | 1]) + b''.join(reversed(path_top_down))))
    return root, out

CH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
def polymod(vals):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in vals:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5): chk ^= gen[i] if (b >> i) & 1 else 0
    return chk
def bech32m(hrp, ver, prog):
    acc = bits = 0; data = [ver]
    for x in prog:
        acc = (acc << 8) | x; bits += 8
        while bits >= 5: bits -= 5; data.append((acc >> bits) & 31)
    if bits: data.append((acc << (5 - bits)) & 31)
    hx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    m = polymod(hx + data + [0] * 6) ^ 0x2bc830a3
    return hrp + '1' + ''.join(CH[d] for d in data + [(m >> 5 * (5 - i)) & 31 for i in range(6)])

ok = bad = 0
for f in sys.argv[1:]:
    for v in json.load(open(f))['test_vectors']:
        g, exp, mid = v['given'], v['expected'], v.get('intermediary', {})
        try:
            if g.get('internalPubkey'): raise ValueError('P2MR does not support internal pubkeys')
            root, leaves = build(g.get('scriptTree'))
            got = {'leafHashes': [x[1].hex() for x in leaves], 'merkleRoot': root.hex(), 'scriptPubKey': '5220' + root.hex(),
                   'bip350Address': bech32m('bc', 2, root), 'scriptPathControlBlocks': [x[2].hex() for x in leaves]}
            probs = [k for k in ('leafHashes', 'merkleRoot') if k in mid and mid[k] != got[k]] + \
                    [k for k in ('scriptPubKey', 'bip350Address', 'scriptPathControlBlocks') if k in exp and exp[k] != got[k]]
            if 'error' in exp: probs.append('expected error ' + exp['error'])
        except ValueError as e:
            probs = [] if str(e) == exp.get('error') else ['error: ' + str(e)]
        if probs: bad += 1; print('FAIL', f.split('/')[-1], v['id'], probs)
        else: ok += 1
print(f'{ok} agree, {bad} differ')

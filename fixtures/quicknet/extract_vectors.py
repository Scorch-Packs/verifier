"""Regenerate ``vectors.json`` from the public sources it cites. Not part of the engine.

Every vector the quicknet tests use came out of a public repository by this
script, never by hand: a 96-character signature retyped is a signature
mistyped, and a test that then fails says "the engine is wrong" about a typo.

Usage, with each repository cloned at the commit named in SOURCES:

    python fixtures/quicknet/extract_vectors.py SOURCES_DIR > fixtures/quicknet/vectors.json

where SOURCES_DIR contains ``owner/repo`` checkouts (``drand/drand``,
``cfrg/draft-irtf-cfrg-pairing-friendly-curves``, ...). The script refuses to
run against any other commit, and every extraction asserts the shape of the
text it reads, so a moved line fails here rather than producing a wrong vector.

The two RFC 9380 JSON files beside ``vectors.json`` are byte-for-byte copies of
``poc/vectors/`` in the hash-to-curve repository and are not regenerated here;
``README.md`` gives their git blob hashes.

The tests do not run this script, and it imports nothing from the engine.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

SOURCES = {
    "drand": ("drand/drand", "e8dd607147c676086312b21c22d923dd6a07209a"),
    "drand-client": ("drand/drand-client", "0370e7dd5c0f09685ffea290a81af2451e97700e"),
    "drand-tlock": ("drand/tlock", "3ea7fbb59e85d00b0d9b6b2554e9652d5766811b"),
    "drand-go-clients": ("drand/go-clients", "81574471884300134e3d0b2b6b5061d6a384852a"),
    "noislabs-drand-verify": ("noislabs/drand-verify", "9a760444f1981604c9cbbfaf59b18df70a4168ad"),
    "cfrg-pairing-friendly-curves": (
        "cfrg/draft-irtf-cfrg-pairing-friendly-curves",
        "9a291a37d69373d928ee8d5c2f3c65d742a58105",
    ),
    "cfrg-hash-to-curve": ("cfrg/draft-irtf-cfrg-hash-to-curve", "664b13592116cecc9e52fb192dcde0ade36f904e"),
    "ethereum-bls12-381-tests": ("ethereum/bls12-381-tests", "006855c56cb6491ee19b4aedfddb806aaeacb1db"),
}


class Source:
    def __init__(self, root: str, key: str) -> None:
        self.key = key
        repo, commit = SOURCES[key]
        self.dir = os.path.join(root, repo)
        head = subprocess.run(
            ["git", "-C", self.dir, "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
        if head != commit:
            raise SystemExit("%s is at %s, not the pinned %s" % (repo, head, commit))

    def lines(self, path: str):
        with open(os.path.join(self.dir, path), encoding="utf-8") as fh:
            return fh.read().split("\n")

    def text(self, path: str) -> str:
        with open(os.path.join(self.dir, path), encoding="utf-8") as fh:
            return fh.read()

    def cite(self, path: str, line: int) -> dict:
        return {"source": self.key, "path": path, "line": line}


def find(lines, pattern: str, start: int = 0) -> int:
    """1-based number of the first line at or after ``start`` matching ``pattern``."""
    rx = re.compile(pattern)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i + 1
    raise SystemExit("pattern not found: %r" % pattern)


def hex_on(lines, line: int, length: int) -> str:
    found = re.findall(r"(?<![0-9a-f])[0-9a-f]{%d}(?![0-9a-f])" % length, lines[line - 1])
    if len(found) != 1:
        raise SystemExit("line %d does not hold exactly one %d-char hex value" % (line, length))
    return found[0]


def chain_info(root: str) -> dict:
    src = Source(root, "drand")
    path = "common/chain/info_test.go"
    lines = src.lines(path)
    line = find(lines, r"v2Str := `\{\"public_key\":\"83cf0f28")
    raw = lines[line - 1].split("`")[1]
    info = json.loads(raw)
    client = Source(root, "drand-client")
    cpath = "lib/defaults.ts"
    clines = client.lines(cpath)
    cline = find(clines, r"export const QUICKNET_CHAIN_INFO")
    block = "\n".join(clines[cline - 1 : cline + 11])
    cross = {
        "public_key": re.search(r"public_key: '([0-9a-f]+)'", block).group(1),
        "period": int(re.search(r"period: (\d+)", block).group(1)),
        "genesis_time": int(re.search(r"genesis_time: (\d+)", block).group(1)),
        "hash": re.search(r"hash: '([0-9a-f]+)'", block).group(1),
        "groupHash": re.search(r"groupHash: '([0-9a-f]+)'", block).group(1),
        "schemeID": re.search(r"schemeID: '([^']+)'", block).group(1),
        "beaconID": re.search(r"beaconID: '([^']+)'", block).group(1),
    }
    return {
        "json": raw,
        "parsed": info,
        "cite": src.cite(path, line),
        "crossCheck": {"values": cross, "cite": client.cite(cpath, cline)},
    }


def quicknet_beacons(root: str) -> list:
    out = []
    nois = Source(root, "noislabs-drand-verify")
    path = "src/verify.rs"
    lines = nois.lines(path)
    start = find(lines, r"Tests from quicknet")
    sig_line = find(lines, r'let signature = hex::decode\("', start)
    round_line = find(lines, r"let round: u64 = 123;", start)
    out.append({
        "round": int(re.search(r"= (\d+);", lines[round_line - 1]).group(1)),
        "signature": hex_on(lines, sig_line, 96),
        "cite": nois.cite(path, sig_line),
        "note": "comment above it: https://api3.drand.sh/52db9ba7.../public/123",
    })
    tlock = Source(root, "drand-tlock")
    path = "tlock_test.go"
    lines = tlock.lines(path)
    named = find(lines, r'quicknet-g1 round 12040883')
    sig_line = find(lines, r'sig, err := hex.DecodeString\("929906c9', named)
    round_line = find(lines, r"round := uint64\(12040883\)")
    out.append({
        "round": int(re.search(r"uint64\((\d+)\)", lines[round_line - 1]).group(1)),
        "signature": hex_on(lines, sig_line, 96),
        "cite": tlock.cite(path, sig_line),
        "note": "TestDeterministicEncryptionDecryption 'quicknet-g1 round 12040883' over the Quicknet "
        "chain info; the same signature decrypts TestDecryptText's ciphertext, whose age header "
        "reads 'tlock 12040883 52db9ba7...'",
    })
    return out


def go_clients_randomness(root: str) -> dict:
    src = Source(root, "drand-go-clients")
    path = "client/http/example_test.go"
    lines = src.lines(path)
    line = find(lines, r"//output: got beacon: round=1234; randomness=")
    return {
        "round": 1234,
        "randomness": hex_on(lines, line, 64),
        "cite": src.cite(path, line),
        "note": "Quicknet round 1234's randomness as drand's Go client example prints it. The signature "
        "is not published there, so this value cannot be checked offline; recorded, not tested.",
    }


def drand_client_vectors(root: str) -> dict:
    src = Source(root, "drand-client")
    path = "test/beacon-verification.test.ts"
    lines = src.lines(path)
    walk = find(lines, r"describe\('signatures on G1 with DST'")
    r38 = find(lines, r"round: 38,", walk)
    beacon = {
        "round": 38,
        "randomness": hex_on(lines, r38 + 1, 64),
        "signature": hex_on(lines, r38 + 2, 96),
        "cite": src.cite(path, r38),
    }
    info_line = find(lines, r"const chainInfo = \{", walk)
    block = "\n".join(lines[info_line - 1 : info_line + 10])
    chain = {
        "public_key": re.search(r"public_key: '([0-9a-f]+)'", block).group(1),
        "period": int(re.search(r"period: (\d+)", block).group(1)),
        "genesis_time": int(re.search(r"genesis_time: (\d+)", block).group(1)),
        "hash": re.search(r"hash: '([0-9a-f]+)'", block).group(1),
        "groupHash": re.search(r"groupHash: '([0-9a-f]+)'", block).group(1),
        "schemeID": re.search(r"schemeID: '([^']+)'", block).group(1),
        "beaconID": re.search(r"'beaconID': '([^']+)'", block).group(1),
        "cite": src.cite(path, info_line),
    }
    # (signature, randomness) pairs drand published for other schemes: the
    # randomness rule SHA-256(signature) is scheme-independent in drand v2.
    pairs = []
    for label, round_pat, sig_len in (
        ("pedersen-bls-unchained", r"round: 19369534,", 192),
        ("pedersen-bls-chained", r"round: 397089,", 192),
        ("bls-bn254-unchained-on-g1", r"round: 6390578,", 128),
    ):
        line = find(lines, round_pat)
        window = lines[line - 1 : line + 5]
        rnd = [l for l in window if "randomness:" in l]
        sig = [l for l in window if re.search(r"signature:\s*$|signature: '", l)]
        sig_line = line + window.index(sig[0])
        sig_value = re.findall(r"[0-9a-f]{%d}" % sig_len, "\n".join(lines[sig_line - 1 : sig_line + 1]))
        pairs.append({
            "scheme": label,
            "round": int(re.search(r"round: (\d+)", lines[line - 1]).group(1)),
            "randomness": re.search(r"[0-9a-f]{64}", rnd[0]).group(0),
            "signature": sig_value[0],
            "cite": src.cite(path, line),
        })
    return {"walkthrough": {"chain": chain, "beacon": beacon}, "randomnessPairs": pairs}


def drand_verify_vectors(root: str) -> dict:
    src = Source(root, "noislabs-drand-verify")
    path = "src/verify.rs"
    lines = src.lines(path)

    def block(after_pattern: str, pk_len: int, count: int) -> dict:
        start = find(lines, after_pattern)
        pk_line = find(lines, r'const PK_\w+: \[u8; \d+\] = hex!\("', start)
        beacons = []
        cursor = pk_line
        for _ in range(count):
            sig_line = find(lines, r'let signature = hex::decode\("', cursor)
            round_line = find(lines, r"let round: u64 = \d+;", sig_line)
            beacons.append({
                "round": int(re.search(r"= (\d+);", lines[round_line - 1]).group(1)),
                "signature": hex_on(lines, sig_line, 96),
                "cite": src.cite(path, sig_line),
            })
            cursor = round_line
        return {"publicKey": hex_on(lines, pk_line, pk_len), "cite": src.cite(path, pk_line), "beacons": beacons}

    return {
        "rfcLocal": block(r"fn verify_works_for_g1g2_swapped_rfc", 192, 3),
        "fastnet": block(r"Tests from fastnet", 192, 2),
        "testnetG": block(r"Tests from testnet-g", 192, 2),
    }


def drand_g2_dst_vectors(root: str) -> list:
    src = Source(root, "drand")
    path = "crypto/schemes_test.go"
    lines = src.lines(path)
    out = []
    start = find(lines, r"func TestVerifyBeacon")
    cursor = start
    while True:
        try:
            scheme_line = find(lines, r'Scheme: +"bls-unchained-on-g1"', cursor)
        except SystemExit:
            break
        pk_line = scheme_line - 1
        round_line = scheme_line + 1
        sig_line = scheme_line + 2
        out.append({
            "publicKey": hex_on(lines, pk_line, 192),
            "round": int(re.search(r"Round: +(\d+),", lines[round_line - 1]).group(1)),
            "signature": hex_on(lines, sig_line, 96),
            "cite": src.cite(path, scheme_line),
        })
        cursor = sig_line
    if len(out) != 2:
        raise SystemExit("expected two bls-unchained-on-g1 vectors in drand's schemes_test.go")
    return out


def g2_dst_scheme(root: str) -> dict:
    """drand's own statement of which DST the old G1 scheme used."""
    src = Source(root, "drand")
    path = "crypto/schemes.go"
    lines = src.lines(path)
    line = find(lines, r'\[\]byte\("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"\), // this is the G2 DST instead of the G1 DST')
    return {"dst": "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_", "cite": src.cite(path, line)}


def _md_value(block: str, label: str) -> int:
    m = re.search(r"^%s:\n:   ~~~~\n((?:    .*\n)+?)    ~~~~" % re.escape(label), block, re.M)
    if not m:
        raise SystemExit("no value for %r" % label)
    return int("".join(l.strip() for l in m.group(1).splitlines()), 16)


def pairing_friendly(root: str) -> dict:
    src = Source(root, "cfrg-pairing-friendly-curves")
    path = "draft-irtf-cfrg-pairing-friendly-curves.md"
    text = src.text(path)
    lines = text.split("\n")
    params_line = find(lines, r"^### BLS Curves for the 128-bit Security Level \(BLS12-381\)")
    params_end = find(lines, r"^### BN Curves for the 128-bit Security Level", params_line)
    pblock = "\n".join(lines[params_line - 1 : params_end - 1]) + "\n"
    curve = {name: hex(_md_value(pblock, name)) for name in ("p", "r", "x", "y", "x'_0", "x'_1", "y'_0", "y'_1", "h'")}
    curve["h"] = re.search(r"^h:\n:   (0x[0-9a-f]+)", pblock, re.M).group(1)
    curve["t"] = re.search(r"^t = (.+)$", pblock, re.M).group(1)
    tv_line = find(lines, r"^# Test Vectors of Optimal Ate Pairing")
    bls_line = find(lines, r"^BLS12-381:$", tv_line)
    bn_line = find(lines, r"^BN462:$", bls_line)
    vblock = "\n".join(lines[bls_line - 1 : bn_line - 1]) + "\n"
    pairing = {
        "P": [hex(_md_value(vblock, "Input x value")), hex(_md_value(vblock, "Input y value"))],
        "Q": [
            [hex(_md_value(vblock, "Input x'_0 value")), hex(_md_value(vblock, "Input x'_1 value"))],
            [hex(_md_value(vblock, "Input y'_0 value")), hex(_md_value(vblock, "Input y'_1 value"))],
        ],
        "e": [hex(_md_value(vblock, "e_%d" % i)) for i in range(12)],
        "cite": src.cite(path, bls_line),
    }
    ser_line = find(lines, r"^## BLS12-381 Points")
    ser_end = find(lines, r"^## BLS48-581 Points", ser_line)
    sblock = lines[ser_line - 1 : ser_end - 1]

    def fenced_after(label: str) -> str:
        i = sblock.index(label)
        j = sblock.index("~~~~~~~~~~", i)
        k = sblock.index("~~~~~~~~~~", j + 1)
        return "".join(l.strip() for l in sblock[j + 1 : k])

    serialization = {
        "g1Compressed": fenced_after("G_1 (BP), compressed (48 bytes):"),
        "g2Compressed": fenced_after("G'_2 (BP'), compressed (96 bytes):"),
        "cite": src.cite(path, ser_line),
    }
    return {"curve": dict(curve, cite=src.cite(path, params_line)), "pairing": pairing, "serialization": serialization}


def ethereum_deserialization(root: str) -> dict:
    src = Source(root, "ethereum-bls12-381-tests")
    path = "main.py"
    lines = src.lines(path)
    result = {}
    for group, func, var in (("G1", "case08_deserialization_G1", "pk"), ("G2", "case09_deserialization_G2", "sig")):
        start = find(lines, r"^def %s\(" % func)
        cases = []
        value = None
        i = start
        while i < len(lines):
            line = lines[i]
            if line.startswith("def ") and i + 1 != start:
                break
            m = re.match(r"\s+%s = '([0-9a-f]*)'" % var, line)
            if m:
                value = m.group(1)
            m = re.match(r"\s+yield '([a-z0-9_A-Z]+)', \{", line)
            if m:
                out = None
                for j in range(i, i + 8):
                    om = re.match(r"\s+'output': (True|False),", lines[j])
                    if om:
                        out = om.group(1) == "True"
                        break
                cases.append({"name": m.group(1), "input": value, "valid": out, "cite": src.cite(path, i + 1)})
            i += 1
        result[group] = cases
    return result


def main(root: str) -> None:
    doc = {
        "about": "Public vectors for quicknet/, each cited to repository, commit, path and line. "
        "Generated by extract_vectors.py; see README.md. Nothing here came from Scorch.",
        "sources": {k: {"repository": "https://github.com/" + v[0], "commit": v[1]} for k, v in SOURCES.items()},
        "quicknetChainInfo": chain_info(root),
        "quicknetBeacons": quicknet_beacons(root),
        "quicknetRandomnessWithoutSignature": go_clients_randomness(root),
        "drandClient": drand_client_vectors(root),
        "drandVerify": drand_verify_vectors(root),
        "g2DstOnG1": {"scheme": g2_dst_scheme(root), "drandSchemesTest": drand_g2_dst_vectors(root)},
        "pairingFriendlyCurves": pairing_friendly(root),
        "ethereumDeserialization": ethereum_deserialization(root),
    }
    json.dump(doc, sys.stdout, indent=1, sort_keys=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])

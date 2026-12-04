#!/usr/bin/env python3
"""Regression checks for the December 2025 measurement cleanup.

Runs without liboqs and without the RPKI repository. Prints the before/after
numbers for the public-key extractor and for the verification clock.

    python3 tests/test_fixes.py
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asn1crypto import x509, keys
from asn1crypto.keys import RSAPublicKey


def build_template(signature_len=256):
    n = int.from_bytes(os.urandom(32), "big") | 1
    rsa_key = RSAPublicKey({"modulus": n, "public_exponent": 65537})
    pki = keys.PublicKeyInfo.wrap(rsa_key, "rsa")
    tbs = x509.TbsCertificate({
        "version": "v3",
        "serial_number": 1,
        "signature": {"algorithm": "sha256_rsa"},
        "issuer": x509.Name.build({"common_name": "RIPE NCC Test"}),
        "validity": {
            "not_before": x509.Time({"utc_time": datetime(2024, 1, 1, tzinfo=timezone.utc)}),
            "not_after": x509.Time({"utc_time": datetime(2026, 1, 1, tzinfo=timezone.utc)}),
        },
        "subject": x509.Name.build({"common_name": "EE"}),
        "subject_public_key_info": pki,
    })
    cert = x509.Certificate({
        "tbs_certificate": tbs,
        "signature_algorithm": {"algorithm": "sha256_rsa"},
        "signature_value": os.urandom(signature_len),
    })
    return cert.dump()


def load_legacy_extractor():
    """Load extract_public_key_from_certificate from the parent commit.

    Importing the current asn1_rpki registers the draft OIDs process-wide,
    which would hide the old bug. The legacy module is loaded first.
    """
    source = subprocess.check_output(
        ["git", "show", "HEAD:asn1_rpki.py"],
        cwd=ROOT,
    )
    tmp = Path(tempfile.mkdtemp(prefix="pq-rpki-legacy-"))
    path = tmp / "asn1_rpki_legacy.py"
    path.write_bytes(source)
    spec = importlib.util.spec_from_file_location("asn1_rpki_legacy", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules["asn1_rpki_legacy"] = module
    return module


def resign(template, key, signature, legacy_replace):
    return legacy_replace(template, signature, key, algorithm_name="Falcon-512")


def classify(extractor, template, legacy_replace, n=400):
    match = wrong = missing = 0
    for i in range(n):
        key = os.urandom(897)
        signed = resign(template, key, os.urandom(666), legacy_replace)
        got = extractor(signed, 897)
        if got == key:
            match += 1
        elif got is None:
            missing += 1
        else:
            wrong += 1
    return match, wrong, missing


def wall_clock_deltas(n=1000, jump_at=100, jump=-4.575881):
    """What time.time() subtraction did on the Falcon walk.

    The published minimum was -4.575881 seconds. One backward step of that
    size, in the middle of otherwise-positive samples, is enough.
    """
    t = 1000.0
    prev = t
    deltas = []
    for i in range(n):
        t += 0.0003
        if i == jump_at:
            t += jump
        deltas.append(t - prev)
        prev = t
    return deltas


def main():
    failures = []

    def check(name, ok, detail):
        print(f"  {'PASS' if ok else 'FAIL'}  {name}: {detail}")
        if not ok:
            failures.append(name)

    print("Loading the pre-fix extractor from HEAD:asn1_rpki.py")
    # Build and measure with the old module before importing the fixed one.
    # The fixed module registers draft OIDs in asn1crypto, which would change
    # what the old extractor does if it ran afterwards.
    legacy_module = load_legacy_extractor()
    legacy_extract = legacy_module.extract_public_key_from_certificate
    legacy_replace = legacy_module.replace_certificate_signature
    template = build_template(signature_len=1200)

    print("\nPublic-key extraction, 400 random Falcon-512 keys")
    before = classify(legacy_extract, template, legacy_replace)

    texty = bytes([ord(c) for c in ("A1" * 25)]) + os.urandom(897 - 50)
    signed_texty = resign(template, texty, os.urandom(666), legacy_replace)
    before_texty = legacy_extract(signed_texty, 897)

    planted = bytearray(b"A1" * 25 + os.urandom(897 - 50))
    planted[40:43] = b"\x03\x7f\x00"
    planted = bytes(planted)
    signed_planted = resign(template, planted, os.urandom(1200), legacy_replace)
    before_planted = legacy_extract(signed_planted, 897)

    import asn1_rpki

    after = classify(asn1_rpki.extract_public_key_from_certificate, template, legacy_replace)
    print(f"  before  match={before[0]}  wrong={before[1]}  none={before[2]}")
    print(f"  after   match={after[0]}  wrong={after[1]}  none={after[2]}")
    check(
        "random keys round-trip after the fix",
        after == (400, 0, 0),
        f"legacy missed {400 - before[0]} (wrong {before[1]}, none {before[2]}); fixed missed {400 - after[0]}",
    )

    after_texty = asn1_rpki.extract_public_key_from_certificate(signed_texty, 897)
    print("\nAlphanumeric-prefix key (the extraction-failure shape)")
    print(f"  before  {None if before_texty is None else ('match' if before_texty == texty else f'wrong {len(before_texty)} bytes')}")
    print(f"  after   {'match' if after_texty == texty else 'MISS'}")
    check("text-like key round-trips", after_texty == texty and before_texty != texty,
          "legacy rejected or rewrote it; fixed extractor returns the embedded key")

    after_planted = asn1_rpki.extract_public_key_from_certificate(signed_planted, 897)
    print("\nKey with a fake BIT STRING header inside it (the CMS-failure shape)")
    print(f"  before  equal={before_planted == planted}  "
          f"len={0 if before_planted is None else len(before_planted)}  "
          f"prefix={(before_planted or b'')[:8].hex()}")
    print(f"  after   equal={after_planted == planted}")
    check(
        "planted 0x03 no longer wins",
        before_planted is not None and before_planted != planted and after_planted == planted,
        "legacy returned a different 897-byte window; fixed extractor returns the key",
    )

    # OID is readable after registration, and the raw TLV walk agrees.
    cert = x509.Certificate.load(signed_planted)
    dotted = cert["tbs_certificate"]["subject_public_key_info"]["algorithm"]["algorithm"].dotted
    parsed = bytes(cert["tbs_certificate"]["subject_public_key_info"]["public_key"])
    walked = asn1_rpki._extract_spki_bitstring(signed_planted)
    print("\nOID registration")
    print(f"  dotted={dotted}  parsed_len={len(parsed)}  tlv_len={0 if walked is None else len(walked)}")
    check("draft OID parses", dotted == "1.3.9999.3.6.4" and parsed == planted and walked == planted,
          "SubjectPublicKeyInfo reads back the Falcon OID and the key")

    # A key that was never replaced must come back at its real length, not as a guessed 897-byte slice.
    classical = asn1_rpki.extract_public_key_from_certificate(template, 897)
    check("classical key is not padded to 897",
          classical is not None and len(classical) != 897,
          f"got {0 if classical is None else len(classical)} bytes")

    # ML-DSA-44 length, same path.
    dsa_key = os.urandom(1312)
    dsa_signed = legacy_replace(template, os.urandom(2420), dsa_key, algorithm_name="ML-DSA-44")
    dsa_got = asn1_rpki.extract_public_key_from_certificate(dsa_signed, 1312)
    check("ML-DSA-44 key round-trips", dsa_got == dsa_key, f"len={0 if dsa_got is None else len(dsa_got)}")

    print("\nFile discovery")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "a.ROA").write_bytes(b"x")
        (root / "b.cer").write_bytes(b"x")
        (root / "c.MFT").write_bytes(b"x")
        (root / "d.CRL").write_bytes(b"x")
        (root / "skip.txt").write_bytes(b"x")
        (root / "nested").mkdir()
        (root / "nested" / "e.Roa").write_bytes(b"x")
        found = sorted(p.name for p in asn1_rpki.iter_rpki_files(root))
    check("uppercase extensions are included",
          found == ["a.ROA", "b.cer", "c.MFT", "d.CRL", "e.Roa"],
          str(found))

    print("\nVerification clock")
    old = wall_clock_deltas()
    fresh = []
    for _ in range(1000):
        start = time.perf_counter()
        sum(range(30))
        fresh.append(asn1_rpki.elapsed_seconds(start))
    print(f"  time.time() subtraction, with one -4.575881s step: min={min(old):.6f}s  negative={sum(1 for d in old if d < 0)}")
    print(f"  perf_counter samples: min={min(fresh):.9f}s  negative={sum(1 for d in fresh if d < 0)}")
    check("wall clock can go negative", min(old) < -4.0, f"min={min(old):.6f}")
    check("perf_counter samples stay non-negative", min(fresh) >= 0 and all(d >= 0 for d in fresh),
          f"min={min(fresh):.9f}")

    print()
    if failures:
        print(f"{len(failures)} check(s) failed: {', '.join(failures)}")
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

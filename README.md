# Post-Quantum RPKI Real Measurement (December 2025)

**Measured what actually happens when we switch Internet routing security to quantum-safe cryptography.**

- 118,068 real objects from today's live RIPE and APNIC repositories
- Re-signed with **ML-DSA-44 (Dilithium-2)**, **ML-DSA-65 (Dilithium-3)**, and **Falcon-512**
- Size overhead measured on the files that were written. No toy CAs.

## Which number is the dataset?

| Number | What it actually is |
|--------|---------------------|
| **118,068** | Unique objects in the December 2025 run. Same count in every algorithm directory: 29,952 certificates, 45,436 ROAs, 21,340 CRLs, 21,340 manifests. Cite this one. |
| 472,272 | 118,068 × 4 algorithm directories. `results/results.json` sums them. Not 472,272 distinct objects. |
| 115,654 | Files the Falcon CMS walk opened. The walker only matched lowercase extensions, so it skipped 2,414 objects (`118,068 − 115,654`). Breakdown of what it did open: 28,330 certificates, 44,657 ROAs, 21,340 CRLs, 21,327 manifests. |
| 450,000 | Upper cap in `reproduce.sh` (`min(450000, files available)`). This run never had 450,000 objects. |

## Key result

**Falcon-512 = +38.4% repository size** (0.24 GB vs 0.18 GB ECDSA). Small enough that the repository survives it.

**ML-DSA-44 = +210.7%** (0.55 GB). Too big for today's RPKI caches.

**ML-DSA-65 = +297.2%** (0.70 GB).

Falcon-512 is the one that fits on size. It still does not fit the standards: RPKI has no Falcon signature algorithm yet, and `rpki-client` will not validate these objects.

![Repository size by algorithm](img/summary.png)

Daily delta, from the measured 0.18 GB ECDSA repository and an assumed 2% daily update (3.62 MB/day). That 2% is an assumption, not something this run measured.

![Daily delta](img/daily_delta.png)

![Key findings](img/key_findings.png)

Full tables: [results/RESULTS.md](results/RESULTS.md)

## Falcon-512 CMS check

These figures are the full Falcon walk in the screenshots, not the 1,000-object sample in `results.json`.

`validate-falcon.py` verifies the CMS signature on ROAs and manifests. It counts certificates and CRLs, then does not verify them. A 0% line on those two types in the screenshot is that skip, not 49,670 broken signatures.

| | ROA | Manifest |
|---|-----|----------|
| Opened | 44,657 | 21,327 |
| CMS signature valid | 43,979 (98.5%) | 21,060 (98.7%) |

Together: 65,984 CMS objects, 65,039 valid. Signature lengths on the objects that parsed were 647–666 bytes. Falcon-512 signatures are variable length; 690 bytes is the maximum, not the size you should expect to see. Public keys that survived extraction were 897 bytes.

![Falcon-512 results, part 1](results/falcon-512-result-1.png)

![Falcon-512 results, part 2](results/falcon-512-result-2.png)

The other 945 CMS objects were not "0.8% of 115,654". That denominator includes certificates and CRLs that were never verified. Against the 65,984 CMS objects the two failure counters are:

- **854 public-key extraction failures.** The extractor hunted for the byte `0x03` and then dropped any candidate whose first 50 bytes looked like text. The draft Falcon OID `1.3.9999.3.6.4` contains a `0x03` itself, and asn1crypto raises `KeyError` on that OID, so the real SubjectPublicKeyInfo parse never ran. On uniform 897-byte keys the old extractor dropped 4 of 400 in `tests/test_fixes.py`. 854 / 65,984 is 1.3% on the real certificates, which are not uniform.
- **91 CMS verification failures.** Same function, the other branch. The real key failed the ASCII gate, a later `0x03` still lined up on 897 bytes, and Falcon was asked to verify with the wrong key. A synthetic certificate does this: the old extractor returns 897 bytes that are not the embedded key.

Both are fixed in `extract_public_key_from_certificate`. Draft OIDs are registered with asn1crypto, and the BIT STRING is read from SubjectPublicKeyInfo. There is no ASCII filter. The 98.5% and 98.7% numbers above are the run from before that fix. The live 118,068 objects were not re-signed for this cleanup. `tests/test_fixes.py` is the check that the old failures do not come back.

The 1,000-object sample in `results/results.json` is a different, failed pass: 0 of 1,000 verified, and every recorded public key is 270 bytes. 270 bytes is not an ML-DSA key (1312 or 1952) and it is not a Falcon-512 key (897). Do not cite that sample as a verification rate. The file counts and the sizes in the same file are the directory scan, and those are good.

## What needs attention

Fixed in this tree:

- Verification timing used `time.time()`. The Falcon walk recorded a minimum of **−4.575881 seconds**, and the manifest average came out at **−0.010 ms**, because the wall clock stepped backwards during a 41-minute run. Elapsed time now uses `time.perf_counter()`.
- Public-key extraction, as above. The 854 and the 91 are that bug, not 945 objects that were never re-signed.
- `validate-falcon.py` follows `.CER` / `.ROA` / `.MFT` / `.CRL` as well as the lowercase names, so the next walk covers all 118,068 files.
- The re-sign scripts added `len(public_key)` on top of the file. The key is already inside the certificate, so that counter was high. The published size overheads were measured by `validate.py` from files on disk, and those do not move. The next re-sign will not inflate its own `.metadata` size.

Still true:

- EE certificates are self-signed. See below. Size and "did we verify the bytes we wrote" are fine. A chain that `rpki-client` will accept is not.
- ECDSA time in the table is file-read time. OQS does not verify ECDSA, so the +1500% time figures compare PQ verify time with a file-read baseline. The size percentages are the solid result.
- This cleanup did not re-download RIPE and APNIC or re-sign the 118,068 objects.

## Repository structure

The GitHub repository is `post-quantum-rpki`. An older copy of this page called the tree `pq-rpki-2025`.

```
post-quantum-rpki/
├── Dockerfile                         # Container with liboqs and rpki-client
├── docker-compose.yml
├── requirements.txt
├── CITATION.cff
├── LICENSE
├── README.md
├── asn1_rpki.py                       # Parse, re-sign, and verify RPKI objects
├── pq-resign.py                       # Re-sign with ML-DSA-44/65 and Falcon-512
├── pq-resign-dilithium.py             # Dilithium-only entry point
├── pq-resign-falcon.py                # Falcon-512-only entry point
├── validate.py                        # Size, timing, and a verification sample
├── validate-falcon.py                 # Full Falcon-512 CMS walk
├── results.py                         # Writes results/RESULTS.md from results.json
├── scanner.py                         # Repository scan helper
├── check_roa.py                       # One-ROA inspection helper
├── results-analysis.ipynb
├── reproduce.sh                       # Docker reproduction (Linux/macOS)
├── reproduce.bat                      # Docker reproduction (Windows)
├── run-all.sh                         # Same steps without the Docker wrapper
├── run-all.bat
├── img/                               # summary.png, daily_delta.png, key_findings.png
└── results/
    ├── RESULTS.md
    ├── results.json
    ├── results.csv
    ├── results_table.tex
    ├── comprehensive_metrics.csv
    ├── falcon-512-result-1.png
    └── falcon-512-result-2.png
```

## Reproducibility

Docker is the supported path. The image builds liboqs, installs `liboqs-python==0.14.1`, and includes `rpki-client`.

**Prerequisites:** Docker, and about 15 GB free if you sync the live repositories.

```bash
chmod +x reproduce.sh
./reproduce.sh
```

What that does:

1. Build the image.
2. `rsync` RIPE and APNIC into `data/original/` (skipped when that directory is already full).
3. Copy a subset of up to 450,000 objects into `data/subset/`. If the sync is smaller, it copies every object. The December 2025 run was 118,068.
4. Re-sign with `pq-resign.py`.
5. `validate.py`, then `results.py`.

Outputs:

- `results/RESULTS.md`, `results/results.csv`, `results/results.json`
- `results/results_table.tex` when `results.py` is run outside Docker. Inside Docker the LaTeX table is written to `/work/results.tex`, and the plots to `/work/*.png`.

Individual steps:

```bash
docker compose build
docker compose run --rm pq-rpki python3 /work/pq-resign.py
docker compose run --rm pq-rpki python3 /work/validate.py
docker compose run --rm pq-rpki python3 /work/validate-falcon.py
docker compose run --rm pq-rpki python3 /work/results.py
```

`data/` is not in git. Layout the scripts expect:

```
data/
├── original/     # rsync of the RIRs
├── subset/       # objects chosen for this run
└── signed/       # one directory per algorithm
```

The regression check does not need the repository or liboqs:

```bash
python3 tests/test_fixes.py
```

It needs `asn1crypto` (`pip install -r requirements.txt` pulls it in; you can install just that package).

## Known limitations

### EE certificates are self-signed

EE certificates inside ROAs and manifests are signed with the EE private key. In real RPKI the issuing CA signs that certificate. Both the CMS signature and the EE signature are replaced, and the CMS signature verifies with the key embedded in the EE certificate.

The code looks for an issuer certificate and generates an issuer keypair. It cannot sign with that key. `liboqs-python` 0.14.1 does not expose `import_secret_key()`, and an OQS `Signature` object will not take a raw private key. The missing call is:

```python
issuer_signer = Signature("Falcon-512")
issuer_signer.import_secret_key(issuer_private_key)  # not in liboqs-python 0.14.1
ee_cert_signature = issuer_signer.sign(ee_cert_tbs)
```

For the size measurement this does not matter: the EE signature is still a Falcon or ML-DSA signature of the same length. It does matter if you want `rpki-client` to build a chain. The TODO in `pq-resign.py` is the upgrade path, and it depends on the library, not on a clever workaround.

### Time column vs size column

`validate.py` times ECDSA by reading the files. It times ML-DSA and Falcon by verifying a sample and scaling up. The size overhead is the number to quote. The time overhead is a rough upper bound on verify cost, not a matched benchmark against OpenSSL ECDSA.

### Citation

```bibtex
@software{pq_rpki_2025,
  author = {Moes, Sam},
  title = {Real-World Measurements of NIST Post-Quantum Signatures in RPKI},
  year = {2025},
  month = {December},
  version = {1.0.0},
  url = {https://github.com/daemon-tech/post-quantum-rpki}
}
```

See [CITATION.cff](CITATION.cff).

### License

MIT. See [LICENSE](LICENSE).

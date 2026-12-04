#!/bin/bash
# Host-side runner. reproduce.sh (Docker) is the supported path.
# This script expects the same Python packages as requirements.txt, plus a
# built liboqs, and it does not install them for you.

set -e

echo "Fetching real RPKI data from RIPE and APNIC..."
mkdir -p /data/original /data/subset /data/signed
rsync -avz --progress rsync://rpki.ripe.net/repository/ /data/original/ || echo "RIPE sync failed, continuing..."
rsync -avz --progress rsync://rpki.apnic.net/repository/ /data/original/ || echo "APNIC sync failed, continuing..."

echo "Copying a subset of up to 450,000 objects."
echo "The December 2025 measurement used 118,068, which is every object that snapshot contained."
python3 - <<'PY'
import random, shutil
from pathlib import Path
original = Path("/data/original")
suffixes = {".cer", ".roa", ".mft", ".crl"}
files = [p for p in original.rglob("*") if p.is_file() and p.suffix.lower() in suffixes]
if not files:
    raise SystemExit("No RPKI objects under /data/original")
random.shuffle(files)
target = min(450000, len(files))
subset = Path("/data/subset")
subset.mkdir(exist_ok=True)
for f in files[:target]:
    shutil.copy2(f, subset / f.name)
print(f"Subset ready: {target:,} of {len(files):,} objects")
PY

echo "Re-signing..."
python3 pq-resign.py

echo "Validating..."
python3 validate.py

echo "Writing results/RESULTS.md and plots..."
python3 results.py

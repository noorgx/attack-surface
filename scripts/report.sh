#!/usr/bin/env bash
# Renders the pentest report PDF from the latest run data and the manual findings.
set -euo pipefail
cd "$(dirname "$0")/.."
docker run --rm -v "$(pwd):/w" -w /w ghcr.io/typst/typst:0.14.2 \
  compile --root /w --input data=../results/latest.json --input manual=manual.json report/report.typ report.pdf
echo "wrote report.pdf"

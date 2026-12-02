#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEST="$ROOT/datasets/MalwareArtifacts.csv"
URL="https://raw.githubusercontent.com/PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity/master/Chapter04/datasets/MalwareArtifacts.csv"

mkdir -p "$(dirname "$DEST")"
if [[ -e "$DEST" ]]; then
  echo "Refusing to overwrite existing dataset: $DEST" >&2
  exit 1
fi

curl --fail --location --retry 3 "$URL" --output "$DEST"
echo "Downloaded reference dataset to: $DEST"
echo "Verify its provenance and redistribution terms before committing or redistributing it."

"""HMM training gate: tabular MalwareArtifacts.csv is not sequence data."""
import argparse
from pathlib import Path

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sequences",type=Path,required=True,
                        help="Reviewed sequence dataset with documented labels and ordering")
    args=parser.parse_args()
    if not args.sequences.is_file():
        parser.error("Sequence dataset does not exist")
    raise SystemExit("HMM training intentionally blocked: define and review the sequence schema, provenance, labels and evaluation protocol before implementation.")

if __name__=="__main__": main()

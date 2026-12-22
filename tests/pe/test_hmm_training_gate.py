"""The HMM training command must fail closed until sequence data is validated."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
TRAINING_SCRIPT = PROJECT_ROOT / "training" / "pe" / "train_hmm.py"


class HMMTrainingGateTests(unittest.TestCase):
    def test_missing_sequence_file_is_rejected(self):
        result = subprocess.run(
            [
                sys.executable,
                str(TRAINING_SCRIPT),
                "--sequences",
                str(Path(tempfile.gettempdir()) / "missing-hmm-sequences.jsonl"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("Sequence dataset does not exist", result.stderr)

    def test_existing_file_does_not_start_unvalidated_training(self):
        with tempfile.TemporaryDirectory() as directory:
            sequence_file = Path(directory) / "sequences.jsonl"
            sequence_file.write_text('{"sample_id":"sample-1","label":0,"sequence":["A"]}\n')

            result = subprocess.run(
                [
                    sys.executable,
                    str(TRAINING_SCRIPT),
                    "--sequences",
                    str(sequence_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HMM training intentionally blocked", result.stderr)
        self.assertIn("sequence schema", result.stderr)


if __name__ == "__main__":
    unittest.main()

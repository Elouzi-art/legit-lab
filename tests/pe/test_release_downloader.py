from __future__ import annotations

import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from scripts.fetch_pe_models import DownloadError, safe_extract, read_lock


class ReleaseArchiveTests(unittest.TestCase):
    def _write_archive(self, path: Path, member_name: str, *, kind: str = "file") -> None:
        with tarfile.open(path, "w:gz") as archive:
            if kind == "directory":
                info = tarfile.TarInfo(member_name)
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif kind == "symlink":
                info = tarfile.TarInfo(member_name)
                info.type = tarfile.SYMTYPE
                info.linkname = "../../outside"
                archive.addfile(info)
            else:
                payload = b'{"fixture": true}'
                info = tarfile.TarInfo(member_name)
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))

    def test_extracts_standard_single_root_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                directory = tarfile.TarInfo("pe-models-v1.0.0/")
                directory.type = tarfile.DIRTYPE
                tar.addfile(directory)
                payload = b'{"manifest_version": 1}'
                info = tarfile.TarInfo("pe-models-v1.0.0/manifest.json")
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            extracted = safe_extract(archive, root / "out")
            self.assertTrue((extracted / "manifest.json").is_file())

    def test_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "malicious.tar.gz"
            self._write_archive(archive, "bundle/../../outside.txt")
            with self.assertRaises(DownloadError):
                safe_extract(archive, root / "out")

    def test_rejects_symlink_members(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "symlink.tar.gz"
            self._write_archive(archive, "bundle/link", kind="symlink")
            with self.assertRaises(DownloadError):
                safe_extract(archive, root / "out")

    def test_current_lock_refuses_unset_release(self):
        with self.assertRaises(DownloadError):
            read_lock()


if __name__ == "__main__":
    unittest.main()

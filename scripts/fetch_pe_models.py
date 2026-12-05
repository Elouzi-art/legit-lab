#!/usr/bin/env python3
"""Download and safely extract the exact PE model bundle pinned in docker/pe-models.lock."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = REPOSITORY_ROOT / "docker" / "pe-models.lock"
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
MAX_UNPACKED_BYTES = 1024 * 1024 * 1024
MAX_MEMBERS = 10_000


class DownloadError(RuntimeError):
    pass


def read_lock() -> dict:
    try:
        data = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DownloadError(f"Cannot read {LOCK_PATH}: {exc}") from exc

    required = ("repository", "release_tag", "asset_name", "sha256", "output_dir")
    if any(not isinstance(data.get(key), str) or not data[key].strip() for key in required):
        raise DownloadError("Lock file is missing required string fields")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", data["repository"]):
        raise DownloadError("repository must use owner/repository format")
    if "UNSET" in (data["release_tag"], data["asset_name"], data["sha256"]):
        raise DownloadError(
            "PE model release is not pinned yet; update docker/pe-models.lock "
            "after a reviewed GitHub Release exists"
        )
    if len(data["sha256"]) != 64 or any(
        char not in "0123456789abcdefABCDEF" for char in data["sha256"]
    ):
        raise DownloadError("Lock sha256 must contain exactly 64 hexadecimal characters")
    if data["output_dir"] != "docker/pe-artifacts":
        raise DownloadError("output_dir must be exactly docker/pe-artifacts")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", data["asset_name"]):
        raise DownloadError("asset_name must be a simple filename")
    if not re.fullmatch(r"pe-models-v\\d+\\.\\d+\\.\\d+", data["release_tag"]):
        raise DownloadError("release_tag must use the pe-models-vX.Y.Z convention")
    return data


def download(url: str, destination: Path) -> None:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Legit-Lab-PE-Artifact-Builder"}
    )
    downloaded = 0
    with urllib.request.urlopen(request, timeout=60) as response, destination.open("wb") as out:
        final_host = urlparse(response.geturl()).hostname
        allowed_hosts = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
        if final_host not in allowed_hosts:
            raise DownloadError(f"Unexpected GitHub release redirect host: {final_host}")
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            downloaded += len(chunk)
            if downloaded > MAX_DOWNLOAD_BYTES:
                raise DownloadError("Release asset exceeds the 512 MiB download limit")
            out.write(chunk)


def verify_sha256(path: Path, expected: str) -> None:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual.lower() != expected.lower():
        raise DownloadError(
            f"Release asset SHA-256 mismatch: expected {expected}, got {actual}"
        )


def safe_extract(archive_path: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=False)
    total_size = 0
    top_levels: set[str] = set()

    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = archive.getmembers()
            if not members or len(members) > MAX_MEMBERS:
                raise DownloadError("Archive is empty or contains too many entries")

            for member in members:
                name = PurePosixPath(member.name)
                if name.is_absolute() or any(part in ("", ".", "..") for part in name.parts):
                    raise DownloadError(f"Unsafe archive path: {member.name}")
                if len(name.parts) == 1 and not member.isdir():
                    raise DownloadError("Archive files must be inside one top-level directory")
                top_levels.add(name.parts[0])
                if not (member.isdir() or member.isfile()):
                    raise DownloadError(f"Links and special files are forbidden: {member.name}")
                if member.isfile():
                    total_size += member.size
                    if total_size > MAX_UNPACKED_BYTES:
                        raise DownloadError("Archive exceeds the 1 GiB unpacked size limit")

            if len(top_levels) != 1:
                raise DownloadError("Archive must contain exactly one top-level directory")

            root_name = next(iter(top_levels))
            for member in members:
                relative = PurePosixPath(member.name)
                target = destination.joinpath(*relative.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise DownloadError(f"Cannot read archive member: {member.name}")
                with source, target.open("xb") as out:
                    shutil.copyfileobj(source, out)

            bundle_root = destination / root_name
            if not (bundle_root / "manifest.json").is_file():
                raise DownloadError("Archive does not contain manifest.json at its bundle root")
            return bundle_root
    except (tarfile.TarError, OSError) as exc:
        raise DownloadError(f"Cannot safely extract model archive: {exc}") from exc


def main() -> int:
    try:
        lock = read_lock()
        output = REPOSITORY_ROOT / lock["output_dir"]
        if output.exists():
            raise DownloadError(
                f"{output} already exists; remove it deliberately before fetching a new bundle"
            )

        url = (
            f"https://github.com/{lock['repository']}/releases/download/"
            f"{lock['release_tag']}/{lock['asset_name']}"
        )
        with tempfile.TemporaryDirectory(prefix="legit-lab-pe-") as temp:
            temp_root = Path(temp)
            archive_path = temp_root / lock["asset_name"]
            download(url, archive_path)
            verify_sha256(archive_path, lock["sha256"])
            extracted = safe_extract(archive_path, temp_root / "extracted")

            # Import after extraction so the validator uses the repository package.
            sys.path.insert(0, str(REPOSITORY_ROOT))
            from app.ml.pe.artifact_loader import validate_bundle

            report = validate_bundle(extracted)
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(extracted, output)

        print(json.dumps(report, indent=2, sort_keys=True))
        print(f"PE model bundle installed at {output.relative_to(REPOSITORY_ROOT)}")
        return 0
    except (DownloadError, urllib.error.URLError, OSError, ValueError) as exc:
        print(f"[PE artifacts] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

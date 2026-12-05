"""Safe, static PE metadata and Chapter 04 feature extraction.

The uploaded file is parsed as data only. It is never executed or loaded as code.
"""
from __future__ import annotations

from pathlib import Path

from .feature_schema import FEATURE_COLUMNS


class PEExtractionError(ValueError):
    """Raised when a file is not a structurally parseable Windows PE."""


def extract_pe_features(file_path: str | Path) -> dict[str, int]:
    """Extract the versioned Chapter 04 feature vector using pefile."""
    path = Path(file_path)
    try:
        import pefile
    except ImportError as exc:
        raise PEExtractionError("PE parser dependency 'pefile' is unavailable") from exc

    pe = None
    try:
        pe = pefile.PE(str(path), fast_load=False)
        if not getattr(pe, "DOS_HEADER", None) or not getattr(pe, "NT_HEADERS", None):
            raise PEExtractionError("Missing DOS or NT headers")
        optional = pe.OPTIONAL_HEADER
        resource_size = 0
        directory = getattr(optional, "DATA_DIRECTORY", [])
        if len(directory) > 2:
            resource_size = int(directory[2].Size)
        values = {
            "AddressOfEntryPoint": int(optional.AddressOfEntryPoint),
            "MajorLinkerVersion": int(optional.MajorLinkerVersion),
            "MajorImageVersion": int(optional.MajorImageVersion),
            "MajorOperatingSystemVersion": int(optional.MajorOperatingSystemVersion),
            "DllCharacteristics": int(optional.DllCharacteristics),
            "SizeOfStackReserve": int(optional.SizeOfStackReserve),
            "NumberOfSections": int(pe.FILE_HEADER.NumberOfSections),
            "ResourceSize": resource_size,
        }
        if tuple(values) != tuple(FEATURE_COLUMNS):
            raise PEExtractionError("Internal feature order does not match the schema")
        return values
    except PEExtractionError:
        raise
    except Exception as exc:
        raise PEExtractionError(f"Malformed or unsupported PE file: {type(exc).__name__}") from exc
    finally:
        if pe is not None:
            pe.close()


def extract_import_sequence(file_path: str | Path) -> list[str]:
    """Return ordered imported symbol observations for future sequence models."""
    try:
        import pefile
    except ImportError as exc:
        raise PEExtractionError("PE parser dependency 'pefile' is unavailable") from exc

    pe = None
    try:
        pe = pefile.PE(str(file_path), fast_load=False)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        sequence: list[str] = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode("ascii", errors="replace").lower()
            for imported in entry.imports:
                symbol = (
                    imported.name.decode("ascii", errors="replace")
                    if imported.name
                    else f"ordinal_{imported.ordinal}"
                )
                sequence.append(f"{dll}!{symbol}")
        return sequence
    except Exception as exc:
        raise PEExtractionError(
            f"Could not extract PE import sequence: {type(exc).__name__}"
        ) from exc
    finally:
        if pe is not None:
            pe.close()

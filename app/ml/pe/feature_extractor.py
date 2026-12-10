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


def _validate_pe_path(file_path: str | Path) -> Path:
    """Validate a local input path before passing it to the PE parser."""
    if not isinstance(file_path, (str, Path)):
        raise PEExtractionError("file_path must be a string or pathlib.Path")
    path = Path(file_path)
    try:
        if not path.exists():
            raise PEExtractionError("PE file does not exist")
        if not path.is_file():
            raise PEExtractionError("PE input must be a regular file")
        if path.stat().st_size == 0:
            raise PEExtractionError("PE file is empty")
    except OSError as exc:
        raise PEExtractionError(f"Cannot access PE input: {type(exc).__name__}") from exc
    return path


def extract_import_sequence(file_path: str | Path) -> list[str]:
    """Extract a deterministic sequence of statically declared PE imports.

    Each observation uses the format lowercase_dll!ImportedSymbol.
    Symbols are emitted in import-descriptor order and then thunk order.
    Ordinal-only imports use the stable ordinal_<number> representation.

    This is the order of entries in the PE import table, not a runtime trace
    of API calls. It must not be interpreted as observed execution behavior.
    """
    path = _validate_pe_path(file_path)
    try:
        import pefile
    except ImportError as exc:
        raise PEExtractionError("PE parser dependency 'pefile' is unavailable") from exc

    pe = None
    try:
        pe = pefile.PE(str(path), fast_load=True)
        if not getattr(pe, "DOS_HEADER", None) or not getattr(pe, "NT_HEADERS", None):
            raise PEExtractionError("Missing DOS or NT headers")

        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )

        sequence: list[str] = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll_bytes = getattr(entry, "dll", None)
            if not isinstance(dll_bytes, bytes) or not dll_bytes:
                raise PEExtractionError("Import descriptor contains an invalid DLL name")
            try:
                dll_name = dll_bytes.rstrip(bytes([0])).decode("ascii").lower()
            except UnicodeDecodeError as exc:
                raise PEExtractionError("Import descriptor contains a non-ASCII DLL name") from exc
            if not dll_name:
                raise PEExtractionError("Import descriptor contains an empty DLL name")

            for imported in getattr(entry, "imports", []) or []:
                symbol_bytes = getattr(imported, "name", None)
                if symbol_bytes:
                    if not isinstance(symbol_bytes, bytes):
                        raise PEExtractionError("Imported symbol name has an invalid type")
                    try:
                        symbol = symbol_bytes.rstrip(bytes([0])).decode("ascii")
                    except UnicodeDecodeError as exc:
                        raise PEExtractionError("Imported symbol name is not ASCII") from exc
                    if not symbol:
                        raise PEExtractionError("Imported symbol name is empty")
                else:
                    ordinal = getattr(imported, "ordinal", None)
                    if not isinstance(ordinal, int) or ordinal < 0:
                        raise PEExtractionError("Ordinal import has an invalid ordinal")
                    symbol = f"ordinal_{ordinal}"
                sequence.append(f"{dll_name}!{symbol}")

        return sequence
    except PEExtractionError:
        raise
    except Exception as exc:
        raise PEExtractionError(
            f"Could not extract PE import sequence: {type(exc).__name__}"
        ) from exc
    finally:
        if pe is not None:
            pe.close()

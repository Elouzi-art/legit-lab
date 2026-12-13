"""Safe, static PE metadata and Chapter 04 feature extraction.

Uploaded files are parsed as data only. They are never executed or loaded as code.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from .feature_schema import FEATURE_COLUMNS


# Keep this limit aligned with the PE upload route. It also protects callers that
# invoke the extractor directly, outside Flask's request-size enforcement.
MAX_PE_FILE_SIZE_BYTES = 20 * 1024 * 1024


class PEExtractionError(ValueError):
    """Raised when a file is not a structurally parseable Windows PE."""


def _validate_pe_path(file_path: str | Path) -> Path:
    """Validate a local PE path before passing it to pefile.

    Reject symlinks, non-regular files, empty/oversized files and files without
    the DOS MZ signature. The parser still performs full PE structure parsing.
    """
    if not isinstance(file_path, (str, Path)):
        raise PEExtractionError("file_path must be a string or pathlib.Path")

    path = Path(file_path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)

    try:
        # lstat also rejects symlinks on platforms without O_NOFOLLOW.
        if stat.S_ISLNK(path.lstat().st_mode):
            raise PEExtractionError("PE input must not be a symbolic link")

        descriptor = os.open(path, flags)
        try:
            file_stat = os.fstat(descriptor)
            if not stat.S_ISREG(file_stat.st_mode):
                raise PEExtractionError("PE input must be a regular file")
            if file_stat.st_size == 0:
                raise PEExtractionError("PE file is empty")
            if file_stat.st_size > MAX_PE_FILE_SIZE_BYTES:
                raise PEExtractionError("PE file exceeds the configured size limit")
            if os.read(descriptor, 2) != b"MZ":
                raise PEExtractionError("Invalid DOS MZ signature")
        finally:
            os.close(descriptor)
    except PEExtractionError:
        raise
    except OSError as exc:
        raise PEExtractionError(
            f"Cannot safely access PE input: {type(exc).__name__}"
        ) from exc

    return path


def _validate_parsed_pe_headers(pe) -> None:
    """Require the core headers needed for static PE feature extraction."""
    if getattr(pe, "DOS_HEADER", None) is None:
        raise PEExtractionError("Missing DOS header")
    if getattr(pe, "NT_HEADERS", None) is None:
        raise PEExtractionError("Missing NT headers")
    if getattr(pe, "FILE_HEADER", None) is None:
        raise PEExtractionError("Missing COFF file header")
    if getattr(pe, "OPTIONAL_HEADER", None) is None:
        raise PEExtractionError("Missing PE optional header")

    try:
        section_count = int(pe.FILE_HEADER.NumberOfSections)
    except (AttributeError, TypeError, ValueError) as exc:
        raise PEExtractionError("Invalid PE section count") from exc
    if section_count <= 0:
        raise PEExtractionError("PE must contain at least one section")


def extract_pe_features(file_path: str | Path) -> dict[str, int]:
    """Extract the versioned Chapter 04 feature vector using pefile."""
    path = _validate_pe_path(file_path)
    try:
        import pefile
    except ImportError as exc:
        raise PEExtractionError("PE parser dependency 'pefile' is unavailable") from exc

    pe = None
    try:
        pe = pefile.PE(str(path), fast_load=False)
        _validate_parsed_pe_headers(pe)

        optional = pe.OPTIONAL_HEADER
        resource_size = 0
        directory = getattr(optional, "DATA_DIRECTORY", []) or []
        if len(directory) > 2:
            resource_entry = directory[2]
            resource_size = int(resource_entry.Size)
            resource_rva = int(resource_entry.VirtualAddress)
            if resource_size < 0 or (resource_size > 0 and resource_rva == 0):
                raise PEExtractionError("Invalid PE resource directory")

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
        raise PEExtractionError(
            f"Malformed or unsupported PE file: {type(exc).__name__}"
        ) from exc
    finally:
        if pe is not None:
            pe.close()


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
        _validate_parsed_pe_headers(pe)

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
                raise PEExtractionError(
                    "Import descriptor contains a non-ASCII DLL name"
                ) from exc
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
                        raise PEExtractionError(
                            "Imported symbol name is not ASCII"
                        ) from exc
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

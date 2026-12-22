"""Versioned feature schema shared by PE extraction and model training."""

FEATURE_SCHEMA_VERSION = "pe-chapter04-v1"

# Keep this order synchronized with the dataset preparation and training code.
FEATURE_COLUMNS = (
    "AddressOfEntryPoint",
    "MajorLinkerVersion",
    "MajorImageVersion",
    "MajorOperatingSystemVersion",
    "DllCharacteristics",
    "SizeOfStackReserve",
    "NumberOfSections",
    "ResourceSize",
)

LABEL_COLUMN = "legitimate"
LEGITIMATE_LABEL = 1
MALICIOUS_LABEL = 0

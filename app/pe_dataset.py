# -*- coding: utf-8 -*-
"""
Chargement, validation et découpage reproductible (train/test) d'un jeu de
données PE (Portable Executable) étiqueté.

Deux usages :

1) DikeDataset (dépôt de binaires + labels, SANS features) :
       df, report = load_dike_labels("DikeDataset/labels", files_dir="DikeDataset/files")
       train_df, test_df = split_manifest(df, seed=42)

2) CSV de features PE déjà extraites (colonne "label" + features numériques) :
       df, report = load_pe_dataset("data/pe_features.csv", id_cols=["sha256"])
       X_train, X_test, y_train, y_test = split_dataset(df, seed=42)

Convention du projet, identique à generate_dataset.py : 0 = bénin, 1 = malveillant.
Ce module ne fait PAS d'extraction de features depuis des binaires PE.
"""
import os
import re
from dataclasses import dataclass, field

import pandas as pd
from sklearn.model_selection import train_test_split

DEFAULT_LABEL_COL = "label"
DEFAULT_SEED = 42
DEFAULT_TEST_SIZE = 0.2

# Étiquettes texte acceptées (insensibles à la casse), converties en 0/1.
LABEL_ALIASES = {
    "0": 0, "benign": 0, "legit": 0, "legitimate": 0, "clean": 0, "goodware": 0,
    "1": 1, "malware": 1, "malicious": 1, "phishing": 1, "bad": 1,
}


class DatasetError(ValueError):
    """Erreur de chargement, de validation ou de découpage du jeu de données."""


@dataclass
class LoadReport:
    """Résumé de ce qui a été nettoyé au chargement (rien n'est silencieux)."""
    rows_read: int = 0
    rows_kept: int = 0
    dropped_missing: int = 0
    dropped_duplicates: int = 0
    dropped_bad_label: int = 0
    dropped_columns: list = field(default_factory=list)
    class_counts: dict = field(default_factory=dict)


def _normalize_label(value):
    """Retourne 0 ou 1, ou None si l'étiquette est invalide."""
    if pd.isna(value):
        return None
    key = str(value).strip().lower()
    if key.endswith(".0"):  # "1.0" -> "1"
        key = key[:-2]
    return LABEL_ALIASES.get(key)


def load_pe_dataset(path, label_col=DEFAULT_LABEL_COL, id_cols=None,
                    max_bad_label_fraction=0.0):
    """Charge et valide un CSV de features PE.

    Args:
        path: chemin du fichier .csv.
        label_col: nom de la colonne d'étiquette.
        id_cols: colonnes d'identifiants (hash, nom de fichier...) à retirer
            des features pour éviter toute fuite d'information.
        max_bad_label_fraction: fraction maximale (0-1) de lignes à étiquette
            invalide tolérée (ces lignes sont alors écartées). 0 = tout
            refuser dès la première étiquette invalide.

    Returns:
        (DataFrame nettoyé avec label en 0/1, LoadReport)

    Raises:
        DatasetError: entrée invalide, absente, vide ou non supportée.
    """
    if not isinstance(path, (str, os.PathLike)):
        raise DatasetError("path must be a string or a path-like object")
    path = os.fspath(path)
    if not path.lower().endswith(".csv"):
        raise DatasetError(f"Unsupported file format (expected .csv): {path}")
    if not os.path.isfile(path):
        raise DatasetError(f"File not found: {path}")
    if os.path.getsize(path) == 0:
        raise DatasetError(f"File is empty: {path}")

    try:
        df = pd.read_csv(path)
    except pd.errors.EmptyDataError:
        raise DatasetError(f"File has no data: {path}") from None
    except (pd.errors.ParserError, UnicodeDecodeError) as exc:
        raise DatasetError(f"Malformed CSV: {exc}") from exc

    report = LoadReport(rows_read=len(df))
    if df.empty:
        raise DatasetError("Dataset has a header but no rows")
    if label_col not in df.columns:
        raise DatasetError(
            f"Missing label column '{label_col}' (found: {list(df.columns)})"
        )

    # 1) Colonnes d'identifiants -> retirées des features
    id_cols = list(id_cols or [])
    unknown = [c for c in id_cols if c not in df.columns]
    if unknown:
        raise DatasetError(f"id_cols not found in dataset: {unknown}")
    df = df.drop(columns=id_cols)
    report.dropped_columns = id_cols

    # 2) Étiquettes -> 0/1
    df[label_col] = df[label_col].map(_normalize_label)
    bad_label = df[label_col].isna()
    n_bad = int(bad_label.sum())
    if n_bad:
        if n_bad / len(df) > max_bad_label_fraction:
            raise DatasetError(
                f"{n_bad} row(s) have a missing or invalid label "
                f"(accepted: 0/1 or {sorted(k for k in LABEL_ALIASES if not k.isdigit())})"
            )
        df = df[~bad_label]
        report.dropped_bad_label = n_bad
    df[label_col] = df[label_col].astype(int)

    # 3) Features : doivent être numériques
    feature_cols = [c for c in df.columns if c != label_col]
    if not feature_cols:
        raise DatasetError("Dataset has no feature columns")
    non_numeric = [c for c in feature_cols
                   if not pd.api.types.is_numeric_dtype(df[c])
                   and not pd.api.types.is_bool_dtype(df[c])]
    if non_numeric:
        raise DatasetError(
            f"Non-numeric feature columns (use id_cols for identifiers): {non_numeric}"
        )

    # 4) Valeurs manquantes / doublons
    before = len(df)
    df = df.dropna()
    report.dropped_missing = before - len(df)
    before = len(df)
    df = df.drop_duplicates()
    report.dropped_duplicates = before - len(df)

    if df.empty:
        raise DatasetError("No usable rows left after cleaning")

    df = df.reset_index(drop=True)
    report.rows_kept = len(df)
    report.class_counts = {int(k): int(v) for k, v in
                           df[label_col].value_counts().sort_index().items()}
    return df, report


def _check_split_args(df, label_col, test_size):
    """Validations communes aux deux fonctions de split."""
    if not isinstance(df, pd.DataFrame):
        raise DatasetError("df must be a pandas DataFrame")
    if label_col not in df.columns:
        raise DatasetError(f"Missing label column '{label_col}'")
    if not isinstance(test_size, (int, float)) or isinstance(test_size, bool) \
            or not 0 < test_size < 1:
        raise DatasetError("test_size must be a number strictly between 0 and 1")

    counts = df[label_col].value_counts()
    if len(counts) < 2:
        raise DatasetError("Dataset must contain both classes (0 and 1)")
    if counts.min() < 2:
        raise DatasetError(
            "Each class needs at least 2 samples for a stratified split "
            f"(counts: {counts.to_dict()})"
        )

    n_test = int(round(len(df) * test_size))
    n_train = len(df) - n_test
    if n_test < len(counts) or n_train < len(counts):
        raise DatasetError(
            "Dataset too small for this test_size: each split needs at least "
            "one sample per class"
        )


def split_dataset(df, label_col=DEFAULT_LABEL_COL, test_size=DEFAULT_TEST_SIZE,
                  seed=DEFAULT_SEED):
    """Découpe en train/test, stratifié et reproductible (même seed = même split).

    Returns:
        X_train, X_test, y_train, y_test

    Raises:
        DatasetError: paramètres invalides ou classes trop petites.
    """
    _check_split_args(df, label_col, test_size)

    X = df.drop(columns=[label_col])
    y = df[label_col]
    return train_test_split(X, y, test_size=test_size,
                            random_state=seed, stratify=y)


def save_split(X_train, X_test, y_train, y_test, out_dir,
               label_col=DEFAULT_LABEL_COL):
    """Écrit train.csv et test.csv dans out_dir (pour figer un split partagé)."""
    os.makedirs(out_dir, exist_ok=True)
    train = X_train.assign(**{label_col: y_train})
    test = X_test.assign(**{label_col: y_test})
    train_path = os.path.join(out_dir, "train.csv")
    test_path = os.path.join(out_dir, "test.csv")
    train.to_csv(train_path, index=False)
    test.to_csv(test_path, index=False)
    return train_path, test_path


# ======================================================================
# DikeDataset (https://github.com/iosifache/DikeDataset)
# ----------------------------------------------------------------------
# Le dépôt ne contient PAS de features : labels/benign.csv et
# labels/malware.csv listent des échantillons (colonnes type, hash, malice,
# + scores de familles) et les binaires sont dans files/benign|malware/.
# On découpe donc la LISTE d'échantillons (hash + label) ; les features
# (ticket d'extraction) seront jointes plus tard par hash.
#
# IMPORTANT : malice et scores de familles sont des ÉTIQUETTES dérivées de
# VirusTotal. Ne jamais les utiliser comme features (fuite d'information).
# ======================================================================

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIKE_REQUIRED_COLS = ["type", "hash", "malice"]
DIKE_DEFAULT_PE_TYPE = 0          # à vérifier sur votre copie (voir docs)
DIKE_DEFAULT_MALICE_THRESHOLD = 0.4  # exemple donné dans le README de Dike


@dataclass
class DikeReport:
    """Résumé du chargement DikeDataset (rien n'est supprimé en silence)."""
    rows_read: int = 0
    type_counts: dict = field(default_factory=dict)   # avant filtrage PE
    dropped_non_pe: int = 0
    dropped_bad_hash: int = 0
    dropped_bad_malice: int = 0
    dropped_duplicates: int = 0
    dropped_conflicts: int = 0     # même hash dans benign ET malware
    dropped_missing_file: int = 0
    rows_kept: int = 0
    class_counts: dict = field(default_factory=dict)


def _read_dike_csv(path, source):
    if not os.path.isfile(path):
        raise DatasetError(f"Labels file not found: {path}")
    if os.path.getsize(path) == 0:
        raise DatasetError(f"Labels file is empty: {path}")
    try:
        df = pd.read_csv(path, dtype={"hash": str})
    except (pd.errors.EmptyDataError, pd.errors.ParserError,
            UnicodeDecodeError) as exc:
        raise DatasetError(f"Malformed labels file {path}: {exc}") from exc
    missing = [c for c in DIKE_REQUIRED_COLS if c not in df.columns]
    if missing:
        raise DatasetError(f"{path}: missing columns {missing}")
    df["source"] = source
    return df


def _find_sample(files_dir, source, sha256):
    """Chemin du fichier files/<source>/<sha256>[.ext], ou None."""
    folder = os.path.join(files_dir, source)
    if not os.path.isdir(folder):
        return None
    for name in os.listdir(folder):
        if name.lower().split(".")[0] == sha256:
            return os.path.join(folder, name)
    return None


def load_dike_labels(labels_dir, malice_threshold=DIKE_DEFAULT_MALICE_THRESHOLD,
                     pe_type=DIKE_DEFAULT_PE_TYPE, files_dir=None):
    """Construit la liste d'échantillons PE étiquetés depuis DikeDataset.

    Args:
        labels_dir: dossier contenant benign.csv et malware.csv.
        malice_threshold: label = 1 si malice > seuil, sinon 0 (0 <= seuil < 1).
        pe_type: valeur de la colonne `type` correspondant aux PE (les
            fichiers OLE sont écartés). None = ne pas filtrer.
        files_dir: dossier `files/` du dataset. S'il est fourni, une colonne
            `path` est ajoutée et les échantillons dont le fichier est
            absent sont écartés (et comptés dans le rapport).

    Returns:
        (DataFrame trié par hash avec hash, label, malice, source,
        scores de familles [, path] ; DikeReport)

    Raises:
        DatasetError: entrée invalide, fichiers absents/mal formés, ou plus
            aucun échantillon utilisable.
    """
    if not isinstance(labels_dir, (str, os.PathLike)):
        raise DatasetError("labels_dir must be a string or a path-like object")
    labels_dir = os.fspath(labels_dir)
    if not os.path.isdir(labels_dir):
        raise DatasetError(f"Labels directory not found: {labels_dir}")
    if isinstance(malice_threshold, bool) \
            or not isinstance(malice_threshold, (int, float)) \
            or not 0 <= malice_threshold < 1:
        raise DatasetError("malice_threshold must be a number in [0, 1)")
    if files_dir is not None and not os.path.isdir(os.fspath(files_dir)):
        raise DatasetError(f"Files directory not found: {files_dir}")

    df = pd.concat([
        _read_dike_csv(os.path.join(labels_dir, "benign.csv"), "benign"),
        _read_dike_csv(os.path.join(labels_dir, "malware.csv"), "malware"),
    ], ignore_index=True)
    report = DikeReport(rows_read=len(df))
    report.type_counts = {str(k): int(v) for k, v in
                          df["type"].value_counts(dropna=False).items()}

    # 1) Seulement les PE
    if pe_type is not None:
        keep = df["type"] == pe_type
        report.dropped_non_pe = int((~keep).sum())
        df = df[keep]

    # 2) Hash SHA-256 valide
    df = df.assign(hash=df["hash"].astype(str).str.strip().str.lower())
    ok = df["hash"].str.match(SHA256_RE)
    report.dropped_bad_hash = int((~ok).sum())
    df = df[ok]

    # 3) malice numérique dans [0, 1]
    df = df.assign(malice=pd.to_numeric(df["malice"], errors="coerce"))
    ok = df["malice"].between(0, 1)
    report.dropped_bad_malice = int((~ok).sum())
    df = df[ok]

    # 4) Même hash dans benign ET malware = ambigu -> on retire tous les exemplaires
    n_sources = df.groupby("hash")["source"].transform("nunique")
    conflict = n_sources > 1
    report.dropped_conflicts = int(conflict.sum())
    df = df[~conflict]

    # 5) Doublons exacts de hash
    before = len(df)
    df = df.drop_duplicates(subset="hash", keep="first")
    report.dropped_duplicates = before - len(df)

    # 6) Fichiers présents (optionnel)
    if files_dir is not None:
        files_dir = os.fspath(files_dir)
        paths = [_find_sample(files_dir, s, h)
                 for s, h in zip(df["source"], df["hash"])]
        df = df.assign(path=paths)
        found = df["path"].notna()
        report.dropped_missing_file = int((~found).sum())
        df = df[found]

    if df.empty:
        raise DatasetError("No usable PE samples left after cleaning")

    df = df.assign(label=(df["malice"] > malice_threshold).astype(int))
    # Tri par hash : le split ne dépend plus de l'ordre des lignes du CSV.
    df = df.sort_values("hash").reset_index(drop=True)
    first = ["hash", "label", "malice", "source"]
    df = df[first + [c for c in df.columns if c not in first]]

    report.rows_kept = len(df)
    report.class_counts = {int(k): int(v) for k, v in
                           df["label"].value_counts().sort_index().items()}
    return df, report


def split_manifest(df, label_col=DEFAULT_LABEL_COL, test_size=DEFAULT_TEST_SIZE,
                   seed=DEFAULT_SEED):
    """Split stratifié et reproductible d'une liste d'échantillons.

    Contrairement à split_dataset, retourne deux DataFrames COMPLETS
    (train_df, test_df) avec hash, label, etc. : ce sont des listes
    d'échantillons, pas des matrices de features.
    """
    _check_split_args(df, label_col, test_size)
    return train_test_split(df, test_size=test_size, random_state=seed,
                            stratify=df[label_col])


def save_manifest_split(train_df, test_df, out_dir):
    """Écrit train.csv et test.csv (listes d'échantillons) dans out_dir."""
    os.makedirs(out_dir, exist_ok=True)
    train_path = os.path.join(out_dir, "train.csv")
    test_path = os.path.join(out_dir, "test.csv")
    train_df.to_csv(train_path, index=False)
    test_df.to_csv(test_path, index=False)
    return train_path, test_path

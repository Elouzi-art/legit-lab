# -*- coding: utf-8 -*-
"""Tests de app/pe_dataset.py. Lancer depuis la racine : pytest"""
import os
import sys

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from pe_dataset import (  # noqa: E402
    DatasetError, load_pe_dataset, split_dataset, save_split,
)


def make_df(n_benign=60, n_malware=40, seed=0):
    """Jeu synthétique minimal imitant des features PE (aucun vrai fichier)."""
    rng = np.random.default_rng(seed)
    n = n_benign + n_malware
    return pd.DataFrame({
        "sha256": [f"hash{i}" for i in range(n)],
        "size": rng.integers(1_000, 5_000_000, n),
        "entropy": rng.uniform(0, 8, n).round(4),
        "num_sections": rng.integers(1, 12, n),
        "label": [0] * n_benign + [1] * n_malware,
    })


@pytest.fixture
def csv_path(tmp_path):
    p = tmp_path / "pe.csv"
    make_df().to_csv(p, index=False)
    return str(p)


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


# ---------- chargement : cas normaux ----------

def test_load_valid(csv_path):
    df, report = load_pe_dataset(csv_path, id_cols=["sha256"])
    assert len(df) == 100
    assert "sha256" not in df.columns
    assert set(df["label"].unique()) == {0, 1}
    assert report.rows_read == report.rows_kept == 100
    assert report.class_counts == {0: 60, 1: 40}
    assert report.dropped_columns == ["sha256"]


def test_load_text_labels(tmp_path):
    p = write(tmp_path, "t.csv",
              "size,label\n1,benign\n2,Malware\n3,BENIGN\n4,malicious\n")
    df, _ = load_pe_dataset(p)
    assert df["label"].tolist() == [0, 1, 0, 1]


def test_load_accepts_pathlike(tmp_path):
    p = tmp_path / "pe.csv"
    make_df().to_csv(p, index=False)
    df, _ = load_pe_dataset(p, id_cols=["sha256"])
    assert len(df) == 100


def test_missing_and_duplicates_are_dropped_and_reported(tmp_path):
    p = write(tmp_path, "d.csv",
              "size,entropy,label\n1,2.0,0\n1,2.0,0\n3,,1\n4,5.0,1\n")
    df, report = load_pe_dataset(p)
    assert len(df) == 2
    assert report.dropped_duplicates == 1
    assert report.dropped_missing == 1
    assert report.rows_read == 4


def test_bad_labels_tolerated_when_allowed(tmp_path):
    p = write(tmp_path, "b.csv", "size,label\n1,0\n2,1\n3,oops\n4,1\n5,0\n")
    df, report = load_pe_dataset(p, max_bad_label_fraction=0.5)
    assert len(df) == 4
    assert report.dropped_bad_label == 1


# ---------- chargement : échecs ----------

def test_file_not_found(tmp_path):
    with pytest.raises(DatasetError, match="not found"):
        load_pe_dataset(str(tmp_path / "nope.csv"))


@pytest.mark.parametrize("bad", [None, 123, ["a.csv"]])
def test_invalid_path_type(bad):
    with pytest.raises(DatasetError, match="path"):
        load_pe_dataset(bad)


def test_unsupported_extension(tmp_path):
    p = write(tmp_path, "data.exe", "MZ")
    with pytest.raises(DatasetError, match="Unsupported"):
        load_pe_dataset(p)


def test_empty_file(tmp_path):
    p = write(tmp_path, "e.csv", "")
    with pytest.raises(DatasetError, match="empty"):
        load_pe_dataset(p)


def test_header_only(tmp_path):
    p = write(tmp_path, "h.csv", "size,label\n")
    with pytest.raises(DatasetError, match="no rows"):
        load_pe_dataset(p)


def test_missing_label_column(tmp_path):
    p = write(tmp_path, "m.csv", "size,entropy\n1,2\n3,4\n")
    with pytest.raises(DatasetError, match="Missing label column"):
        load_pe_dataset(p)


def test_custom_label_column(tmp_path):
    p = write(tmp_path, "c.csv", "size,is_malware\n1,0\n2,1\n")
    df, _ = load_pe_dataset(p, label_col="is_malware")
    assert df["is_malware"].tolist() == [0, 1]


def test_invalid_labels_rejected_by_default(tmp_path):
    p = write(tmp_path, "i.csv", "size,label\n1,0\n2,7\n")
    with pytest.raises(DatasetError, match="invalid label"):
        load_pe_dataset(p)


def test_missing_label_value_rejected(tmp_path):
    p = write(tmp_path, "n.csv", "size,label\n1,0\n2,\n")
    with pytest.raises(DatasetError, match="invalid label"):
        load_pe_dataset(p)


def test_non_numeric_feature_rejected(tmp_path):
    p = write(tmp_path, "s.csv", "name,size,label\na.exe,1,0\nb.exe,2,1\n")
    with pytest.raises(DatasetError, match="Non-numeric"):
        load_pe_dataset(p)


def test_unknown_id_col(csv_path):
    with pytest.raises(DatasetError, match="id_cols"):
        load_pe_dataset(csv_path, id_cols=["nope"])


def test_no_feature_columns(tmp_path):
    p = write(tmp_path, "f.csv", "label\n0\n1\n")
    with pytest.raises(DatasetError, match="no feature"):
        load_pe_dataset(p)


def test_all_rows_dropped(tmp_path):
    p = write(tmp_path, "a.csv", "size,label\n,0\n,1\n")
    with pytest.raises(DatasetError, match="No usable rows"):
        load_pe_dataset(p)


def test_malformed_csv(tmp_path):
    p = write(tmp_path, "x.csv", 'a,b,label\n1,2,0\n"unterminated,3,1,9,9\n')
    with pytest.raises(DatasetError):
        load_pe_dataset(p)


# ---------- split : cas normaux ----------

def test_split_sizes_and_columns():
    df = make_df().drop(columns=["sha256"])
    X_tr, X_te, y_tr, y_te = split_dataset(df, test_size=0.2)
    assert len(X_te) == 20 and len(X_tr) == 80
    assert "label" not in X_tr.columns
    assert len(X_tr) == len(y_tr) and len(X_te) == len(y_te)


def test_split_is_reproducible_with_same_seed():
    df = make_df().drop(columns=["sha256"])
    a = split_dataset(df, seed=42)
    b = split_dataset(df, seed=42)
    for x, y in zip(a, b):
        pd.testing.assert_index_equal(x.index, y.index)


def test_split_differs_with_other_seed():
    df = make_df().drop(columns=["sha256"])
    a = split_dataset(df, seed=1)[1].index
    b = split_dataset(df, seed=2)[1].index
    assert not a.equals(b)


def test_split_is_stratified():
    df = make_df(n_benign=80, n_malware=20).drop(columns=["sha256"])
    _, _, y_tr, y_te = split_dataset(df, test_size=0.25)
    assert y_tr.mean() == pytest.approx(0.2, abs=0.02)
    assert y_te.mean() == pytest.approx(0.2, abs=0.02)


def test_no_overlap_between_train_and_test():
    df = make_df().drop(columns=["sha256"])
    X_tr, X_te, _, _ = split_dataset(df)
    assert set(X_tr.index).isdisjoint(set(X_te.index))
    assert len(X_tr) + len(X_te) == len(df)


def test_save_split_roundtrip(tmp_path):
    df = make_df().drop(columns=["sha256"])
    parts = split_dataset(df)
    train_p, test_p = save_split(*parts, out_dir=str(tmp_path / "out"))
    assert len(pd.read_csv(train_p)) == len(parts[0])
    assert len(pd.read_csv(test_p)) == len(parts[1])
    assert "label" in pd.read_csv(train_p).columns


# ---------- split : échecs ----------

def test_split_single_class():
    df = pd.DataFrame({"size": [1, 2, 3, 4], "label": [0, 0, 0, 0]})
    with pytest.raises(DatasetError, match="both classes"):
        split_dataset(df)


def test_split_class_with_one_sample():
    df = pd.DataFrame({"size": range(10), "label": [0] * 9 + [1]})
    with pytest.raises(DatasetError, match="at least 2"):
        split_dataset(df)


@pytest.mark.parametrize("bad", [0, 1, -0.1, 1.5, "0.2", None, True])
def test_split_invalid_test_size(bad):
    with pytest.raises(DatasetError, match="test_size"):
        split_dataset(make_df().drop(columns=["sha256"]), test_size=bad)


def test_split_dataset_too_small_for_test_size():
    df = pd.DataFrame({"size": range(4), "label": [0, 0, 1, 1]})
    with pytest.raises(DatasetError, match="too small"):
        split_dataset(df, test_size=0.1)


def test_split_not_a_dataframe():
    with pytest.raises(DatasetError, match="DataFrame"):
        split_dataset([1, 2, 3])


def test_split_missing_label_column():
    with pytest.raises(DatasetError, match="Missing label column"):
        split_dataset(pd.DataFrame({"size": [1, 2]}))


# ======================================================================
# DikeDataset
# ======================================================================
from pe_dataset import load_dike_labels, split_manifest, save_manifest_split  # noqa: E402

HEADER = "type,hash,malice,generic,trojan,ransomware,worm,backdoor,spyware,rootkit,encrypter,downloader"


def h(i):
    """Faux SHA-256 valide (64 hex)."""
    return f"{i:064x}"


def row(i, malice, typ=0):
    return f"{typ},{h(i)},{malice},0.5,0.5,0,0,0,0,0,0,0"


@pytest.fixture
def dike_dir(tmp_path):
    d = tmp_path / "labels"
    d.mkdir()
    benign = [row(i, 0.0) for i in range(1, 31)]
    malware = [row(i, 0.88) for i in range(101, 121)]
    (d / "benign.csv").write_text(HEADER + "\n" + "\n".join(benign) + "\n")
    (d / "malware.csv").write_text(HEADER + "\n" + "\n".join(malware) + "\n")
    return d


def write_dike(d, benign_rows, malware_rows, header=HEADER):
    (d / "benign.csv").write_text(header + "\n" + "\n".join(benign_rows) + "\n")
    (d / "malware.csv").write_text(header + "\n" + "\n".join(malware_rows) + "\n")


def test_dike_load_ok(dike_dir):
    df, rep = load_dike_labels(dike_dir)
    assert len(df) == 50
    assert rep.class_counts == {0: 30, 1: 20}
    assert list(df.columns[:4]) == ["hash", "label", "malice", "source"]
    assert df["hash"].is_monotonic_increasing  # trié par hash
    assert set(df.loc[df.label == 1, "source"]) == {"malware"}


def test_dike_threshold_changes_label(tmp_path):
    write_dike(tmp_path, [row(1, 0.0), row(2, 0.1), row(3, 0.0)],
               [row(10, 0.45), row(11, 0.9), row(12, 0.9)])
    low, _ = load_dike_labels(tmp_path, malice_threshold=0.4)
    high, _ = load_dike_labels(tmp_path, malice_threshold=0.5)
    assert low.set_index("hash").loc[h(10), "label"] == 1
    assert high.set_index("hash").loc[h(10), "label"] == 0


def test_dike_filters_non_pe_and_reports(tmp_path):
    write_dike(tmp_path, [row(1, 0), row(2, 0), row(3, 0, typ=1)],
               [row(10, 0.9), row(11, 0.9), row(12, 0.9, typ=1)])
    df, rep = load_dike_labels(tmp_path)
    assert len(df) == 4
    assert rep.dropped_non_pe == 2
    assert rep.type_counts == {"0": 4, "1": 2}
    df_all, _ = load_dike_labels(tmp_path, pe_type=None)
    assert len(df_all) == 6


def test_dike_bad_hash_and_bad_malice_dropped(tmp_path):
    write_dike(tmp_path,
               [row(1, 0), row(2, 0), "0,not-a-hash,0,0,0,0,0,0,0,0,0,0"],
               [row(10, 0.9), row(11, 0.9), row(12, 1.7), row(13, "abc")])
    df, rep = load_dike_labels(tmp_path)
    assert rep.dropped_bad_hash == 1
    assert rep.dropped_bad_malice == 2
    assert len(df) == 4


def test_dike_conflicting_hash_removed(tmp_path):
    write_dike(tmp_path, [row(1, 0), row(2, 0), row(5, 0)],
               [row(10, 0.9), row(11, 0.9), row(5, 0.9)])
    df, rep = load_dike_labels(tmp_path)
    assert h(5) not in set(df["hash"])
    assert rep.dropped_conflicts == 2


def test_dike_duplicate_hash_removed(tmp_path):
    write_dike(tmp_path, [row(1, 0), row(1, 0), row(2, 0)],
               [row(10, 0.9), row(11, 0.9)])
    df, rep = load_dike_labels(tmp_path)
    assert rep.dropped_duplicates == 1
    assert df["hash"].is_unique


def test_dike_uppercase_hash_normalized(tmp_path):
    upper = f"0,{h(255).upper()},0,0,0,0,0,0,0,0,0,0"
    write_dike(tmp_path, [upper, row(2, 0)], [row(10, 0.9), row(11, 0.9)])
    df, _ = load_dike_labels(tmp_path)
    assert h(255) in set(df["hash"])


def test_dike_files_dir_adds_path_and_drops_missing(tmp_path):
    labels = tmp_path / "labels"
    labels.mkdir()
    write_dike(labels, [row(1, 0), row(2, 0)], [row(10, 0.9), row(11, 0.9)])
    files = tmp_path / "files"
    (files / "benign").mkdir(parents=True)
    (files / "malware").mkdir()
    (files / "benign" / h(1)).write_bytes(b"MZ")
    (files / "benign" / (h(2) + ".exe")).write_bytes(b"MZ")
    (files / "malware" / h(10)).write_bytes(b"MZ")
    # h(11) : fichier absent
    df, rep = load_dike_labels(labels, files_dir=files)
    assert len(df) == 3
    assert rep.dropped_missing_file == 1
    assert df["path"].notna().all()


def test_dike_input_order_does_not_change_split(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(); b.mkdir()
    ben = [row(i, 0) for i in range(1, 31)]
    mal = [row(i, 0.9) for i in range(101, 121)]
    write_dike(a, ben, mal)
    write_dike(b, ben[::-1], mal[::-1])
    tr_a, te_a = split_manifest(load_dike_labels(a)[0], seed=42)
    tr_b, te_b = split_manifest(load_dike_labels(b)[0], seed=42)
    assert set(te_a["hash"]) == set(te_b["hash"])
    assert set(tr_a["hash"]) == set(tr_b["hash"])


# ---------- Dike : échecs ----------

def test_dike_labels_dir_not_found(tmp_path):
    with pytest.raises(DatasetError, match="not found"):
        load_dike_labels(tmp_path / "nope")


@pytest.mark.parametrize("bad", [None, 5])
def test_dike_bad_dir_type(bad):
    with pytest.raises(DatasetError, match="labels_dir"):
        load_dike_labels(bad)


def test_dike_missing_csv(tmp_path):
    (tmp_path / "benign.csv").write_text(HEADER + "\n" + row(1, 0) + "\n")
    with pytest.raises(DatasetError, match="not found"):
        load_dike_labels(tmp_path)


def test_dike_empty_csv(tmp_path):
    (tmp_path / "benign.csv").write_text("")
    (tmp_path / "malware.csv").write_text(HEADER + "\n" + row(1, 0.9) + "\n")
    with pytest.raises(DatasetError, match="empty"):
        load_dike_labels(tmp_path)


def test_dike_missing_required_column(tmp_path):
    write_dike(tmp_path, ["0," + h(1)], ["0," + h(2)], header="type,hash")
    with pytest.raises(DatasetError, match="missing columns"):
        load_dike_labels(tmp_path)


@pytest.mark.parametrize("bad", [-0.1, 1, 1.5, "0.4", None, True])
def test_dike_invalid_threshold(dike_dir, bad):
    with pytest.raises(DatasetError, match="malice_threshold"):
        load_dike_labels(dike_dir, malice_threshold=bad)


def test_dike_files_dir_not_found(dike_dir, tmp_path):
    with pytest.raises(DatasetError, match="Files directory"):
        load_dike_labels(dike_dir, files_dir=tmp_path / "nope")


def test_dike_no_pe_left(tmp_path):
    write_dike(tmp_path, [row(1, 0, typ=1)], [row(2, 0.9, typ=1)])
    with pytest.raises(DatasetError, match="No usable"):
        load_dike_labels(tmp_path)


# ---------- split_manifest ----------

def test_manifest_split_stratified_reproducible_and_disjoint(dike_dir):
    df, _ = load_dike_labels(dike_dir)
    tr, te = split_manifest(df, test_size=0.2, seed=42)
    tr2, te2 = split_manifest(df, test_size=0.2, seed=42)
    assert list(te["hash"]) == list(te2["hash"])
    assert set(tr["hash"]).isdisjoint(set(te["hash"]))
    assert len(tr) + len(te) == len(df)
    assert te["label"].mean() == pytest.approx(df["label"].mean(), abs=0.05)
    assert "hash" in tr.columns  # liste d'échantillons complète


def test_manifest_split_single_class(tmp_path):
    write_dike(tmp_path, [row(1, 0), row(2, 0), row(3, 0)],
               [row(10, 0.01), row(11, 0.02)])  # sous le seuil -> label 0
    df, _ = load_dike_labels(tmp_path)
    with pytest.raises(DatasetError, match="both classes"):
        split_manifest(df)


def test_save_manifest_split(dike_dir, tmp_path):
    df, _ = load_dike_labels(dike_dir)
    tr, te = split_manifest(df)
    p_tr, p_te = save_manifest_split(tr, te, str(tmp_path / "out"))
    assert len(pd.read_csv(p_tr)) == len(tr)
    assert len(pd.read_csv(p_te)) == len(te)
    assert "hash" in pd.read_csv(p_tr).columns

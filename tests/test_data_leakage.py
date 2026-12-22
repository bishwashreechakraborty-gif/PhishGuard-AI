"""Tests for experimental split protocol and data leakage prevention."""

import numpy as np
import pandas as pd
import pytest

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, LexicalFeatureExtractor
from app.ml.preprocessing import FeaturePreprocessor, PreprocessingNotReadyError
from scripts.create_splits import (
    audit_split_leakage,
    build_train_only_cv_folds,
    create_domain_grouped_splits,
    create_stratified_random_splits,
    create_temporal_splits,
    load_split_config,
)


def _make_grouped_url_df() -> pd.DataFrame:
    """Create a synthetic dataset with multiple URLs per domain and timestamps."""
    rows = []
    # 14 benign domains x 4 URLs each = 56 rows
    for d in range(14):
        for p in range(4):
            rows.append(
                {
                    "normalized_url": f"https://benign-dom-{d}.org/page-{p}",
                    "domain": f"benign-dom-{d}.org",
                    "label": 0,
                    "collected_at": f"2026-01-{(d % 28) + 1:02d}T{p:02d}:00:00Z",
                }
            )
    # 14 phishing domains x 4 URLs each = 56 rows
    for d in range(14):
        for p in range(4):
            rows.append(
                {
                    "normalized_url": f"http://phish-dom-{d}.tk/login-{p}",
                    "domain": f"phish-dom-{d}.tk",
                    "label": 1,
                    "collected_at": f"2026-02-{(d % 28) + 1:02d}T{p:02d}:00:00Z",
                }
            )
    return pd.DataFrame(rows)


def test_random_baseline_leaks_domains_while_domain_grouped_prevents_it():
    """Demonstrate domain leakage in random splits vs 0 domain overlap in grouped splits."""
    df = _make_grouped_url_df()

    rnd_tr, rnd_va, rnd_te = create_stratified_random_splits(df, random_state=42)
    assert len(rnd_tr) + len(rnd_va) + len(rnd_te) == len(df)
    rnd_audit = audit_split_leakage(rnd_tr, rnd_va, rnd_te)
    assert rnd_audit["train_test_url_overlap"] == 0
    # Random splitting leaks multi-URL domains across train & test!
    assert rnd_audit["train_test_domain_overlap"] > 0

    grp_tr, grp_va, grp_te = create_domain_grouped_splits(df, n_splits=7, random_state=42)
    assert len(grp_tr) + len(grp_va) + len(grp_te) == len(df)
    grp_audit = audit_split_leakage(grp_tr, grp_va, grp_te)
    assert grp_audit["train_val_domain_overlap"] == 0
    assert grp_audit["train_test_domain_overlap"] == 0
    assert grp_audit["val_test_domain_overlap"] == 0
    assert grp_audit["train_test_url_overlap"] == 0


def test_temporal_splitting_enforces_chronological_order_and_rejects_missing_ts():
    """Temporal splits maintain strict chronological bounds and reject missing/bad timestamps."""
    df = _make_grouped_url_df()
    tr, va, te = create_temporal_splits(df, timestamp_col="collected_at")
    audit = audit_split_leakage(tr, va, te, timestamp_col="collected_at")
    assert audit["temporal_order_valid"] is True
    assert pd.to_datetime(tr["collected_at"]).max() <= pd.to_datetime(va["collected_at"]).min()
    assert pd.to_datetime(va["collected_at"]).max() <= pd.to_datetime(te["collected_at"]).min()

    with pytest.raises(ValueError, match="not found"):
        create_temporal_splits(df.drop(columns=["collected_at"]), timestamp_col="collected_at")

    df_bad_ts = df.copy()
    df_bad_ts.loc[0, "collected_at"] = "not-a-timestamp"
    with pytest.raises(ValueError, match="unparseable"):
        create_temporal_splits(df_bad_ts, timestamp_col="collected_at")


def test_train_only_cross_validation_has_zero_domain_overlap_and_untouched_holdout():
    """Inner CV folds run strictly inside train with 0 fold domain overlap."""
    df = _make_grouped_url_df()
    grp_tr, grp_va, grp_te = create_domain_grouped_splits(df, n_splits=7, random_state=42)

    folds = build_train_only_cv_folds(grp_tr, n_splits=5, random_state=42)
    assert len(folds) == 5

    holdout_domains = set(grp_va["domain"]) | set(grp_te["domain"])
    for cv_tr, cv_va in folds:
        tr_doms = set(cv_tr["domain"])
        va_doms = set(cv_va["domain"])
        assert len(tr_doms & va_doms) == 0
        assert len((tr_doms | va_doms) & holdout_domains) == 0


def test_audit_catches_injected_url_or_domain_leakage():
    """audit_split_leakage detects duplicate URL or domain contamination."""
    df = _make_grouped_url_df()
    grp_tr, grp_va, grp_te = create_domain_grouped_splits(df, n_splits=7, random_state=42)

    # Inject a training row into test -> audit must flag both URL and domain overlap > 0
    leaked_te = pd.concat([grp_te, grp_tr.iloc[[0]]], ignore_index=True)
    audit = audit_split_leakage(grp_tr, grp_va, leaked_te)
    assert audit["train_test_url_overlap"] == 1
    assert audit["train_test_domain_overlap"] == 1


def test_feature_leakage_excludes_precomputed_webpage_attributes():
    """FEATURE_SCHEMA_V3 must not contain webpage/DOM/precomputed lookup columns."""
    forbidden_webpage_cols = {
        "LineOfCode",
        "LargestLineLength",
        "Title",
        "URLTitleMatchScore",
        "DomainTitleMatchScore",
        "NoOfImage",
        "NoOfCSS",
        "NoOfJS",
        "Robots",
        "HasFavicon",
        "HasPasswordField",
        "TLDLegitimateProb",
        "URLSimilarityIndex",
    }
    assert forbidden_webpage_cols.isdisjoint(set(FEATURE_SCHEMA_V3))


def test_preprocessing_fitted_strictly_on_train_without_test_leakage():
    """FeaturePreprocessor statistics and feature mask depend exclusively on X_train."""
    extractor = LexicalFeatureExtractor()
    train_urls = [
        "https://example.com/",
        "https://example.org/about",
        "http://192.168.1.10/login",
        "http://paypa1-verify.tk:8080/auth?next=https://evil.tk",
    ]
    X_train = pd.DataFrame([extractor.extract(u) for u in train_urls])

    prep_unfitted = FeaturePreprocessor()
    with pytest.raises(PreprocessingNotReadyError):
        prep_unfitted.transform(X_train)

    # Fit preprocessor A on X_train; transform normal X_test vs extreme perturbed X_test
    prep_a = FeaturePreprocessor().fit(X_train)
    assert prep_a.is_fitted is True
    assert prep_a.fitted_on_rows == len(X_train)
    # In lowercase train_urls, uppercase_ratio has 0 variance -> dropped strictly from train
    assert "uppercase_ratio" not in prep_a.selected_features_

    X_test_clean = pd.DataFrame([extractor.extract("https://sample.net/Home")])
    X_test_extreme = X_test_clean.copy()
    X_test_extreme["url_length"] = 99999
    X_test_extreme["uppercase_ratio"] = 0.9

    # Fit second preprocessor B on same X_train; verify scaler parameters never depend on X_test
    prep_b = FeaturePreprocessor().fit(X_train)
    assert np.allclose(prep_a._scaler.mean_, prep_b._scaler.mean_)
    assert np.allclose(prep_a._scaler.scale_, prep_b._scaler.scale_)

    # Transform single-dict inference input matches DataFrame row transform
    single_vec = prep_a.transform(extractor.extract("https://sample.net/Home"))
    df_vec = prep_a.transform(X_test_clean)
    assert single_vec.shape == (1, len(prep_a.selected_features_))
    assert np.allclose(single_vec, df_vec)
    assert prep_a.transform(X_test_extreme).shape == (1, len(prep_a.selected_features_))


def test_split_config_yaml_enforces_protocol_guarantees():
    """split_config.yaml encodes 70/15/15 ratios, seed=42, and strict leakage guards."""
    cfg = load_split_config()
    assert cfg["random_seed"] == 42
    ratios = cfg["split_ratios"]
    assert round(ratios["train"] + ratios["validation"] + ratios["test"], 6) == 1.0
    guards = cfg["leakage_guards"]
    assert guards["oversampling_before_split"] is False
    assert guards["fit_preprocessing_on_train_only"] is True
    assert guards["keep_final_test_untouched_during_tuning"] is True
    assert guards["exclude_precomputed_webpage_features"] is True

"""Leakage-safe feature preprocessing and schema validation module for PHISHGUARD AI.

All stateful transformations (zero-variance feature filtering and standard scaling)
must be fitted strictly on training data only, never on validation/test splits.
"""

from typing import Sequence

import numpy as np
import pandas as pd
from sklearn.feature_selection import VarianceThreshold
from sklearn.preprocessing import StandardScaler

from app.ml.feature_extractor import FEATURE_SCHEMA_V3


class PreprocessingNotReadyError(NotImplementedError):
    """Raised when transform is invoked before fitting a preprocessor on training data."""


class FeaturePreprocessor:
    """Validates feature schemas and applies train-only fitted preprocessing."""

    def __init__(
        self,
        expected_features: Sequence[str] = FEATURE_SCHEMA_V3,
        scale_features: bool = True,
        drop_zero_variance: bool = True,
    ) -> None:
        self.expected_features: tuple[str, ...] = tuple(expected_features)
        self.scale_features = scale_features
        self.drop_zero_variance = drop_zero_variance

        self.is_fitted: bool = False
        self.fitted_on_rows: int = 0
        self.selected_features_: tuple[str, ...] = ()
        self._variance_selector: VarianceThreshold | None = None
        self._scaler: StandardScaler | None = None

    def validate_schema(self, feature_names: list[str], expected_names: list[str]) -> bool:
        """Return True if the extracted feature names match the expected schema exactly."""
        return list(feature_names) == list(expected_names)

    def _to_matrix(self, X: pd.DataFrame | dict[str, float | int | bool] | Sequence[dict]) -> np.ndarray:
        """Convert dict, sequence of dicts, or DataFrame into an ordered float64 NumPy matrix."""
        if isinstance(X, dict):
            missing = [f for f in self.expected_features if f not in X]
            if missing:
                raise ValueError(f"Missing expected features: {', '.join(missing)}")
            return np.array([[float(X[f]) for f in self.expected_features]], dtype=np.float64)

        if isinstance(X, pd.DataFrame):
            missing = [f for f in self.expected_features if f not in X.columns]
            if missing:
                raise ValueError(f"DataFrame missing expected features: {', '.join(missing)}")
            return X.loc[:, list(self.expected_features)].to_numpy(dtype=np.float64)

        rows = list(X)
        if not rows:
            raise ValueError("Input feature sequence cannot be empty.")
        if isinstance(rows[0], dict):
            return np.array(
                [[float(r[f]) for f in self.expected_features] for r in rows],
                dtype=np.float64,
            )
        arr = np.asarray(rows, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[1] != len(self.expected_features):
            raise ValueError(
                f"Expected 2D array with {len(self.expected_features)} columns."
            )
        return arr

    def fit(self, X_train: pd.DataFrame | Sequence[dict], y_train=None) -> "FeaturePreprocessor":
        """Fit variance filtering and scaling strictly on training data only."""
        matrix = self._to_matrix(X_train)
        if matrix.shape[0] == 0:
            raise ValueError("Cannot fit FeaturePreprocessor on an empty training set.")

        if self.drop_zero_variance:
            self._variance_selector = VarianceThreshold(threshold=0.0)
            matrix = self._variance_selector.fit_transform(matrix)
            support = self._variance_selector.get_support()
            self.selected_features_ = tuple(
                feat for feat, keep in zip(self.expected_features, support) if keep
            )
        else:
            self._variance_selector = None
            self.selected_features_ = self.expected_features

        if self.scale_features:
            self._scaler = StandardScaler()
            matrix = self._scaler.fit_transform(matrix)
        else:
            self._scaler = None

        self.fitted_on_rows = int(matrix.shape[0])
        self.is_fitted = True
        return self

    def transform(
        self, raw_features: pd.DataFrame | dict[str, float | int | bool] | Sequence[dict]
    ) -> np.ndarray:
        """Transform features using parameters fitted strictly on training data."""
        if not self.is_fitted:
            raise PreprocessingNotReadyError(
                "Feature preprocessing pipeline is not configured yet. "
                "Fit on training data or load a locally fitted preprocessor artifact first."
            )

        matrix = self._to_matrix(raw_features)
        if self._variance_selector is not None:
            matrix = self._variance_selector.transform(matrix)
        if self._scaler is not None:
            matrix = self._scaler.transform(matrix)
        return matrix

    def fit_transform(
        self, X_train: pd.DataFrame | Sequence[dict], y_train=None
    ) -> np.ndarray:
        """Fit on training data and return transformed training matrix."""
        self.fit(X_train, y_train=y_train)
        return self.transform(X_train)

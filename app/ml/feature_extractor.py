"""Offline URL lexical feature extraction boundary for PHISHGUARD AI.

Feature extraction will compute lexical and structural properties directly from
a submitted URL string without fetching or visiting the target website.
"""


class FeatureExtractionNotReadyError(NotImplementedError):
    """Raised when lexical feature extraction is invoked before implementation."""


class LexicalFeatureExtractor:
    """Boundary class for deterministic offline URL lexical feature extraction."""

    schema_version: str = "0.0.0-uninitialized"

    def extract(self, url: str) -> dict[str, float | int | bool]:
        """Extract lexical features from a validated URL string.

        This method will be implemented after feature definitions are finalized
        in FEATURE_DICTIONARY.md to guarantee training/inference parity.
        """
        raise FeatureExtractionNotReadyError(
            "Offline lexical feature extraction is not implemented yet. "
            "Complete the feature engineering phase before extracting URL features."
        )

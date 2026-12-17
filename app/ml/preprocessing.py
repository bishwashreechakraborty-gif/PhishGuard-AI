"""Feature preprocessing and schema validation boundary for PHISHGUARD AI."""


class PreprocessingNotReadyError(NotImplementedError):
    """Raised when preprocessing is invoked before pipeline initialization."""


class FeaturePreprocessor:
    """Boundary class for validating feature schemas and transforming inputs."""

    def validate_schema(self, feature_names: list[str], expected_names: list[str]) -> bool:
        """Return True if the extracted feature names match the expected schema."""
        return list(feature_names) == list(expected_names)

    def transform(self, raw_features: dict[str, float | int | bool]):
        """Transform raw lexical features using a locally saved preprocessor."""
        raise PreprocessingNotReadyError(
            "Feature preprocessing pipeline is not configured yet. "
            "A locally fitted preprocessor artifact is required."
        )

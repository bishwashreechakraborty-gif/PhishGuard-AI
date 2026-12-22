"""Machine learning module boundaries for PHISHGUARD AI.

All classification must use locally trained models and offline lexical feature
extraction. No external AI or hosted prediction APIs are permitted.
"""

from app.ml.feature_extractor import (
    FEATURE_SCHEMA_V1,
    FEATURE_SCHEMA_V2,
    FEATURE_SCHEMA_V3,
    FEATURE_SCHEMA_VERSION,
    LexicalFeatureExtractor,
)
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor, PreprocessingNotReadyError

__all__ = [
    "FEATURE_SCHEMA_V1",
    "FEATURE_SCHEMA_V2",
    "FEATURE_SCHEMA_V3",
    "FEATURE_SCHEMA_VERSION",
    "LexicalFeatureExtractor",
    "LocalModelLoader",
    "ModelNotTrainedError",
    "FeaturePreprocessor",
    "PreprocessingNotReadyError",
]

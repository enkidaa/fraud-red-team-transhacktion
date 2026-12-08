"""Risk score = max(Random Forest fraud probability, One-Class SVM anomaly score).

- Random Forest (supervised): catches fraud patterns we have examples of.
- One-Class SVM (trained on normal payments only): flags anything unlike the user base, even unseen attacks.
Two thresholds turn the score into allow / confirm / block.
"""
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_recall_curve
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, RobustScaler
from sklearn.svm import OneClassSVM

from guardian.features import CATEGORICAL, FEATURES, NUMERIC


def _preprocessor():
    # RobustScaler: amounts have heavy outliers (same choice as in the NEO project)
    return ColumnTransformer([("num", RobustScaler(), NUMERIC),
                              ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL)])


@dataclass
class RiskModel:
    rf: Pipeline
    ocsvm: Pipeline
    oc_scale: float
    t_low: float = 0.3
    t_high: float = 0.8

    def components(self, X: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        X = X[FEATURES]
        rf = self.rf.predict_proba(X)[:, 1]
        # 0 inside the "normal" boundary, rising towards 1 the further outside it
        outside = np.maximum(-self.ocsvm.decision_function(X), 0)
        return rf, 1 - np.exp(-outside / self.oc_scale)

    def score(self, X: pd.DataFrame) -> np.ndarray:
        return np.maximum(*self.components(X))

    def decide(self, risk: float, strictness: float = 1.0) -> str:
        """strictness < 1 lowers both thresholds (e.g. for AI-agent payments)."""
        if risk >= self.t_high * strictness:
            return "block"
        return "confirm" if risk >= self.t_low * strictness else "allow"


def fit(train: pd.DataFrame, seed: int = 0, ocsvm_max_samples: int = 5000) -> RiskModel:
    X, y = train[FEATURES], train["label"]
    rf = Pipeline([("prep", _preprocessor()),
                   ("clf", RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced",
                                                  n_jobs=-1, random_state=seed))]).fit(X, y)
    normal = X[y == 0]
    if len(normal) > ocsvm_max_samples:  # OC-SVM training is O(n^2)
        normal = normal.sample(ocsvm_max_samples, random_state=seed)
    oc = Pipeline([("prep", _preprocessor()),
                   ("clf", OneClassSVM(kernel="rbf", gamma="scale", nu=0.02))]).fit(normal)
    scale = float(np.std(oc.decision_function(normal))) or 1.0
    return RiskModel(rf, oc, scale)


def tune_thresholds(model: RiskModel, val: pd.DataFrame, min_recall: float = 0.98,
                    min_precision: float = 0.95) -> None:
    """t_low: highest cut that still sends >= min_recall of frauds to confirm/block.
    t_high: lowest cut where what we block is >= min_precision fraud."""
    precision, recall, thresholds = precision_recall_curve(val["label"], model.score(val))
    precision, recall = precision[:-1], recall[:-1]  # last PR point has no threshold
    ok_recall = thresholds[recall >= min_recall]
    model.t_low = float(ok_recall.max()) if len(ok_recall) else float(thresholds.min())
    ok_precision = thresholds[precision >= min_precision]
    model.t_high = float(max(ok_precision.min(), model.t_low)) if len(ok_precision) else max(model.t_low, 0.9)

"""Train the risk model on synthetic data, tune thresholds, save it.

Run: python -m guardian.train
"""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from data.generate import generate
from guardian.features import build_features
from guardian.risk_model import RiskModel, fit, tune_thresholds

MODEL_PATH = Path("models/risk_model.joblib")


def train(n_users: int = 50, seed: int = 0) -> tuple[RiskModel, pd.DataFrame]:
    """Returns the model and a test-set report: share of normal/fraud payments per decision."""
    df = build_features(generate(n_users=n_users, seed=seed))
    # split by user: test users are never seen in training, like new customers
    users = np.random.default_rng(seed).permutation(df["user_id"].unique())
    n = len(users)
    parts = np.split(users, [int(n * 0.6), int(n * 0.8)])
    train_df, val_df, test_df = (df[df["user_id"].isin(p)] for p in parts)

    model = fit(train_df, seed=seed)
    tune_thresholds(model, val_df)

    decisions = [model.decide(r) for r in model.score(test_df)]
    report = pd.crosstab(test_df["label"].map({0: "normal", 1: "fraud"}), pd.Series(decisions, index=test_df.index),
                         normalize="index").reindex(columns=["allow", "confirm", "block"], fill_value=0.0)
    return model, report


if __name__ == "__main__":
    model, report = train()
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"Thresholds: confirm >= {model.t_low:.3f}, block >= {model.t_high:.3f}")
    print("Test set (unseen users), share of payments per decision:")
    print(report.round(3))
    print(f"Saved {MODEL_PATH}")

"""Feature engineering shared by training and live checks, so both see the same numbers."""
import numpy as np
import pandas as pd

HOME_COUNTRY = "IT"
RISKY_CATEGORIES = ("gift_cards", "crypto")

# Raw transaction fields, as the bank stores them.
RAW = ["user_id", "ts", "amount", "payee", "merchant_category", "country", "is_agent", "device_new"]

NUMERIC = ["log_amount", "amount_vs_user_avg", "hour", "is_night", "is_new_payee",
           "tx_last_10min", "is_foreign", "is_agent", "device_new"]
CATEGORICAL = ["merchant_category"]
FEATURES = NUMERIC + CATEGORICAL


def normalize_payment(payment: dict) -> dict:
    """Fill optional fields so every payment has all RAW keys."""
    p = {"country": HOME_COUNTRY, "is_agent": 0, "device_new": 0, "merchant_category": "other", **payment}
    p["ts"] = pd.Timestamp(p.get("ts") or pd.Timestamp.now())
    p["amount"] = float(p["amount"])
    p["is_agent"], p["device_new"] = int(p["is_agent"]), int(p["device_new"])
    return p


def build_features(tx: pd.DataFrame) -> pd.DataFrame:
    """Add model features. Each row only uses that user's *earlier* transactions (no look-ahead)."""
    df = tx.sort_values(["user_id", "ts"], kind="stable").copy()
    g = df.groupby("user_id", sort=False)

    prior_mean = g["amount"].transform(lambda s: s.shift().expanding().mean())
    df["amount_vs_user_avg"] = (df["amount"] / prior_mean).fillna(1.0)
    df["log_amount"] = np.log1p(df["amount"])
    df["hour"] = df["ts"].dt.hour
    df["is_night"] = df["hour"].between(0, 5).astype(int)
    df["is_new_payee"] = (~df.duplicated(["user_id", "payee"])).astype(int)
    df["tx_last_10min"] = g["ts"].transform(
        lambda s: np.arange(len(s)) - np.searchsorted(s.values, s.values - np.timedelta64(10, "m"), side="left"))
    df["is_foreign"] = (df["country"] != HOME_COUNTRY).astype(int)
    df["is_agent"] = df["is_agent"].astype(int)
    df["device_new"] = df["device_new"].astype(int)
    return df


def features_for(payment: dict, history: pd.DataFrame) -> pd.DataFrame:
    """Features of one new payment given the user's past transactions (1-row DataFrame)."""
    new = pd.DataFrame([{k: payment[k] for k in RAW}]).assign(_new=True)
    df = build_features(pd.concat([history[RAW].assign(_new=False), new], ignore_index=True))
    return df[df["_new"]].drop(columns="_new")


def explain(row: pd.Series) -> list[str]:
    """Human-readable reasons for a risky payment.

    shortcut: hand-written reasons from feature values, not per-prediction attribution (SHAP);
    upgrade to SHAP if the jury asks how the model itself decided.
    """
    reasons = []
    if row["amount_vs_user_avg"] >= 3:
        reasons.append(f"Amount is {row['amount_vs_user_avg']:.0f}x this user's average")
    if row["is_new_payee"]:
        reasons.append("First payment to this payee")
    if row["is_foreign"]:
        reasons.append(f"Foreign payee ({row['country']})")
    if row["tx_last_10min"] >= 2:
        reasons.append(f"{int(row['tx_last_10min'])} other payments in the last 10 minutes")
    if row["is_night"]:
        reasons.append(f"Unusual time ({int(row['hour'])}:00)")
    if row["device_new"]:
        reasons.append("New device")
    if row["merchant_category"] in RISKY_CATEGORIES:
        reasons.append(f"High-risk category ({row['merchant_category']})")
    if row["is_agent"]:
        reasons.append("Initiated by an AI agent")
    return reasons

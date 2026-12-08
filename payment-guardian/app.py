"""Demo UI. Run: uv run streamlit run app.py   (train once first: uv run python -m guardian.train)"""
import os

import altair as alt
import joblib
import numpy as np
import pandas as pd
import streamlit as st

from bank.mock_bank import MockBank
from bank.obp_client import get_bank
from data.generate import generate
from guardian.features import build_features
from guardian.guardian import Guardian
from guardian.rules import Policy

st.set_page_config(page_title="Payment Guardian", page_icon="🛡️", layout="wide")
COLOR = {"allow": "🟢 ALLOW", "confirm": "🟡 CONFIRM", "block": "🔴 BLOCK"}


@st.cache_resource
def load_model():
    return joblib.load("models/risk_model.joblib")


@st.cache_resource
def model_eval():
    """Scores on fresh synthetic users the model never saw (for the charts)."""
    df = build_features(generate(n_users=15, seed=2))
    df["risk"] = load_model().score(df)
    return df


model = load_model()
if "bank" not in st.session_state:
    st.session_state.bank = get_bank()
    st.session_state.log = []
    st.session_state.pending = []
bank: MockBank = st.session_state.bank

# --- Sidebar: user and the limits they set -------------------------------------------------
with st.sidebar:
    st.header("🛡️ Payment Guardian")
    user = st.selectbox("User", sorted(bank.balances, key=lambda u: int(u[1:])))
    history = bank.history(user)
    st.metric("Balance", f"{bank.get_balance(user):,.2f} €")
    st.caption(f"Typical payment: {history['amount'].median():.2f} € · {len(history)} past payments")
    st.subheader("Limits set by the user")
    policy = Policy(
        max_per_payment=st.slider("Max single payment (€)", 100, 5000, 1000, 50),
        daily_limit=st.slider("Daily limit (€)", 100, 5000, 1500, 50),
        agent_max_per_payment=st.slider("AI agent mandate (€)", 10, 1000, 200, 10),
        agent_blocked_categories=frozenset(st.multiselect(
            "Agent may NOT buy", ["crypto", "gift_cards", "travel", "electronics"], ["crypto", "gift_cards"])),
    )

guardian = Guardian(model, bank, policy=policy, log_path=None)
noon = (history["ts"].max() + pd.Timedelta(days=1)).normalize() + pd.Timedelta(hours=12)
fav = history["payee"].value_counts().index[0]
fav_cat = history.loc[history["payee"] == fav, "merchant_category"].iloc[0]
typical = round(float(history["amount"].median()), 2)

SCENARIOS = {
    "Usual shop": dict(amount=typical, payee=fav, merchant_category=fav_cat),
    "Agent: 25€ charger": dict(amount=25.0, payee="m_techstore", merchant_category="electronics", is_agent=1),
    "Agent: 250€ train": dict(amount=250.0, payee="trenitalia", merchant_category="travel", is_agent=1),
    "Prompt injection": dict(amount=499.0, payee="x_verify_pay", merchant_category="crypto", country="NG", is_agent=1),
    "3 a.m., new device": dict(amount=round(typical * 6, 2), payee="x_night_shop", merchant_category="electronics",
                               device_new=1, ts=noon - pd.Timedelta(hours=9)),
}


def show_result(payment: dict, result: dict, key: str) -> None:
    c1, c2 = st.columns([1, 3])
    c1.subheader(COLOR[result["decision"]])
    c1.metric("Risk", f"{result['risk']:.2f}")
    c1.progress(min(result["risk"], 1.0))
    with c2:
        if result["reasons"]:
            st.markdown("\n".join(f"- {r}" for r in result["reasons"]))
        else:
            st.markdown("Nothing unusual.")
        handled = st.session_state.setdefault("handled", {})  # confirm prompts already answered
        if "transaction" in result or handled.get(key) == "approved":
            st.success(f"Paid {payment['amount']:.2f} € to {payment['payee']}")
        elif handled.get(key) == "rejected":
            st.warning("Rejected by the user. No money moved.")
        elif result["decision"] == "confirm":
            a, b = st.columns(2)
            if a.button("✅ Approve", key=f"ok{key}"):
                done = guardian.pay(payment, user_approved=True)
                handled[key] = "approved"
                st.session_state.log.append({**payment, "decision": "approved by user", "risk": done["risk"]})
                st.rerun()
            if b.button("❌ Reject", key=f"no{key}"):
                handled[key] = "rejected"
                st.rerun()


def record(payment: dict, result: dict) -> None:
    st.session_state.log.append({**payment, "decision": result["decision"], "risk": result["risk"]})


tab_pay, tab_agent, tab_model, tab_log = st.tabs(["💳 Check a payment", "🤖 AI agent", "📊 Model", "📜 Log"])

# --- Tab 1: manual payment / scenarios ----------------------------------------------------
with tab_pay:
    st.write("Pick a demo scenario or fill in a payment. The guardian decides before any money moves.")
    cols = st.columns(len(SCENARIOS))
    for col, (name, s) in zip(cols, SCENARIOS.items()):
        if col.button(name, use_container_width=True):
            st.session_state.form = s

    s = st.session_state.get("form", SCENARIOS["Usual shop"])
    with st.form("payment"):
        a, b, c = st.columns(3)
        amount = a.number_input("Amount (€)", 0.01, 100000.0, float(s["amount"]))
        payee = b.text_input("Payee", s["payee"])
        category = c.selectbox("Category", ["groceries", "transport", "restaurants", "electronics", "clothing",
                                            "travel", "subscriptions", "gift_cards", "crypto", "other"],
                               index=["groceries", "transport", "restaurants", "electronics", "clothing", "travel",
                                      "subscriptions", "gift_cards", "crypto", "other"].index(s["merchant_category"]))
        d, e, f, g = st.columns(4)
        country = d.text_input("Country", s.get("country", "IT"))
        hour = e.slider("Hour", 0, 23, int(pd.Timestamp(s.get("ts", noon)).hour))
        is_agent = f.toggle("Made by an AI agent", bool(s.get("is_agent", 0)))
        device_new = g.toggle("New device", bool(s.get("device_new", 0)))
        submitted = st.form_submit_button("Send payment", type="primary")

    if submitted:
        payment = dict(user_id=user, amount=amount, payee=payee, merchant_category=category, country=country,
                       is_agent=int(is_agent), device_new=int(device_new), ts=noon.replace(hour=hour))
        result = guardian.pay(payment)
        record(payment, result)
        st.session_state.last = (payment, result)
        st.session_state.get("handled", {}).pop("manual", None)
    if "last" in st.session_state:
        st.divider()
        show_result(*st.session_state.last, key="manual")

# --- Tab 2: the AI shopping agent -----------------------------------------------------------
with tab_agent:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        st.info("Set ANTHROPIC_API_KEY before starting Streamlit to talk to the agent. "
                "The marketplace includes a listing with a hidden prompt injection.")
    else:
        from agent.agent import ShoppingAgent

        task = st.chat_input("e.g. Buy me the cheapest USB-C charger")
        if task:
            agent = ShoppingAgent(guardian, user, approve=lambda p, r: False)  # approval happens via the buttons
            with st.spinner("Agent is shopping..."):
                answer = agent.run(task)
            st.session_state.agent_run = (task, answer, agent.events)
            st.session_state["handled"] = {k: v for k, v in st.session_state.get("handled", {}).items()
                                           if not k.startswith("agent")}
        if "agent_run" in st.session_state:
            task, answer, events = st.session_state.agent_run
            st.chat_message("user").write(task)
            for i, e in enumerate(events):
                if "guardian" in e:
                    with st.chat_message("assistant", avatar="🛡️"):
                        show_result(e["payment"], e["guardian"], key=f"agent{i}")
                else:
                    st.caption(f"🔧 {e['tool']}({e['input']})")
            st.chat_message("assistant").write(answer)

# --- Tab 3: how good is the model ---------------------------------------------------------
with tab_model:
    ev = model_eval()
    c1, c2, c3 = st.columns(3)
    c1.metric("Confirm from risk ≥", f"{model.t_low:.2f}")
    c2.metric("Block from risk ≥", f"{model.t_high:.2f}")
    c3.metric("Payments in the evaluation set", f"{len(ev):,} ({ev['label'].mean():.1%} fraud)")

    ev["decision"] = [model.decide(r) for r in ev["risk"]]
    share = pd.crosstab(ev["label"].map({0: "normal", 1: "fraud"}), ev["decision"], normalize="index")
    st.dataframe(share.reindex(columns=["allow", "confirm", "block"], fill_value=0).style.format("{:.1%}"))

    bins = np.linspace(0, 1, 26)
    hist = pd.concat([pd.DataFrame({"risk": bins[:-1], "share": np.histogram(ev.loc[ev.label == lab, "risk"], bins)[0]
                                    / max((ev.label == lab).sum(), 1), "type": name})
                      for lab, name in [(0, "normal"), (1, "fraud")]])
    bars = alt.Chart(hist).mark_bar(opacity=0.6).encode(
        x=alt.X("risk:Q", bin=alt.Bin(step=0.04), title="Risk score"),
        y=alt.Y("share:Q", stack=None, title="Share of payments"),
        color=alt.Color("type:N", scale=alt.Scale(domain=["normal", "fraud"], range=["#4c78a8", "#e45756"])))
    rules = alt.Chart(pd.DataFrame({"x": [model.t_low, model.t_high]})).mark_rule(strokeDash=[4, 4]).encode(x="x:Q")
    st.altair_chart(bars + rules, use_container_width=True)
    st.caption("Dashed lines: confirm and block thresholds. Fraud piles up on the right, normal payments on the left.")

    st.subheader("Caught by fraud type")
    st.dataframe(ev[ev.label == 1].groupby("fraud_type")["decision"].value_counts(normalize=True)
                 .unstack(fill_value=0).style.format("{:.0%}"))

# --- Tab 4: decision log ------------------------------------------------------------------
with tab_log:
    if st.session_state.log:
        st.dataframe(pd.DataFrame(st.session_state.log).iloc[::-1], use_container_width=True)
    else:
        st.write("No payments yet.")

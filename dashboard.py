import json
from pathlib import Path
import streamlit as st

st.set_page_config(page_title="SOC Sentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ SOC Sentinel — Alert Dashboard")
path = Path("reports/alerts.json")
if not path.exists():
    st.warning("No report found. Run `python main.py` first.")
    st.stop()
alerts = json.loads(path.read_text(encoding="utf-8"))
if not alerts:
    st.success("No alerts detected in the current sample.")
    st.stop()

severity_filter = st.multiselect("Filter by severity", ["Critical", "High", "Medium", "Low"],
                                default=["Critical", "High", "Medium", "Low"])
filtered = [a for a in alerts if a["severity"] in severity_filter]
c1, c2, c3, c4 = st.columns(4)
for col, sev in zip((c1, c2, c3, c4), ("Critical", "High", "Medium", "Low")):
    col.metric(sev, sum(a["severity"] == sev for a in alerts))
st.subheader("Alerts")
st.dataframe([{
    "Severity": a["severity"], "Detection": a["rule"], "Source IP": a["source"],
    "Timestamp": a["timestamp"], "Description": a["description"]
} for a in filtered], use_container_width=True)
st.subheader("Investigation details")
for i, a in enumerate(filtered, 1):
    with st.expander(f"{a['severity']} | {a['rule']} | {a['source']}"):
        st.write(a["description"])
        st.write("**Timestamp:**", a["timestamp"])
        st.write("**Evidence:**")
        for evidence in a["evidence"]:
            st.code(evidence)
st.caption("Training environment using synthetic logs. Validate alerts before treating them as incidents.")

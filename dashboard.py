
import json
import pandas as pd
import streamlit as st
from pathlib import Path
from io import StringIO
from threat_intel import check_ip_reputation

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="SOC Sentinel",
    page_icon="🛡️",
    layout="wide"
)

# --------------------------------------------------
# CUSTOM DASHBOARD STYLING
# --------------------------------------------------

st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }

    [data-testid="stMetric"] {
        background-color: #192433;
        padding: 18px;
        border-radius: 10px;
        border: 1px solid #26374a;
    }

    h1, h2, h3 {
        color: #e6edf3;
    }

    div[data-testid="stMetricValue"] {
        color: #58a6ff;
    }
</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# LOAD ALERT DATA
# --------------------------------------------------

st.title("🛡️ SOC SENTINEL")
st.caption("Security Operations Center | Threat Monitoring & Investigation")

path = Path("reports/alerts.json")

if not path.exists():
    st.error("Alert report not found. Run python main.py first.")
    st.stop()

try:
    alerts = json.loads(path.read_text(encoding="utf-8"))
except (json.JSONDecodeError, OSError) as error:
    st.error(f"Unable to load alert report: {error}")
    st.stop()

if not alerts:
    st.success("No alerts detected in the current sample.")
    st.stop()

df = pd.DataFrame(alerts)

required_columns = [
    "rule", "severity", "source",
    "timestamp", "description", "evidence"
]

missing = [col for col in required_columns if col not in df.columns]

if missing:
    st.error(f"Missing alert fields: {missing}")
    st.stop()

df["datetime"] = pd.to_datetime(
    df["timestamp"], errors="coerce"
)

# --------------------------------------------------
# SIDEBAR FILTERS
# --------------------------------------------------

st.sidebar.title("🔎 Security Filters")

severity_options = ["Critical", "High", "Medium", "Low"]

selected_severity = st.sidebar.multiselect(
    "Severity",
    severity_options,
    default=severity_options
)

search_ip = st.sidebar.text_input(
    "Search Source IP"
)

search_rule = st.sidebar.text_input(
    "Search Detection"
)

# --------------------------------------------------
# FILTER ALERTS
# --------------------------------------------------

filtered = df[
    df["severity"].isin(selected_severity)
].copy()

if search_ip:
    filtered = filtered[
        filtered["source"].astype(str).str.contains(
            search_ip, case=False, na=False
        )
    ]

if search_rule:
    filtered = filtered[
        filtered["rule"].astype(str).str.contains(
            search_rule, case=False, na=False
        )
    ]

# --------------------------------------------------
# SECURITY OVERVIEW
# --------------------------------------------------

st.divider()
st.subheader("📊 Security Overview")

total_alerts = len(df)

critical_alerts = (
    df["severity"] == "Critical"
).sum()

high_alerts = (
    df["severity"] == "High"
).sum()

unique_ips = df["source"].nunique()

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Alerts", total_alerts)
c2.metric("Critical Alerts", int(critical_alerts))
c3.metric("High Alerts", int(high_alerts))
c4.metric("Unique Source IPs", unique_ips)

# --------------------------------------------------
# ANALYTICS
# --------------------------------------------------

st.divider()
st.subheader("📈 Threat Analytics")

left, right = st.columns(2)

severity_order = [
    "Critical", "High", "Medium", "Low"
]

with left:
    st.markdown("**Alert Severity Distribution**")

    severity_counts = (
        filtered["severity"]
        .value_counts()
        .reindex(severity_order, fill_value=0)
    )

    severity_chart = pd.DataFrame({
        "Alerts": severity_counts
    })

    st.bar_chart(severity_chart)

with right:
    st.markdown("**Security Events Timeline**")

    timeline = filtered.dropna(
        subset=["datetime"]
    ).copy()

    if not timeline.empty:
        timeline["Date"] = (
            timeline["datetime"].dt.strftime("%Y-%m-%d")
        )

        daily_counts = (
            timeline.groupby("Date")
            .size()
            .sort_index()
        )

        st.line_chart(
            pd.DataFrame({"Events": daily_counts})
        )
    else:
        st.info("No valid timestamps available.")

# --------------------------------------------------
# SOURCE IP MONITORING
# --------------------------------------------------

st.divider()
st.subheader("🌐 Source IP Monitoring")

ip_counts = (
    filtered.groupby("source")
    .size()
    .reset_index(name="Alert Count")
    .sort_values("Alert Count", ascending=False)
)

st.dataframe(
    ip_counts,
    width="stretch",
    hide_index=True
)

# --------------------------------------------------
# ALERT TABLE
# --------------------------------------------------

st.divider()
st.subheader("🚨 Security Alerts")

st.caption(
    f"Displaying {len(filtered)} of {total_alerts} alerts"
)

display_df = filtered[
    ["severity", "rule", "source",
     "timestamp", "description"]
].copy()

display_df.columns = [
    "Severity",
    "Detection",
    "Source IP",
    "Timestamp",
    "Description"
]

st.dataframe(
    display_df,
    width="stretch",
    hide_index=True
)

# --------------------------------------------------
# INVESTIGATION DETAILS
# --------------------------------------------------

st.divider()
st.subheader("🔍 Alert Investigation")

for index, alert in filtered.iterrows():

    with st.expander(
        f"{alert['severity']} | "
        f"{alert['rule']} | "
        f"{alert['source']}"
    ):

        st.write("**Detection:**", alert["rule"])

        st.write("**Severity:**", alert["severity"])

        st.write("**Source IP:**", alert["source"])

        st.write("**Timestamp:**", alert["timestamp"])

        st.write("**Description:**", alert["description"])

        st.markdown("**Investigation Evidence**")

        for evidence in alert["evidence"]:
            st.code(str(evidence))

# ==========================================
# THREAT INTELLIGENCE - IP REPUTATION CHECK
# ==========================================

st.divider()

st.header("🌐 Threat Intelligence - IP Reputation")

st.write(
    "Investigate public IP addresses using VirusTotal."
)

ip_address = st.text_input(
    "Enter Public IP Address",
    placeholder="Example: 8.8.8.8"
)

if st.button("🔍 Check IP Reputation"):

    if not ip_address.strip():
        st.warning("Please enter an IP address.")

    else:
        with st.spinner("Checking IP reputation..."):

            result = check_ip_reputation(ip_address.strip())

        if "error" in result:
            st.error(result["error"])

        else:
            st.success("IP Reputation Check Completed")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Malicious",
                result["malicious"]
            )

            col2.metric(
                "Suspicious",
                result["suspicious"]
            )

            col3.metric(
                "Harmless",
                result["harmless"]
            )

            st.subheader("IP Investigation Details")

            st.write("**IP Address:**", result["ip"])
            st.write("**Country:**", result["country"])
            st.write("**Network Owner:**", result["owner"])

            st.json(result)


# --------------------------------------------------
# REPORT EXPORT
# --------------------------------------------------

st.divider()
st.subheader("📥 Export Security Reports")

csv_buffer = StringIO()
display_df.to_csv(csv_buffer, index=False)

col1, col2 = st.columns(2)

with col1:
    st.download_button(
        "Download CSV Report",
        data=csv_buffer.getvalue(),
        file_name="soc_sentinel_report.csv",
        mime="text/csv"
    )

with col2:
    st.download_button(
        "Download JSON Report",
        data=json.dumps(
            filtered.drop(
                columns=["datetime"],
                errors="ignore"
            ).to_dict(orient="records"),
            indent=4
        ),
        file_name="soc_sentinel_report.json",
        mime="application/json"
    )

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "SOC Sentinel | Security Monitoring & Investigation"
)

st.caption(
    "Training environment using synthetic logs. "
    "Validate alerts before treating them as incidents."
)

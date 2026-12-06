
import json
import pandas as pd
import streamlit as st
import sqlite3
from pathlib import Path
from io import StringIO
from threat_intel import check_ip_reputation


# --------------------------------------------------
# INCIDENT DATABASE
# --------------------------------------------------

DB_PATH = Path("data/incidents.db")

def initialize_incident_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_key TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                notes TEXT,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_key TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                action_time TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
    # Add analyst column to existing incident history
    with sqlite3.connect(DB_PATH) as connection:
        columns = [
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(incident_history)"
            ).fetchall()
        ]

        if "analyst" not in columns:
            connection.execute("""
                ALTER TABLE incident_history
                ADD COLUMN analyst TEXT NOT NULL DEFAULT 'Unknown'
            """)
initialize_incident_db()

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
# SECURITY OPERATIONS ANALYTICS
# --------------------------------------------------

st.divider()
st.header("🖥️ Security Operations Analytics")

# Load security datasets

auth_df = pd.read_csv("data/auth_logs.csv")
network_df = pd.read_csv("data/network_logs.csv")
web_df = pd.read_csv("data/web_logs.csv")

# Dataset overview

st.subheader("📡 Security Data Overview")

auth_col, network_col, web_col = st.columns(3)

auth_col.metric(
    "Authentication Events",
    len(auth_df)
)

network_col.metric(
    "Network Events",
    len(network_df)
)

web_col.metric(
    "Web Events",
    len(web_df)
)

# --------------------------------------------------
# AUTHENTICATION MONITORING
# --------------------------------------------------

st.divider()
st.subheader("🔐 Authentication Monitoring")

auth_df["status"] = (
    auth_df["status"].astype(str).str.lower()
)

auth_df["timestamp"] = pd.to_datetime(
    auth_df["timestamp"],
    errors="coerce"
)

failed_logins = auth_df[
    auth_df["status"] == "failed"
]

successful_logins = auth_df[
    auth_df["status"] == "success"
]

login_col1, login_col2, login_col3 = st.columns(3)

login_col1.metric(
    "Failed Login Attempts",
    len(failed_logins)
)

login_col2.metric(
    "Successful Logins",
    len(successful_logins)
)

login_col3.metric(
    "Unique Login Source IPs",
    auth_df["source_ip"].nunique()
)

left_auth, right_auth = st.columns(2)

with left_auth:
    st.markdown("**Login Status Distribution**")

    login_counts = (
        auth_df["status"]
        .value_counts()
        .rename_axis("Status")
        .reset_index(name="Count")
    )

    st.bar_chart(
        login_counts.set_index("Status")
    )

with right_auth:
    st.markdown("**Top Failed Login Sources**")

    failed_sources = (
        failed_logins.groupby("source_ip")
        .size()
        .reset_index(name="Failed Attempts")
        .sort_values("Failed Attempts", ascending=False)
    )

    st.dataframe(
        failed_sources,
        width="stretch",
        hide_index=True
    )
# --------------------------------------------------
# NETWORK TRAFFIC ANALYTICS
# --------------------------------------------------

st.divider()
st.subheader("🌐 Network Traffic Analytics")

network_df["timestamp"] = pd.to_datetime(
    network_df["timestamp"],
    errors="coerce"
)

network_df["protocol"] = (
    network_df["protocol"].astype(str).str.upper()
)

network_df["destination_port"] = pd.to_numeric(
    network_df["destination_port"],
    errors="coerce"
)

# Network metrics

net_col1, net_col2, net_col3 = st.columns(3)

net_col1.metric(
    "Total Network Events",
    len(network_df)
)

net_col2.metric(
    "Unique Source IPs",
    network_df["source_ip"].nunique()
)

net_col3.metric(
    "Unique Destination Ports",
    network_df["destination_port"].nunique()
)

left_net, right_net = st.columns(2)

with left_net:
    st.markdown("**Protocol Distribution**")

    protocol_counts = (
        network_df["protocol"]
        .value_counts()
        .rename_axis("Protocol")
        .reset_index(name="Count")
    )

    st.bar_chart(
        protocol_counts.set_index("Protocol")
    )

with right_net:
    st.markdown("**Top Destination Ports**")

    port_counts = (
        network_df.groupby("destination_port")
        .size()
        .reset_index(name="Connection Count")
        .sort_values("Connection Count", ascending=False)
    )

    st.dataframe(
        port_counts,
        width="stretch",
        hide_index=True
    )

st.markdown("**Network Event Details**")

st.dataframe(
    network_df,
    width="stretch",
    hide_index=True
)

# --------------------------------------------------
# PORT SCAN DETECTION
# --------------------------------------------------

st.divider()
st.subheader("🚨 Port Scan Detection")

# Count distinct destination ports contacted by each source IP
port_scan_summary = (
    network_df.groupby("source_ip")
    .agg(
        Unique_Ports=("destination_port", "nunique"),
        Total_Connections=("destination_port", "count")
    )
    .reset_index()
    .sort_values("Unique_Ports", ascending=False)
)

# Configurable threshold for this training dataset
port_scan_threshold = 5

port_scan_summary["Detection Status"] = port_scan_summary[
    "Unique_Ports"
].apply(
    lambda count: (
        "Possible Port Scan"
        if count >= port_scan_threshold
        else "Normal Activity"
    )
)

possible_scans = port_scan_summary[
    port_scan_summary["Detection Status"] == "Possible Port Scan"
]

scan_col1, scan_col2, scan_col3 = st.columns(3)

scan_col1.metric(
    "Sources Analyzed",
    len(port_scan_summary)
)

scan_col2.metric(
    "Possible Port Scans",
    len(possible_scans)
)

scan_col3.metric(
    "Port Scan Threshold",
    port_scan_threshold
)

st.markdown("**Port Scan Detection Results**")

st.dataframe(
    port_scan_summary,
    width="stretch",
    hide_index=True
)

if not possible_scans.empty:
    st.warning(
        "Possible port scanning activity detected. "
        "Review the source IPs and connection records."
    )
else:
    st.success("No possible port scans detected.")

# --------------------------------------------------
# WEB ATTACK MONITORING
# --------------------------------------------------

st.divider()
st.subheader("🕸️ Web Attack Monitoring")

# Normalize web log fields
web_df["request"] = web_df["request"].fillna("").astype(str)
web_df["command"] = web_df["command"].fillna("").astype(str)
web_df["source_ip"] = web_df["source_ip"].fillna("").astype(str)

# Detect suspicious web activity
web_df["request_lower"] = web_df["request"].str.lower()
web_df["command_lower"] = web_df["command"].str.lower()

sql_pattern = r"union\s+select|or\s+1\s*=\s*1|--|drop\s+table"
traversal_pattern = r"\.\./|%2e%2e|/etc/passwd"
powershell_pattern = r"powershell|encodedcommand|\s-enc\s"

web_df["Attack Type"] = "Other / Unclassified"

web_df.loc[
    web_df["request_lower"].str.contains(sql_pattern, regex=True, na=False),
    "Attack Type"
] = "Possible SQL Injection"

web_df.loc[
    web_df["request_lower"].str.contains(traversal_pattern, regex=True, na=False),
    "Attack Type"
] = "Possible Directory Traversal"

web_df.loc[
    web_df["command_lower"].str.contains(powershell_pattern, regex=True, na=False),
    "Attack Type"
] = "Suspicious PowerShell Pattern"

# Flag events classified by the rules above
suspicious_web = web_df[
    web_df["Attack Type"] != "Other / Unclassified"
].copy()

# Summary metrics
web_col1, web_col2, web_col3 = st.columns(3)

web_col1.metric(
    "Total Web Events",
    len(web_df)
)

web_col2.metric(
    "Suspicious Web Events",
    len(suspicious_web)
)

web_col3.metric(
    "Unique Suspicious Source IPs",
    suspicious_web["source_ip"].nunique()
)

left_web, right_web = st.columns(2)

with left_web:
    st.markdown("**Web Attack Type Distribution**")

    attack_counts = (
        suspicious_web["Attack Type"]
        .value_counts()
        .rename_axis("Attack Type")
        .reset_index(name="Count")
    )

    if not attack_counts.empty:
        st.bar_chart(attack_counts.set_index("Attack Type"))
    else:
        st.info("No suspicious web events detected.")

with right_web:
    st.markdown("**Suspicious Source IPs**")

    suspicious_sources = (
        suspicious_web.groupby("source_ip")
        .size()
        .reset_index(name="Suspicious Events")
        .sort_values("Suspicious Events", ascending=False)
    )

    st.dataframe(
        suspicious_sources,
        width="stretch",
        hide_index=True
    )

st.markdown("**Flagged Web Events**")

if not suspicious_web.empty:
    st.dataframe(
        suspicious_web[
            ["timestamp", "source_ip", "request", "command", "Attack Type"]
        ],
        width="stretch",
        hide_index=True
    )
else:
    st.info("No suspicious web events to display.")


# --------------------------------------------------
# DYNAMIC MITRE ATT&CK MAPPING
# --------------------------------------------------

st.divider()
st.subheader("🎯 MITRE ATT&CK Detection Mapping")

mitre_data = []

# Map detected web activity
mitre_reference = {
    "Possible SQL Injection": {
        "Technique ID": "T1190",
        "Technique": "Exploit Public-Facing Application",
        "Tactic": "Initial Access"
    },
    "Possible Directory Traversal": {
        "Technique ID": "T1083",
        "Technique": "File and Directory Discovery",
        "Tactic": "Discovery"
    },
    "Suspicious PowerShell Pattern": {
        "Technique ID": "T1059.001",
        "Technique": "PowerShell",
        "Tactic": "Execution"
    }
}

for attack_type in suspicious_web["Attack Type"].unique():
    if attack_type in mitre_reference:
        mitre_data.append({
            "Detection": attack_type,
            **mitre_reference[attack_type]
        })

# Map possible port scanning activity
for _, scan in possible_scans.iterrows():
    mitre_data.append({
        "Detection": f"Possible Port Scan - {scan['source_ip']}",
        "Technique ID": "T1046",
        "Technique": "Network Service Discovery",
        "Tactic": "Discovery"
    })

st.caption(
    "Only techniques associated with currently detected patterns are displayed. "
    "Mappings are investigative hypotheses, not confirmed attacker behavior."
)

if mitre_data:
    mitre_df = pd.DataFrame(mitre_data)

    st.dataframe(
        mitre_df,
        width="stretch",
        hide_index=True
    )

    mitre_col1, mitre_col2 = st.columns(2)

    mitre_col1.metric(
        "Mapped Detection Events",
        len(mitre_df)
    )

    mitre_col2.metric(
        "Unique Techniques",
        mitre_df["Technique ID"].nunique()
    )

else:
    st.success("No mapped suspicious activity detected.")



# --------------------------------------------------
# INCIDENT MANAGEMENT
# --------------------------------------------------

st.divider()
st.header("📋 Incident Management")

def load_incident_record(incident_key):
    with sqlite3.connect(DB_PATH) as connection:
        return connection.execute(
            """
            SELECT status, notes
            FROM incidents
            WHERE incident_key = ?
            """,
            (incident_key,)
        ).fetchone()

def save_incident_record(incident_key, status, notes, analyst):
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT INTO incidents
                (incident_key, status, notes, updated_at)
            VALUES (?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(incident_key)
            DO UPDATE SET
                status = excluded.status,
                notes = excluded.notes,
                updated_at = CURRENT_TIMESTAMP
            """,
            (incident_key, status, notes)
        )

        connection.execute(
            """
            INSERT INTO incident_history
                (incident_key, status, notes, analyst)
            VALUES (?, ?, ?, ?)
            """,
            (incident_key, status, notes, analyst)
        )

def load_incident_history(incident_key):
    with sqlite3.connect(DB_PATH) as connection:
        return pd.read_sql_query(
            """
            SELECT status, notes, action_time
            FROM incident_history
            WHERE incident_key = ?
            ORDER BY id DESC
            """,
            connection,
            params=(incident_key,)
        )
with sqlite3.connect(DB_PATH) as connection:
    total_incidents = connection.execute(
        "SELECT COUNT(*) FROM incidents"
    ).fetchone()[0]

    open_incidents = connection.execute(
        """
        SELECT COUNT(*)
        FROM incidents
        WHERE status != 'Closed'
        """
    ).fetchone()[0]

incident_col1, incident_col2 = st.columns(2)

incident_col1.metric(
    "Alerts Available for Investigation",
    len(filtered)
)

incident_col2.metric(
    "Tracked Incidents",
    total_incidents
)

if filtered.empty:
    st.info("No alerts available for incident management.")

else:
    selected_incident = st.selectbox(
        "Select an alert to investigate",
        filtered.index.tolist(),
        format_func=lambda idx: (
            f"{filtered.loc[idx, 'severity']} | "
            f"{filtered.loc[idx, 'rule']} | "
            f"{filtered.loc[idx, 'source']}"
        )
    )

    selected_alert = filtered.loc[selected_incident]

    incident_key = (
        f"{selected_alert['source']}|"
        f"{selected_alert['rule']}|"
        f"{selected_alert['timestamp']}"
    )

    saved_record = load_incident_record(incident_key)

    if saved_record:
        current_status, current_notes = saved_record
    else:
        current_status, current_notes = "Open", ""

    st.markdown("**Incident Details**")

    st.write("Detection:", selected_alert["rule"])
    st.write("Severity:", selected_alert["severity"])
    st.write("Source IP:", selected_alert["source"])
    st.write("Timestamp:", selected_alert["timestamp"])

    status_options = [
        "Open",
        "Under Investigation",
        "Resolved",
        "Closed"
    ]

    new_status = st.selectbox(
        "Incident Status",
        status_options,
        index=status_options.index(current_status),
        key=f"status_{incident_key}"
    )

    
    investigation_notes = st.text_area(
        "Investigation Notes",
        value=current_notes,
        key=f"notes_{incident_key}",
        placeholder="Record your investigation findings..."
    )

    analyst_name = st.text_input(
        "Analyst Name",
        placeholder="Enter analyst name"
    )

    if st.button("💾 Save Incident Update"):
        if not analyst_name.strip():
            st.warning("Please enter the analyst name.")
        else:
            save_incident_record(
                incident_key,
                new_status,
                investigation_notes,
                analyst_name.strip()
            )
            st.success("Incident update saved to the SQLite database.")
            st.rerun()



# INCIDENT ACTIVITY HISTORY

st.markdown("### 📜 Incident Activity History")

history_df = load_incident_history(incident_key)

if not history_df.empty:
    st.dataframe(
        history_df,
        width="stretch",
        hide_index=True
    )
else:
    st.info("No incident history available yet.")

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

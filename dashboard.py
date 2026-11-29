
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "outputs" / "cleaned_logs.csv"

# Page configuration
st.set_page_config(
    page_title="Web Server Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# Custom dashboard styling

st.markdown("""
<style>
    .stApp {
        background-color: #f4f6fb;
    }

   h1, h2, h3 {
    color: #302052 !important;
    font-weight: 700 !important;
}

/* Main dashboard title */
.stApp h1 {
    color: #302052 !important;
    font-size: 34px !important;
}

    div[data-testid="stMetric"] {
        background-color: #ffffff;
        padding: 20px;
        border-radius: 12px;
        border: 1px solid #d5dbea;
        box-shadow: 0 2px 8px rgba(0,0,0,0.06);
    }

    div[data-testid="stMetricLabel"] {
        color: #34415e !important;
        font-size: 16px !important;
        font-weight: 600 !important;
    }

    div[data-testid="stMetricValue"] {
        color: #14213d !important;
        font-size: 30px !important;
        font-weight: 700 !important;
    }

    div[data-testid="stMetricDelta"] {
        color: #16803c !important;
    }

    .stMarkdown p {
        color: #26344f;
    }

    /* Cleaned dataset table styling */
    div[data-testid="stDataFrame"] {
        background-color: #ffffff;
        border: 1px solid #d5dbea;
        border-radius: 10px;
        padding: 8px;
    }

    div[data-testid="stExpander"] {
        background-color: #ffffff;
        border: 1px solid #d5dbea;
        border-radius: 10px;
    }

    div[data-testid="stExpander"] summary {
        color: #18264a !important;
        font-weight: 600 !important;
    }

    div[data-testid="stDataFrame"] * {
        color: #18264a;
    }

    /* Sidebar background and text */
    
    /* Lavender Sidebar Theme */
    section[data-testid="stSidebar"] {
        background-color: #dcd0f5 !important;
    }

    section[data-testid="stSidebar"] * {
        color: #302052 !important;
    }

    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3 {
        color: #302052 !important;
    }

    section[data-testid="stSidebar"] [data-testid="stAlert"] {
        background-color: #f4efff !important;
        border: 1px solid #c5b3ed;
        border-radius: 10px;
    }

</style>
""", unsafe_allow_html=True)


# Load cleaned log data

# Load cleaned log data
@st.cache_data
def load_data():
    df = pd.read_csv(INPUT_FILE)
    return df


# Dashboard heading
st.title("🛡️ Web Server Log Analyzer & Security Monitor")
st.caption("Group G21 | Web Traffic Analysis and Suspicious Activity Monitoring")

# CSV upload feature
st.subheader("📂 Upload Web Server Log CSV")

uploaded_file = st.file_uploader(
    "Choose a cleaned web server log CSV file",
    type=["csv"],
    help="Upload a CSV containing the required web server log columns."
)

required_columns = [
    "ip",
    "timestamp",
    "method",
    "url",
    "status",
    "bytes",
    "referer",
    "user_agent"
]

if uploaded_file is not None:
    try:
        df = pd.read_csv(uploaded_file)

        missing_columns = [
            col for col in required_columns
            if col not in df.columns
        ]

        if missing_columns:
            st.error(
                "Invalid CSV file. Missing columns: "
                + ", ".join(missing_columns)
            )
            st.stop()

        st.success(f"Uploaded successfully: {uploaded_file.name}")

    except Exception as e:
        st.error(f"Unable to read CSV file: {e}")
        st.stop()

else:
    if not INPUT_FILE.exists():
        st.warning("Please upload a CSV file to start analysis.")
        st.stop()

    df = load_data()
    st.info("Currently displaying the project's default cleaned dataset.")

# Prepare uploaded or default data
df["timestamp"] = pd.to_datetime(
    df["timestamp"],
    utc=True,
    errors="coerce"
)

df["status"] = pd.to_numeric(df["status"], errors="coerce")
df["bytes"] = pd.to_numeric(df["bytes"], errors="coerce")

invalid_rows = df[
    df["timestamp"].isna()
    | df["status"].isna()
    | df["bytes"].isna()
].shape[0]

if invalid_rows > 0:
    df = df.dropna(subset=["timestamp", "status", "bytes"])
    st.warning(f"{invalid_rows} invalid rows were skipped.")

if df.empty:
    st.error("No valid log records found in this CSV file.")
    st.stop()

df["status"] = df["status"].astype(int)

# Calculate dashboard metrics
total_requests = len(df)
successful_requests = len(df[df["status"].between(200, 399)])
error_requests = len(df[df["status"] >= 400])
error_rate = (error_requests / total_requests) * 100

# Suspicious IP detection - same rules as analysis.py
suspicious_details = []

for ip, group in df.groupby("ip"):

    failed_requests = len(
        group[group["status"].isin((403, 404))]
    )

    attack_requests = len(
        group[
            group["url"].str.contains(
                r"/admin|\.php|/wp-admin|/\.env",
                case=False,
                regex=True,
                na=False
            )
        ]
    )

    bot_requests = len(
        group[
            group["user_agent"].str.contains(
                r"sqlmap|nikto|python-urllib",
                case=False,
                regex=True,
                na=False
            )
        ]
    )

    reasons = []

    if attack_requests >= 5:
        reasons.append("Repeated attack URL requests")

    if bot_requests >= 5:
        reasons.append("Suspicious bot user agent")

    if failed_requests >= 10 and (
        attack_requests > 0 or bot_requests > 0
    ):
        reasons.append("Repeated failed requests with suspicious activity")

    if reasons:
        suspicious_details.append({
            "IP Address": ip,
            "Failed Requests": failed_requests,
            "Attack Requests": attack_requests,
            "Bot Requests": bot_requests,
            "Reason": ", ".join(reasons)
        })

suspicious_df = pd.DataFrame(suspicious_details)

# Sidebar
st.sidebar.markdown("""
<h2 style="
    color: #302052 !important;
    font-size: 25px;
    font-weight: 800;
">
    Dashboard Menu
</h2>
""", unsafe_allow_html=True)
st.sidebar.markdown("""
<div style="
    background-color: #f4efff;
    color: #302052;
    padding: 12px;
    border-radius: 10px;
    font-weight: 600;
">
    Web Server Log Analyzer & Security Monitor
</div>
""", unsafe_allow_html=True)
st.sidebar.write("Group: G21")
st.sidebar.write("Dataset: Cleaned Apache-style logs")
st.sidebar.write(f"Records loaded: {total_requests:,}")

# KPI metrics
st.subheader("Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Requests", f"{total_requests:,}")
col2.metric("Successful Requests", f"{successful_requests:,}")
col3.metric("Error Requests", f"{error_requests:,}")
col4.metric("Suspicious IPs", len(suspicious_df))

st.metric("Overall Error Rate", f"{error_rate:.2f}%")

st.divider()

# Prepare chart data
df["hour"] = df["timestamp"].dt.hour
df["date"] = df["timestamp"].dt.date

traffic_per_hour = (
    df.groupby("hour").size().reindex(range(24), fill_value=0)
)

status_counts = df["status"].value_counts().sort_index()

top_ips = df["ip"].value_counts().head(10)

daily_traffic = df.groupby("date").size()

# Traffic charts
st.subheader("Traffic Analysis")

chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.write("**Website Traffic by Hour**")
    st.line_chart(traffic_per_hour)

with chart_col2:
    st.write("**HTTP Status Code Distribution**")
    st.bar_chart(status_counts)

st.subheader("Daily Website Traffic")
st.line_chart(daily_traffic)

st.divider()

# Visitor analysis
st.subheader("Top 10 Visitor IP Addresses")
st.bar_chart(top_ips)

# Security monitoring
st.divider()
st.subheader("🚨 Security Monitoring")

if suspicious_df.empty:
    st.success("No suspicious IP addresses detected.")
else:
    st.warning(f"{len(suspicious_df)} suspicious IP addresses detected.")
    st.dataframe(
        suspicious_df,
        use_container_width=True,
        hide_index=True
    )

# HTTP method analysis
st.subheader("HTTP Request Methods")

method_counts = df["method"].value_counts()
st.bar_chart(method_counts)

# Raw data
st.divider()
st.subheader("Cleaned Web Server Log Records")

with st.expander("View cleaned dataset"):
    st.dataframe(df, use_container_width=True, hide_index=True)

st.caption("Web Server Log Analyzer & Security Monitor | Group G21")


import pandas as pd
import numpy as np
from collections import Counter
from pathlib import Path


# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "outputs" / "cleaned_logs.csv"


def analyze_logs(df):

    if df.empty:
        print("No log records available for analysis.")
        return {}

    # Create a copy
    df = df.copy()

    # Extract date and hour
    df["hour"] = df["timestamp"].dt.hour
    df["date"] = df["timestamp"].dt.date

    # 1. Traffic per hour
    traffic_per_hour = (
        df.groupby("hour")
        .size()
        .reindex(range(24), fill_value=0)
    )
    # Tuple of failed HTTP status codes
    FAILED_STATUS_CODES = (403, 404)

    # 2. Traffic per day
    traffic_per_day = df.groupby("date").size()
    # Pivot table: daily traffic by HTTP status code
    status_pivot = pd.pivot_table(
        df,
        index="date",
        columns="status",
        values="ip",
        aggfunc="count",
        fill_value=0
    )

    # 3. Status code analysis
    status_counts = df["status"].value_counts().sort_index()

    error_counts = df[df["status"] >= 400]["status"].value_counts().sort_index()

    total_requests = len(df)
    # Calculate percentage distribution of HTTP status codes
    status_percentages = ((status_counts / total_requests) * 100).round(2)
    total_errors = len(df[df["status"] >= 400])

    error_rate = (
        (total_errors / total_requests) * 100
        if total_requests > 0 else 0
    )

    # 4. Bandwidth by URL
    bandwidth_by_url = (
        df.groupby("url")["bytes"]
        .sum()
        .sort_values(ascending=False)
    )

    # 5. Top 10 visitor IP addresses
    top_ips = df["ip"].value_counts().head(10)
    # Count HTTP request methods using Counter
    method_counts = Counter(df["method"])

    
    # 6. Suspicious IP detection
    suspicious_ip_set = set()
    suspicious_details = []

    for ip, group in df.groupby("ip"):

        failed_requests = len(
            group[group["status"].isin(FAILED_STATUS_CODES)]
        )

        attack_url_requests = len(
            group[
                group["url"].str.contains(
                    r"/admin|\.php|/wp-admin|/\.env",
                    case=False,
                    regex=True
                )
            ]
        )

        bot_requests = len(
            group[
                group["user_agent"].str.contains(
                    r"sqlmap|nikto|python-urllib",
                    case=False,
                    regex=True
                )
            ]
        )

        reasons = []

        if attack_url_requests >= 5:
            reasons.append("Repeated attack URL requests")

        if bot_requests >= 5:
            reasons.append("Suspicious bot user agent")

        if failed_requests >= 10 and (
            attack_url_requests > 0 or bot_requests > 0
        ):
            reasons.append("Repeated failed requests with suspicious activity")

        if reasons:

            suspicious_ip_set.add(ip)

            suspicious_details.append({
                "ip": ip,
                "failed_requests": failed_requests,
                "attack_requests": attack_url_requests,
                "bot_requests": bot_requests,
                "reason": ", ".join(reasons)
            })

    suspicious_df = pd.DataFrame(suspicious_details)

    # 7. NumPy calculations
    average_response_size = np.mean(df["bytes"])

    maximum_response_size = np.max(df["bytes"])

    median_response_size = np.median(df["bytes"])

    # 8. Display analysis report
    print("\n========== WEB SERVER ANALYSIS ==========")

    print(f"Total requests       : {total_requests}")
    print(f"Total error requests : {total_errors}")
    print(f"Overall error rate   : {error_rate:.2f}%")

    print("\n--- Traffic Per Hour ---")
    print(traffic_per_hour)

    print("\n--- Status Code Counts ---")
    print(status_counts)
    print("\n--- Status Code Percentages ---")
    print(status_percentages.astype(str) + "%")
    print("\n--- HTTP Method Counts (Counter) ---")
    print(dict(method_counts))

    print("\n--- Daily Status Code Pivot Table ---")
    print(status_pivot.head())

    print("\n--- Top 10 Visitor IPs ---")
    print(top_ips)

    print("\n--- Bandwidth by URL ---")
    print(bandwidth_by_url.head(10))

    print("\n--- Suspicious IP Addresses ---")

    if suspicious_df.empty:
        print("No suspicious IP addresses detected.")
    else:
        print(suspicious_df.to_string(index=False))

    print("\n--- NumPy Statistics ---")
    print(f"Average response size : {average_response_size:.2f} bytes")
    print(f"Maximum response size : {maximum_response_size} bytes")
    print(f"Median response size  : {median_response_size:.2f} bytes")

    print("\n==========================================")

    # Return results for visualization
    return {
        "traffic_per_hour": traffic_per_hour,
        "traffic_per_day": traffic_per_day,
        "status_counts": status_counts,
        "status_percentages": status_percentages,
        "error_counts": error_counts,
        "error_rate": error_rate,
        "bandwidth_by_url": bandwidth_by_url,
        "top_ips": top_ips,
        "suspicious_ips": suspicious_ip_set,
        "suspicious_details": suspicious_df
    }


if __name__ == "__main__":

    if not INPUT_FILE.exists():
        print("Cleaned log file not found. Run cleaning.py first.")

    else:

        logs_df = pd.read_csv(INPUT_FILE)

        logs_df["timestamp"] = pd.to_datetime(
            logs_df["timestamp"],
            utc=True
        )

        results = analyze_logs(logs_df)

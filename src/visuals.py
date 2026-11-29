
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path


# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "outputs" / "cleaned_logs.csv"
OUTPUT_DIR = BASE_DIR / "outputs"


def generate_visualizations(results):

    OUTPUT_DIR.mkdir(exist_ok=True)

    # 1. Traffic by hour - Line chart
    traffic = results["traffic_per_hour"]

    plt.figure(figsize=(10, 5))

    plt.plot(
        traffic.index,
        traffic.values,
        marker="o",
        linewidth=2
    )

    plt.title("Website Traffic by Hour")
    plt.xlabel("Hour of the Day")
    plt.ylabel("Number of Requests")
    plt.xticks(range(24))
    plt.grid(True, linestyle="--", alpha=0.5)

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "traffic_by_hour.png",
        dpi=300
    )

    plt.close()

    # 2. HTTP Status Codes - Bar chart
    status = results["status_counts"]

    plt.figure(figsize=(8, 5))

    plt.bar(
        status.index.astype(str),
        status.values
    )

    plt.title("HTTP Status Code Distribution")
    plt.xlabel("HTTP Status Code")
    plt.ylabel("Number of Requests")

    plt.grid(axis="y", linestyle="--", alpha=0.5)

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "status_code_distribution.png",
        dpi=300
    )

    plt.close()

    # 3. Top 10 Visitor IPs - Bar chart
    top_ips = results["top_ips"]

    plt.figure(figsize=(11, 6))

    plt.bar(
        top_ips.index,
        top_ips.values
    )

    plt.title("Top 10 Visitor IP Addresses")
    plt.xlabel("IP Address")
    plt.ylabel("Number of Requests")

    plt.xticks(rotation=45, ha="right")

    plt.grid(axis="y", linestyle="--", alpha=0.5)

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "top_10_visitor_ips.png",
        dpi=300
    )

    plt.close()

    print("\n========== VISUALIZATION REPORT ==========")

    print("1. traffic_by_hour.png")
    print("2. status_code_distribution.png")
    print("3. top_10_visitor_ips.png")

    print(f"\nCharts saved in: {OUTPUT_DIR}")

    print("==========================================")

    
if __name__ == "__main__":

    if not INPUT_FILE.exists():

        print("Cleaned log file not found. Run cleaning.py first.")

    else:

        from analysis import analyze_logs

        logs_df = pd.read_csv(INPUT_FILE)

        logs_df["timestamp"] = pd.to_datetime(
            logs_df["timestamp"],
            utc=True
        )

        analysis_results = analyze_logs(logs_df)

        generate_visualizations(analysis_results)

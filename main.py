
from pathlib import Path
import pandas as pd

from src.cleaning import parse_log_file
from src.analysis import analyze_logs
from src.visuals import generate_visualizations


def main():

    print("\n" + "=" * 60)
    print("       WEB SERVER LOG ANALYZER & SECURITY MONITOR")
    print("=" * 60)

    # STEP 1: Parse and clean logs
    print("\nSTEP 1: PARSING AND CLEANING LOG FILE")

    cleaned_df, corrupted_count = parse_log_file()

    if cleaned_df.empty:
        print("No valid log records found. Program stopped.")
        return

    # STEP 2: Analyze logs
    print("\nSTEP 2: ANALYZING WEB SERVER LOGS")

    results = analyze_logs(cleaned_df)

    # STEP 3: Generate charts
    print("\nSTEP 3: GENERATING VISUALIZATIONS")

    generate_visualizations(results)

    # STEP 4: Final summary
    print("\n" + "=" * 60)
    print("                 PROJECT SUMMARY")
    print("=" * 60)

    print(f"Valid log records       : {len(cleaned_df)}")
    print(f"Corrupted log records   : {corrupted_count}")
    print(f"Suspicious IP addresses : {len(results['suspicious_ips'])}")

    print("\nGenerated output files:")

    print("- outputs/cleaned_logs.csv")
    print("- outputs/traffic_by_hour.png")
    print("- outputs/status_code_distribution.png")
    print("- outputs/top_10_visitor_ips.png")

    print("\nPROJECT EXECUTED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    main()

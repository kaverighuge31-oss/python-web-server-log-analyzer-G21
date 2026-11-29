
import re
import pandas as pd
from pathlib import Path


# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent

LOG_FILE = BASE_DIR / "data" / "access.log"
OUTPUT_FILE = BASE_DIR / "outputs" / "cleaned_logs.csv"


# Apache access log pattern with named groups
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) '
    r'\S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) '
    r'(?P<url>\S+) '
    r'HTTP/\d\.\d" '
    r'(?P<status>\d{3}) '
    r'(?P<bytes>\d+) '
    r'"(?P<referer>[^"]*)" '
    r'"(?P<user_agent>[^"]*)"'
)


def parse_log_file():

    records = []
    corrupted_count = 0

    # Check whether log file exists
    if not LOG_FILE.exists():
        print("Error: access.log file not found!")
        return pd.DataFrame(), corrupted_count

    # Read log file
    with open(LOG_FILE, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            # Skip empty lines
            if not line:
                corrupted_count += 1
                continue

            # Match log pattern
            match = LOG_PATTERN.match(line)

            if match:

                record = match.groupdict()

                try:

                    # Convert timestamp
                    record["timestamp"] = pd.to_datetime(
                        record["timestamp"],
                        format="%d/%b/%Y:%H:%M:%S %z"
                    )

                    # Convert numeric columns
                    record["status"] = int(record["status"])
                    record["bytes"] = int(record["bytes"])

                    records.append(record)

                except (ValueError, TypeError):
                    corrupted_count += 1

            else:
                corrupted_count += 1

    # Create DataFrame
    df = pd.DataFrame(records)

    # Save cleaned data
    if not df.empty:

        df.to_csv(OUTPUT_FILE, index=False)

    print("\n========== LOG PARSING REPORT ==========")
    print(f"Total valid records    : {len(df)}")
    print(f"Corrupted records      : {corrupted_count}")
    print(f"Cleaned CSV saved at   : {OUTPUT_FILE}")
    print("========================================\n")

    return df, corrupted_count


if __name__ == "__main__":

    cleaned_df, corrupted = parse_log_file()

    if not cleaned_df.empty:

        print("First 5 cleaned records:")
        print(cleaned_df.head())

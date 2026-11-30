# Web Server Log Analyzer & Security Monitor

**Project ID:** P20  
**Group Number:** G21

## 1. Project Overview

The Web Server Log Analyzer & Security Monitor is a Python-based project designed to analyze Apache-style web server access logs. It helps understand website traffic, identify server errors, and detect suspicious visitor activities.

The project processes more than 5,000 log records using Regular Expressions, Pandas, NumPy, and Matplotlib. It automatically parses log records, removes corrupted entries, analyzes traffic patterns, identifies suspicious IP addresses, and generates visual reports.

## 2. Problem Statement

Web servers generate large amounts of access logs containing information about visitor IP addresses, timestamps, requested URLs, HTTP methods, status codes, response sizes, and user agents.

Manually analyzing these logs is time-consuming. This project automates log analysis to identify traffic patterns, server errors, and potentially suspicious activities.

## 3. Project Objectives

- Generate and analyze Apache-style web server logs.
- Parse log records using Regular Expressions with named groups.
- Identify and skip corrupted log records.
- Analyze website traffic by hour and day.
- Calculate HTTP status code counts and error rates.
- Identify the top 10 visitor IP addresses.
- Detect suspicious IP addresses using predefined security rules.
- Generate charts using Matplotlib.
- Save cleaned log data as a CSV file.

## 4. Technologies Used

- **Programming Language:** Python
- **Regular Expressions:** re
- **Data Analysis:** Pandas
- **Numerical Computation:** NumPy
- **Data Visualization:** Matplotlib
- **Code Editor:** Visual Studio Code
- **Version Control:** Git and GitHub
- **Web Dashboard:** Streamlit

## 5. Project Features

1. **Log Generation:** Generates 5,500 valid records and 50 corrupted records.
2. **Log Parsing:** Extracts IP address, timestamp, HTTP method, URL, status code, response bytes, and user agent.
3. **Data Cleaning:** Skips corrupted records and saves cleaned data in CSV format.
4. **Traffic Analysis:** Analyzes hourly and daily website traffic.
5. **Error Analysis:** Calculates HTTP status code counts and overall error rate.
6. **Bandwidth Analysis:** Identifies URLs with the highest bandwidth usage.
7. **Security Monitoring:** Detects suspicious IP addresses using repeated failed requests, attack URLs, and suspicious bot user agents.
8. **Data Visualization:** Generates three charts for traffic, status codes, and visitor IP addresses.
9. **HTTP Status Code Percentage Analysis:** Calculates and displays the percentage distribution of each HTTP status code.

## 6. Security Detection Rules

The project identifies suspicious IP addresses using the following conditions:

- Repeated requests to suspicious URLs such as `/admin`, `.php`, `/wp-admin`, and `/.env`.
- Suspicious user agents such as `sqlmap`, `nikto`, and `python-urllib`.
- Repeated failed HTTP requests (403 and 404) combined with suspicious activity.

## 7. Project Structure

```text

python-web-server-log-analyzer-G21/
│
├── data/
│   ├── generate_data.py
│   └── access.log
│
├── src/
│   ├── cleaning.py
│   ├── analysis.py
│   └── visuals.py
│
├── outputs/
│   ├── cleaned_logs.csv
│   ├── traffic_by_hour.png
│   ├── status_code_distribution.png
│   └── top_10_visitor_ips.png
│
├── screenshots/
│   ├── main_execution1.png
│   ├── main_execution2.png
│   ├── main_execution3.png
│   ├── main_execution4.png
│   ├── main_execution5.png
│   ├── cleaned_data.png
│   ├── security_analysis.png
│   ├── status_code_percentage_analysis.png
│   ├── traffic_by_hour.png
│   ├── status_code_distribution.png
│   ├── top_10_visitor_ips.png
│   └── dashboard.png
│
├── main.py
├── dashboard.py
├── requirements.txt
├── .gitignore
└── README.md
```

## 8. Installation and Execution

### Step 1: Clone the Repository

```bash
git clone https://github.com/kaverighuge31-oss/python-web-server-log-analyzer-G21.git
```

### Step 2: Open the Project Folder

```bash
cd python-web-server-log-analyzer-G21
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Virtual Environment

For Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Run the Project

```bash
python main.py
```
The main program automatically generates the log dataset, parses and cleans records, performs analysis, detects suspicious IP addresses, and generates visualizations.

### Step 7: Run the Web Dashboard

```bash
streamlit run dashboard.py
```

## 9. Actual Project Results

The project was successfully executed with the following results:

| Metric | Result |
|---|---:|
| Total generated records | 5,550 |
| Valid records processed | 5,500 |
| Corrupted records skipped | 50 |
| Total error requests | 2,040 |
| Overall error rate | 37.09% |
| Suspicious IP addresses detected | 3 |

### Detected Suspicious IP Addresses

- 185.199.110.153
- 45.33.32.156
- 91.240.118.172

## 10. Generated Visualizations

### 10.1 Traffic by Hour

![Traffic by Hour](outputs/traffic_by_hour.png)

### 10.2 Status Code Distribution

![Status Code Distribution](outputs/status_code_distribution.png)

### 10.3 Top 10 Visitor IP Addresses

![Top 10 Visitor IPs](outputs/top_10_visitor_ips.png)

## 11. Execution Screenshots

### Main Program Execution
![Main Execution](screenshots/main_execution1.png)

### Security Analysis Results
![Security Analysis](screenshots/security_analysis.png)

### HTTP Status Code Percentage Analysis
![Status Code Percentage Analysis](screenshots/status_code_percentage_analysis.png)

### Cleaned Dataset
![Cleaned Dataset](screenshots/cleaned_data.png)

### Web Dashboard
![Web Dashboard](screenshots/dashboard.png)

## 12. Web-Based Security Dashboard

The project includes an interactive web dashboard developed using Streamlit.

### Dashboard Features

- Displays total requests, successful requests, error requests and overall error rate.
- Visualizes website traffic by hour using a line chart.
- Displays HTTP status-code distribution using a bar chart.
- Shows the top 10 visitor IP addresses.
- Detects suspicious IP addresses using security rules.
- Displays HTTP request method statistics.
- Allows users to upload new cleaned web server log CSV files.
- Automatically updates dashboard metrics, charts and security monitoring results after CSV upload.
- Displays cleaned log records in an interactive table.

### Running the Dashboard

After activating the virtual environment and installing dependencies, run:

```bash
streamlit run dashboard.py
```

Open the local URL displayed in the terminal, usually:

```text
http://localhost:8501
```

### CSV Upload Instructions

1. Open the dashboard.
2. Click Browse Files.
3. Select a cleaned web server log CSV file.
4. The dashboard validates the required columns.
5. Metrics, charts and suspicious IP detection results update automatically.

**Required CSV columns:** `ip`, `timestamp`, `method`, `url`, `status`, `bytes`, `referer`, `user_agent`.

## 13. Team Members

| Roll Number | Student Name |
|---|---|
| FM1115 | Dighe Snehal Valmik |
| FM1116 | Ghuge Kaveri Pandurang |

**Group Number:** G21


## 14. Conclusion

The Web Server Log Analyzer & Security Monitor successfully automates the analysis of Apache-style web server logs. It processes valid records, skips corrupted entries, analyzes website traffic, calculates server errors, and detects suspicious visitor activities.

The project demonstrates the practical use of Python, Regular Expressions, Pandas, NumPy, and Matplotlib for log analysis and basic security monitoring.

## 15. Resume Description

Developed a log analytics tool that parses 5,000+ web server log lines with regular expressions and flags suspicious traffic using Pandas and NumPy.
## Security Analysis Notes

The analyzer identifies suspicious IP addresses based on patterns found in the web server logs.

- Repeated HTTP error responses may indicate unusual activity.
- Frequent requests from an IP address should be reviewed.
- Flagged IP addresses are indicators for investigation, not proof of malicious activity.
- Further monitoring and investigation are recommended before taking security action.

## Dashboard Usage

The project includes an interactive Streamlit dashboard.

To launch the dashboard locally:

1. Install the required packages using `pip install -r requirements.txt`.
2. Open the project folder in the terminal.
3. Run `streamlit run dashboard.py`.
4. Open the local URL displayed in the terminal.

The dashboard displays request statistics, traffic visualizations and suspicious IP information.

## Troubleshooting

- If a Python module is missing, install the dependencies using `pip install -r requirements.txt`.
- If the input log file is not found, check that `data/access.log` exists.
- If the dashboard does not start, verify that Streamlit is installed.
- If the dashboard is already using port 8501, check the terminal for the alternative local URL.
  

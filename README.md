# SENTINEL - Security Log Analyzer

A web-based security log analysis tool that processes Apache access logs and server logs to identify suspicious activity, summarize events, and generate downloadable security reports.

## Overview

SENTINEL helps developers and system administrators understand activity recorded in log files through an interactive dashboard. Upload a log file, analyze its contents, review security metrics, and export the results as CSV or PDF reports.

## Features

- Apache access log analysis
- Server log analysis with INFO, WARNING, and ERROR classification
- Identification of high-activity IP addresses
- Interactive security analytics dashboard
- Downloadable CSV reports
- Downloadable PDF reports
- File validation and 5 MB upload limit
- In-memory processing of uploaded files

## Tech Stack

- Python
- FastAPI
- HTML5
- CSS3
- JavaScript
- Chart.js
- ReportLab
- REST APIs

## Supported Log Formats

### Apache Access Logs

- Total and valid requests
- Unique IP addresses
- Top active IP addresses
- Suspicious IP detection based on request frequency

### Server Logs

- INFO events
- WARNING events
- ERROR events
- Unclassified entries
- Total log entry statistics

## Getting Started

### Prerequisites

- Python 3.11 or later
- Git

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/soniyakuchekar71/Security-Log-Analyzer.git
   ```

2. Navigate to the project:

   ```bash
   cd Security-Log-Analyzer
   ```

3. Create a virtual environment:

   ```bash
   python -m venv .venv
   ```

4. Activate it on Windows:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

5. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

6. Start the application:

   ```bash
   python -m uvicorn app:app --reload
   ```

7. Open http://127.0.0.1:8000 in your browser.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/analyze/apache` | Analyze Apache access logs |
| POST | `/api/analyze/server` | Analyze server logs |
| POST | `/api/report/csv` | Generate CSV report |
| POST | `/api/report/pdf` | Generate PDF report |

## Use Cases

- Reviewing web server traffic
- Identifying unusually active IP addresses
- Monitoring server errors and warnings
- Generating security analysis reports

## Future Improvements

- Advanced anomaly detection
- IP reputation integration
- Real-time log monitoring
- Additional log format support

## Author

**Soniya Kuchekar**

[GitHub Profile](https://github.com/soniyakuchekar71)

---

Built with Python and FastAPI.
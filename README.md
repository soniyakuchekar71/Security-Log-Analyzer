# 🔒 Security Log Analyzer

A Python-based Security Log Analyzer that processes server and Apache log files to identify suspicious IP addresses, generate security reports, visualize attack patterns, and export the results as CSV and PDF reports.

---

## 📌 Features

- Analyze Server Logs
- Analyze Apache Logs
- Detect suspicious IP addresses based on request frequency
- Generate CSV security reports
- Generate PDF security reports
- Visualize Top 10 IP addresses using a bar chart
- Menu-driven Command Line Interface (CLI)

---

## 🛠️ Technologies Used

- Python
- Pandas
- Matplotlib
- ReportLab

---

## 📂 Project Structure

```
Security-Log-Analyzer/
│
├── analyzer.py
├── graph.py
├── pdf_report.py
├── README.md
├── requirements.txt
│
├── logs/
│   ├── server.log
│   └── apache.log
│
├── reports/
│   ├── security_report.csv
│   └── Security_Log_Analysis_Report.pdf
│
└── screenshots/
    └── top10_ips.png
```

---

## 🚀 How to Run

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/Security-Log-Analyzer.git
cd Security-Log-Analyzer
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the Analyzer

```bash
python analyzer.py
```

Choose:

```
1. Analyze Server Log
2. Analyze Apache Log
```

### 4. Generate Graph

```bash
python graph.py
```

### 5. Generate PDF Report

```bash
python pdf_report.py
```

---

## 📊 Sample Output

### Console Output

```
======== SECURITY REPORT ========

INFO     : 4
WARNING  : 4
ERROR    : 2

=================================
```

---

## 📁 Generated Reports

- `reports/security_report.csv`
- `reports/Security_Log_Analysis_Report.pdf`
- `screenshots/top10_ips.png`

---

## 📈 CSV Report

The generated CSV contains:

| IP Address | Number of Requests | Status |
|------------|--------------------|--------|
| 66.249.xx.xx | 482 | Suspicious |
| 46.105.xx.xx | 364 | Suspicious |

---

## 📄 PDF Report

The application automatically generates a formatted PDF report containing the analyzed security data.

---

## 📷 Screenshots

<img width="1600" height="939" alt="WhatsApp Image 2026-08-03 at 15 49 11" src="https://github.com/user-attachments/assets/d7f7f11a-00b5-44c5-85ba-2d9d447d83cd" />
<img width="1600" height="935" alt="WhatsApp Image 2026-08-03 at 15 48 22" src="https://github.com/user-attachments/assets/93aa76d2-13e1-4cac-a70c-180027649889" />
<img width="1600" height="949" alt="WhatsApp Image 2026-08-03 at 15 45 11" src="https://github.com/user-attachments/assets/9306b5c1-ade8-4afa-a50d-85225a082f86" />


---

## 📚 Learning Outcomes

This project helped me learn:

- File Handling in Python
- Log File Analysis
- Data Processing using Pandas
- Data Visualization using Matplotlib
- PDF Report Generation using ReportLab
- CSV File Handling
- Command Line Interface (CLI)
- Basic Security Log Analysis

---

## 👩‍💻 Author

**Soniya Kuchekar**

GitHub: https://github.com/yourusername

LinkedIn: https://www.linkedin.com/in/soniya-kuchekar-404a53289/

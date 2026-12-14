
import csv
import io
import re
from collections import Counter
from datetime import datetime, timezone
from html import escape

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse

from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Paragraph,
    Spacer,
)
from reportlab.lib.styles import getSampleStyleSheet

app = FastAPI(
    title="Security Log Analyzer",
    description="Apache and server log security analytics",
    version="2.1.0",
)

MAX_FILE_SIZE = 5 * 1024 * 1024
SUSPICIOUS_THRESHOLD = 20

APACHE_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+\d{3}\s+'
)


def decode_log(content: bytes) -> str:
    if not content:
        raise HTTPException(status_code=400, detail="File is empty.")

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Maximum file size is 5 MB."
        )

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid UTF-8 log file."
        )

    if not text.strip():
        raise HTTPException(
            status_code=400,
            detail="The uploaded log file contains no data."
        )

    return text


def analyze_server_log(text: str) -> dict:
    counts = Counter()
    total = 0
    unclassified = 0

    for line in text.splitlines():
        if not line.strip():
            continue

        total += 1
        found = False

        for level in ("INFO", "WARNING", "ERROR"):
            if re.search(rf"\b{level}\b", line):
                counts[level] += 1
                found = True
                break

        if not found:
            unclassified += 1

    return {
        "log_type": "server",
        "total_lines": total,
        "info": counts["INFO"],
        "warning": counts["WARNING"],
        "error": counts["ERROR"],
        "unclassified_lines": unclassified,
    }


def analyze_apache_log(text: str) -> dict:
    counts = Counter()
    total = 0
    malformed = 0

    for line in text.splitlines():
        if not line.strip():
            continue

        total += 1
        match = APACHE_PATTERN.match(line)

        if match:
            counts[match.group("ip")] += 1
        else:
            malformed += 1

    sorted_ips = sorted(
        counts.items(),
        key=lambda x: (-x[1], x[0])
    )

    return {
        "log_type": "apache",
        "total_lines": total,
        "valid_requests": sum(counts.values()),
        "unique_ips": len(counts),
        "malformed_lines": malformed,
        "top_ips": [
            {"ip": ip, "requests": count}
            for ip, count in sorted_ips[:10]
        ],
        "suspicious_ips": [
            {"ip": ip, "requests": count}
            for ip, count in sorted_ips
            if count >= SUSPICIOUS_THRESHOLD
        ],
        "threshold": SUSPICIOUS_THRESHOLD,
    }


def detect_log_type(text: str) -> str:
    apache = analyze_apache_log(text)

    if apache["valid_requests"] > 0:
        return "apache"

    return "server"


async def read_upload(file: UploadFile) -> str:
    if not file.filename or not file.filename.lower().endswith(".log"):
        raise HTTPException(
            status_code=400,
            detail="Upload a .log file."
        )

    content = await file.read(MAX_FILE_SIZE + 1)
    return decode_log(content)


def get_all_ip_counts(text: str) -> Counter:
    counts = Counter()

    for line in text.splitlines():
        match = APACHE_PATTERN.match(line)

        if match:
            counts[match.group("ip")] += 1

    return counts


def generate_csv(text: str):
    output = io.StringIO()
    writer = csv.writer(output)

    log_type = detect_log_type(text)

    if log_type == "apache":
        analysis = analyze_apache_log(text)
        counts = get_all_ip_counts(text)

        writer.writerow([
            "IP Address",
            "Number of Requests",
            "Status",
        ])

        for ip, count in sorted(
            counts.items(),
            key=lambda x: (-x[1], x[0])
        ):
            writer.writerow([
                ip,
                count,
                "Suspicious"
                if count >= SUSPICIOUS_THRESHOLD
                else "Normal",
            ])

        filename = "security_report.csv"

    else:
        analysis = analyze_server_log(text)

        writer.writerow(["Metric", "Count"])
        writer.writerow(["Total Lines", analysis["total_lines"]])
        writer.writerow(["INFO", analysis["info"]])
        writer.writerow(["WARNING", analysis["warning"]])
        writer.writerow(["ERROR", analysis["error"]])
        writer.writerow([
            "Unclassified Lines",
            analysis["unclassified_lines"],
        ])

        filename = "server_log_report.csv"

    output.seek(0)

    return output.getvalue(), filename


def generate_pdf(text: str):
    log_type = detect_log_type(text)

    buffer = io.BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(letter),
        rightMargin=35,
        leftMargin=35,
        topMargin=35,
        bottomMargin=35,
    )

    styles = getSampleStyleSheet()

    elements = [
        Paragraph(
            "Security Log Analysis Report",
            styles["Title"],
        ),
        Spacer(1, 12),
        Paragraph(
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            styles["Normal"],
        ),
        Spacer(1, 15),
    ]

    if log_type == "apache":
        analysis = analyze_apache_log(text)
        counts = get_all_ip_counts(text)

        elements.append(
            Paragraph(
                f"Log Type: Apache Access Log | "
                f"Requests: {analysis['valid_requests']} | "
                f"Unique IPs: {analysis['unique_ips']} | "
                f"Flagged IPs: {len(analysis['suspicious_ips'])} | "
                f"Threshold: {SUSPICIOUS_THRESHOLD}",
                styles["Normal"],
            )
        )

        elements.append(Spacer(1, 15))

        data = [[
            "IP Address",
            "Requests",
            "Status",
        ]]

        for ip, count in sorted(
            counts.items(),
            key=lambda x: (-x[1], x[0])
        ):
            data.append([
                escape(ip),
                str(count),
                "Suspicious"
                if count >= SUSPICIOUS_THRESHOLD
                else "Normal",
            ])

        filename = "Security_Log_Analysis_Report.pdf"

    else:
        analysis = analyze_server_log(text)

        elements.append(
            Paragraph(
                f"Log Type: Server Log | "
                f"Total Lines: {analysis['total_lines']} | "
                f"Unclassified: {analysis['unclassified_lines']}",
                styles["Normal"],
            )
        )

        elements.append(Spacer(1, 15))

        data = [
            ["Log Level", "Count", "Description"],
            ["INFO", str(analysis["info"]), "Informational events"],
            ["WARNING", str(analysis["warning"]), "Warning events"],
            ["ERROR", str(analysis["error"]), "Error events"],
            [
                "Unclassified",
                str(analysis["unclassified_lines"]),
                "Lines without a recognized severity",
            ],
            [
                "TOTAL",
                str(analysis["total_lines"]),
                "All non-empty log lines",
            ],
        ]

        filename = "Server_Log_Analysis_Report.pdf"

    table = Table(
        data,
        repeatRows=1,
        colWidths=[230, 140, 300],
    )

    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#dce7f3"),
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.HexColor("#14213d"),
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.4,
                colors.HexColor("#b7c4d5"),
            ),
            (
                "ALIGN",
                (1, 1),
                (1, -1),
                "CENTER",
            ),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [
                    colors.white,
                    colors.HexColor("#f1f5f9"),
                ],
            ),
            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                9,
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                9,
            ),
        ])
    )

    elements.append(table)

    document.build(elements)
    buffer.seek(0)

    return buffer, filename


@app.get("/", response_class=HTMLResponse)
async def home():
    return HTMLResponse(r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel | Security Log Analyzer</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
:root {
  --bg:#080d18; --panel:#111a2b; --panel2:#172238;
  --border:#26344b; --text:#edf3fc; --muted:#8c9bb2;
  --green:#38d6a4; --red:#ff647c; --yellow:#ffc56e;
  --blue:#73aaff;
}
* {box-sizing:border-box}
body {
  margin:0;background:var(--bg);color:var(--text);
  font-family:Inter,Segoe UI,Arial,sans-serif;
}
header {
  display:flex;justify-content:space-between;align-items:center;
  padding:20px 5%;border-bottom:1px solid var(--border);
  background:#0c1423;
}
.brand {font-size:21px;font-weight:800;letter-spacing:1px}
.brand span {color:var(--green)}
.status {color:var(--green);font-size:12px}
main {max-width:1200px;margin:auto;padding:35px 22px}
.eyebrow {color:var(--green);font-size:12px;letter-spacing:2px}
h1 {font-size:34px;margin:10px 0}
.subtitle {color:var(--muted);line-height:1.6}
.panel {
  background:var(--panel);border:1px solid var(--border);
  border-radius:13px;padding:23px;margin-top:24px;
}
.upload-grid {
  display:grid;grid-template-columns:1fr 1fr auto;
  gap:15px;align-items:end;
}
label {display:block;color:var(--muted);font-size:13px;margin-bottom:9px}
input,select {
  width:100%;padding:13px;border:1px solid var(--border);
  background:var(--bg);color:var(--text);border-radius:8px;
}
button {
  border:0;border-radius:8px;padding:13px 20px;
  font-weight:700;cursor:pointer;background:var(--green);
  color:#071810;
}
button:disabled {opacity:.5;cursor:wait}
.secondary {background:var(--panel2);color:var(--text);border:1px solid var(--border)}
.hint {font-size:12px;color:var(--muted);margin-top:13px}
#error {color:var(--red);margin-top:12px}
#exportError {color:var(--red);margin-top:12px}
#dashboard {display:none}
.metrics {
  display:grid;grid-template-columns:repeat(4,1fr);gap:15px;
  margin-top:22px;
}
.metric {
  background:var(--panel);border:1px solid var(--border);
  border-radius:12px;padding:20px;
}
.metric small {color:var(--muted)}
.metric h2 {font-size:29px;margin:12px 0 5px}
.metric .note {font-size:12px;color:var(--muted)}
.grid {
  display:grid;grid-template-columns:1.3fr 1fr;gap:18px;
}
h3 {font-size:16px;margin:0 0 18px}
.chart-wrap {height:290px;position:relative}
table {width:100%;border-collapse:collapse;font-size:13px}
th,td {padding:13px 10px;text-align:left;border-bottom:1px solid var(--border)}
th {color:var(--muted);font-weight:500}
td {overflow-wrap:anywhere}
.pill {padding:5px 9px;border-radius:20px;font-size:11px}
.danger {background:#542432;color:#ff9aa9}
.safe {background:#123b31;color:#75e5bd}
.actions {display:flex;gap:10px;flex-wrap:wrap;margin-top:20px}
.empty {color:var(--muted);text-align:center;padding:28px}
.footer {text-align:center;color:var(--muted);font-size:12px;padding:35px}
@media(max-width:800px) {
  .metrics {grid-template-columns:repeat(2,1fr)}
  .grid {grid-template-columns:1fr}
  .upload-grid {grid-template-columns:1fr}
}
@media(max-width:450px) {
  .metrics {grid-template-columns:1fr 1fr}
  h1 {font-size:27px}
  main {padding:25px 14px}
  .panel {padding:16px}
}
</style>
</head>
<body>
<header>
  <div class="brand">◈ SENTINEL<span>.</span></div>
  <div class="status">● ANALYZER ONLINE</div>
</header>

<main>
  <div class="eyebrow">SECURITY INTELLIGENCE / 01</div>
  <h1>Security Log Analyzer</h1>
  <p class="subtitle">
    Analyze server activity, monitor incoming traffic and identify
    unusual request patterns through log-based security analytics.
  </p>

  <section class="panel">
    <h3>Upload log file</h3>
    <form id="uploadForm">
      <div class="upload-grid">
        <div>
          <label for="logType">LOG FORMAT</label>
          <select id="logType">
            <option value="apache">Apache Access Log</option>
            <option value="server">Server Log</option>
          </select>
        </div>
        <div>
          <label for="logFile">SELECT FILE (.LOG)</label>
          <input id="logFile" type="file" accept=".log" required>
        </div>
        <button id="analyzeButton" type="submit">Analyze Log →</button>
      </div>
      <p class="hint">Maximum 5 MB · UTF-8 text logs · Files are not retained</p>
      <div id="error" role="alert"></div>
    </form>
  </section>

  <section id="dashboard">
    <div class="metrics" id="metrics"></div>

    <div class="grid">
      <section class="panel">
        <h3 id="chartTitle">Traffic overview</h3>
        <div class="chart-wrap"><canvas id="mainChart"></canvas></div>
      </section>
      <section class="panel">
        <h3 id="secondaryTitle">Activity distribution</h3>
        <div class="chart-wrap"><canvas id="secondaryChart"></canvas></div>
      </section>
    </div>

    <section class="panel">
      <h3 id="tableTitle">IP address activity</h3>
      <div id="tableContent"></div>
    </section>

    <section class="panel">
      <h3>Export analysis report</h3>
      <p class="hint">Download a report generated from the uploaded log.</p>
      <div class="actions">
        <button class="secondary" id="csvButton">↓ Download CSV</button>
        <button class="secondary" id="pdfButton">↓ Download PDF</button>
      </div>
      <div id="exportError" role="alert"></div>
    </section>
  </section>
</main>
<div class="footer">SENTINEL SECURITY ANALYTICS · PYTHON + FASTAPI</div>

<script>
let mainChart = null;
let secondaryChart = null;
let currentFile = null;
let currentType = null;

const $ = id => document.getElementById(id);
const number = value => Number(value || 0).toLocaleString();

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&":"&amp;",
    "<":"&lt;",
    ">":"&gt;",
    '"':"&quot;",
    "'":"&#39;"
  })[char]);
}

function metric(title, value, note, color="") {
  return `<div class="metric">
    <small>${title}</small>
    <h2 class="${color}">${number(value)}</h2>
    <div class="note">${note}</div>
  </div>`;
}

function destroyCharts() {
  if (mainChart) mainChart.destroy();
  if (secondaryChart) secondaryChart.destroy();
}

function makeChart(id, type, labels, values, label) {
  return new Chart($(id), {
    type,
    data: {
      labels,
      datasets: [{
        label,
        data: values,
        backgroundColor: type === "bar"
          ? "#38d6a4" : ["#38d6a4","#ffc56e","#ff647c","#73aaff"],
        borderColor: "#38d6a4",
        borderWidth: 1,
        borderRadius: type === "bar" ? 5 : 0
      }]
    },
    options: {
      responsive:true,
      maintainAspectRatio:false,
      plugins:{legend:{labels:{color:"#b8c5d8"}}},
      scales: type === "bar" ? {
        x:{ticks:{color:"#8c9bb2"},grid:{color:"#26344b"}},
        y:{beginAtZero:true,ticks:{color:"#8c9bb2"},grid:{color:"#26344b"}}
      } : {}
    }
  });
}

function showApache(data) {
  $("metrics").innerHTML =
    metric("TOTAL REQUESTS",data.valid_requests,"Valid Apache entries") +
    metric("UNIQUE IPs",data.unique_ips,"Distinct client addresses") +
    metric("FLAGGED IPs",data.suspicious_ips.length,"At or above threshold","red") +
    metric("MALFORMED LINES",data.malformed_lines,"Unrecognized log entries");

  $("chartTitle").textContent = "Top 10 IP addresses";
  $("secondaryTitle").textContent = "Traffic distribution";
  $("tableTitle").textContent = "Suspicious IP addresses";

  const ips = data.top_ips;
  const labels = ips.map(x=>x.ip);
  const values = ips.map(x=>x.requests);

  destroyCharts();

  mainChart = makeChart("mainChart","bar",labels,values,"Requests");

  secondaryChart = makeChart(
    "secondaryChart",
    "doughnut",
    ["Valid requests","Malformed lines"],
    [data.valid_requests,data.malformed_lines],
    "Log lines"
  );

  if (!data.suspicious_ips.length) {
    $("tableContent").innerHTML =
      '<div class="empty">No IP addresses crossed the configured threshold.</div>';
  } else {
    $("tableContent").innerHTML = `
      <table>
        <thead><tr><th>IP ADDRESS</th><th>REQUESTS</th><th>STATUS</th></tr></thead>
        <tbody>${data.suspicious_ips.map(item=>`
          <tr>
            <td>${escapeHTML(item.ip)}</td>
            <td>${number(item.requests)}</td>
            <td><span class="pill danger">Flagged</span></td>
          </tr>
        `).join("")}</tbody>
      </table>
      <p class="hint">Flagged at ${data.threshold} or more requests. High volume alone does not establish malicious activity.</p>
    `;
  }
}

function showServer(data) {
  $("metrics").innerHTML =
    metric("TOTAL LINES",data.total_lines,"Non-empty log lines") +
    metric("INFO",data.info,"Informational events","green") +
    metric("WARNING",data.warning,"Warning events","yellow") +
    metric("ERROR",data.error,"Error events","red");

  $("chartTitle").textContent = "Server log severity";
  $("secondaryTitle").textContent = "Log classification";
  $("tableTitle").textContent = "Severity summary";

  destroyCharts();

  mainChart = makeChart(
    "mainChart",
    "bar",
    ["INFO","WARNING","ERROR"],
    [data.info,data.warning,data.error],
    "Events"
  );

  secondaryChart = makeChart(
    "secondaryChart",
    "doughnut",
    ["INFO","WARNING","ERROR","Unclassified"],
    [data.info,data.warning,data.error,data.unclassified_lines],
    "Lines"
  );

  $("tableContent").innerHTML = `
    <table>
      <thead><tr><th>SEVERITY</th><th>COUNT</th><th>STATUS</th></tr></thead>
      <tbody>
        <tr><td>INFO</td><td>${number(data.info)}</td><td><span class="pill safe">Informational</span></td></tr>
        <tr><td>WARNING</td><td>${number(data.warning)}</td><td><span class="pill">Review</span></td></tr>
        <tr><td>ERROR</td><td>${number(data.error)}</td><td><span class="pill danger">Error</span></td></tr>
        <tr><td>Unclassified</td><td>${number(data.unclassified_lines)}</td><td>Unclassified</td></tr>
      </tbody>
    </table>`;
}

$("uploadForm").addEventListener("submit",async event=>{
  event.preventDefault();

  const file = $("logFile").files[0];
  const type = $("logType").value;

  if (!file) return;

  $("error").textContent = "";
  $("exportError").textContent = "";
  $("analyzeButton").disabled = true;
  $("analyzeButton").textContent = "Analyzing...";

  try {
    const body = new FormData();
    body.append("file",file);

    const response = await fetch("/api/analyze/"+type,{
      method:"POST",
      body
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Analysis failed.");
    }

    currentFile = file;
    currentType = type;

    $("dashboard").style.display = "block";

    if (type === "apache") showApache(data);
    else showServer(data);

    $("dashboard").scrollIntoView({behavior:"smooth"});

  } catch(error) {
    $("error").textContent = error.message;

  } finally {
    $("analyzeButton").disabled = false;
    $("analyzeButton").textContent = "Analyze Log →";
  }
});

async function downloadReport(format) {
  if (!currentFile || !currentType) return;

  $("exportError").textContent = "";

  const button = $(format+"Button");
  button.disabled = true;

  try {
    const body = new FormData();
    body.append("file",currentFile);

    const response = await fetch("/api/report/"+format,{
      method:"POST",
      body
    });

    if (!response.ok) {
      let message = "Report generation failed.";

      try {
        const error = await response.json();
        message = error.detail || message;
      } catch (_) {}

      throw new Error(message);
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;

    if (format === "csv") {
      link.download = currentType === "apache"
        ? "security_report.csv"
        : "server_log_report.csv";
    } else {
      link.download = currentType === "apache"
        ? "Security_Log_Analysis_Report.pdf"
        : "Server_Log_Analysis_Report.pdf";
    }

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url),1000);

  } catch(error) {
    $("exportError").textContent = error.message;

  } finally {
    button.disabled = false;
  }
}

$("csvButton").addEventListener(
  "click",
  ()=>downloadReport("csv")
);

$("pdfButton").addEventListener(
  "click",
  ()=>downloadReport("pdf")
);
</script>
</body>
</html>
""")


@app.post("/api/analyze/apache")
async def analyze_apache(file: UploadFile = File(...)):
    return analyze_apache_log(await read_upload(file))


@app.post("/api/analyze/server")
async def analyze_server(file: UploadFile = File(...)):
    return analyze_server_log(await read_upload(file))


@app.post("/api/report/csv")
async def download_csv(file: UploadFile = File(...)):
    text = await read_upload(file)

    csv_content, filename = generate_csv(text)

    return StreamingResponse(
        iter([csv_content]),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"'
        },
    )


@app.post("/api/report/pdf")
async def download_pdf(file: UploadFile = File(...)):
    text = await read_upload(file)

    buffer, filename = generate_pdf(text)

    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"'
        },
    )

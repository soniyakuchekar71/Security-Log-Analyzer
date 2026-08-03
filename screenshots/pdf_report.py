import pandas as pd
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
import os

# File paths
csv_file = "reports/security_report.csv"
pdf_file = "reports/Security_Log_Analysis_Report.pdf"

# Check if CSV exists
if not os.path.exists(csv_file):
    print("CSV file not found:", csv_file)
    exit()

# Read CSV file
df = pd.read_csv(csv_file)

# Create reports folder if not exists
os.makedirs("reports", exist_ok=True)

# Create PDF
doc = SimpleDocTemplate(pdf_file, pagesize=letter)

elements = []

styles = getSampleStyleSheet()

# Title
title = Paragraph("Security Log Analysis Report", styles["Title"])
elements.append(title)
elements.append(Spacer(1, 20))

# Convert dataframe to table
data = [list(df.columns)] + df.values.tolist()

table = Table(data)

table.setStyle(
    TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), "#cccccc"),
        ("TEXTCOLOR", (0, 0), (-1, 0), "#000000"),
        ("GRID", (0, 0), (-1, -1), 0.5, "#000000"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ])
)

elements.append(table)

# Build PDF
doc.build(elements)

print("PDF report generated successfully!")
print("Saved at:", pdf_file)

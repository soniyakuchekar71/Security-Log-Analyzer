import csv

ip_count = {}

with open("logs/apache.log", "r") as file:
    for line in file:
        ip = line.split()[0]

        if ip in ip_count:
            ip_count[ip] += 1
        else:
            ip_count[ip] = 1

sorted_ips = sorted(ip_count.items(), key=lambda x: x[1], reverse=True)

with open("security_report.csv", "w", newline="") as csvfile:
    writer = csv.writer(csvfile)

    writer.writerow(["IP Address", "Number of Requests", "Status"])

    for ip, count in sorted_ips:
        if count >= 20:
            status = "Suspicious"
        else:
            status = "Normal"

        writer.writerow([ip, count, status])

print("Security report exported successfully!")
print("File created: security_report.csv")
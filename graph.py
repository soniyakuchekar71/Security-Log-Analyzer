import matplotlib.pyplot as plt

ip_count = {}

with open("logs/apache.log", "r") as file:
    for line in file:
        ip = line.split()[0]

        if ip in ip_count:
            ip_count[ip] += 1
        else:
            ip_count[ip] = 1

sorted_ips = sorted(ip_count.items(), key=lambda x: x[1], reverse=True)

top10 = sorted_ips[:10]

ips = []
counts = []

for ip, count in top10:
    ips.append(ip)
    counts.append(count)

plt.figure(figsize=(12,6))
plt.bar(ips, counts)

plt.title("Top 10 IP Addresses by Number of Requests")
plt.xlabel("IP Address")
plt.ylabel("Requests")

plt.xticks(rotation=45)

plt.tight_layout()

plt.savefig("top10_ips.png")

plt.show()
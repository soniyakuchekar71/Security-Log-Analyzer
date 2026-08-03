print("===================================")
print("      SECURITY LOG ANALYZER")
print("===================================")
print("1. Analyze Server Log")
print("2. Analyze Apache Log")

choice = input("\nEnter your choice (1/2): ")

if choice == "1":
    filename = "logs/server.log"

    info = 0
    warning = 0
    error = 0

    with open(filename, "r") as file:
        for line in file:
            if "INFO" in line:
                info += 1
            elif "WARNING" in line:
                warning += 1
            elif "ERROR" in line:
                error += 1

    print("\n========= SECURITY REPORT =========")
    print(f"INFO     : {info}")
    print(f"WARNING  : {warning}")
    print(f"ERROR    : {error}")
    print("===================================")

elif choice == "2":
    filename = "logs/apache.log"

    ip_count = {}

    with open(filename, "r") as file:
        for line in file:
            ip = line.split()[0]

            if ip in ip_count:
                ip_count[ip] += 1
            else:
                ip_count[ip] = 1

    sorted_ips = sorted(ip_count.items(), key=lambda x: x[1], reverse=True)

    print("\n========== TOP 10 IP ADDRESSES ==========\n")

    for ip, count in sorted_ips[:10]:
        print(f"{ip} : {count} requests")

    print("\n=========================================")

    print("\n========== SUSPICIOUS IP ADDRESSES ==========\n")

    threshold = 20
    found = False

    for ip, count in sorted_ips:
        if count >= threshold:
            print(f"{ip} ---> {count} requests")
            found = True

    if not found:
        print("No suspicious IPs found.")

    print("\n===========================================")

else:
    print("Invalid Choice!")
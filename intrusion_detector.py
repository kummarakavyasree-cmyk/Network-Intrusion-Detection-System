
from collections import defaultdict
from datetime import datetime

FAILED_LOGIN_LIMIT = 3
PORT_SCAN_LIMIT = 4
SUSPICIOUS_PORTS = {4444, 31337}


def analyze_logs(filename):
    failed_logins = defaultdict(int)
    accessed_ports = defaultdict(set)
    alerts = []

    total_events = 0

    try:
        with open(filename, "r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, 1):
                line = line.strip()

                if not line or line.startswith("#"):
                    continue

                parts = line.split("|")

                if len(parts) != 4:
                    print(f"Skipping invalid log at line {line_number}")
                    continue

                timestamp, source_ip, event, details = parts
                total_events += 1

                if event == "LOGIN_FAILED":
                    failed_logins[source_ip] += 1

                elif event == "CONNECTION":
                    try:
                        port = int(details.split("=")[1])
                        accessed_ports[source_ip].add(port)

                        if port in SUSPICIOUS_PORTS:
                            alerts.append(
                                f"Suspicious port connection: "
                                f"{source_ip} accessed port {port}"
                            )

                    except (ValueError, IndexError):
                        continue

        for ip, count in failed_logins.items():
            if count >= FAILED_LOGIN_LIMIT:
                alerts.append(
                    f"Repeated failed login attempts: "
                    f"{ip} ({count} attempts)"
                )

        for ip, ports in accessed_ports.items():
            if len(ports) >= PORT_SCAN_LIMIT:
                alerts.append(
                    f"Unusual multiple-port activity: "
                    f"{ip} accessed {len(ports)} different ports"
                )

        return total_events, alerts

    except FileNotFoundError:
        print("Error: Log file not found.")
        return 0, []


def main():
    print("=" * 50)
    print("       NETWORK INTRUSION DETECTION SYSTEM")
    print("=" * 50)

    filename = input("Enter log file name: ").strip()

    total, alerts = analyze_logs(filename)

    if total == 0:
        print("\nNo log events were analysed.")
        return

    print("\n========== ANALYSIS REPORT ==========")
    print("Total events analysed:", total)

    if alerts:
        print("\nPotential security alerts detected:\n")

        for number, alert in enumerate(alerts, 1):
            print(f"{number}. {alert}")

    else:
        print("\nNo suspicious activity detected.")

    print("\nTotal alerts:", len(alerts))
    print("Analysis completed.")


if __name__ == "__main__":
    main()
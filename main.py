import re
from collections import defaultdict
from pathlib import Path

LOG_FILE = Path("sample_logs/auth.log")
REPORT_FILE = Path("reports/incident_report.txt")
THRESHOLD = 3

failed_attempts = defaultdict(int)
successful_logins = []
privileged_activities = []
timeline = []
incidents = []


def analyze_logs():
    if not LOG_FILE.exists():
        print("Error: Authentication log file not found.")
        return

    with LOG_FILE.open("r") as file:
        for line in file:
            failed = re.search(
                r"Failed password for (\w+) from ([\d.]+)", line
            )
            accepted = re.search(
                r"Accepted password for (\w+) from ([\d.]+)", line
            )

            if failed:
                username, ip = failed.groups()
                failed_attempts[(username, ip)] += 1
                timeline.append(line.strip())

            elif accepted:
                username, ip = accepted.groups()
                successful_logins.append((username, ip))
                timeline.append(line.strip())

            if "sudo:" in line and "COMMAND=" in line:
                privileged_activities.append(line.strip())
                timeline.append(line.strip())

    detect_incidents()
    generate_report()


def detect_incidents():

    for (username, ip), count in failed_attempts.items():
        if count >= THRESHOLD:
            incidents.append({
                "type": "Repeated Failed Login Attempts",
                "severity": "MEDIUM",
                "details": f"{count} failed attempts for {username} from {ip}"
            })

            for user, source_ip in successful_logins:
                if user == username and source_ip == ip:
                    incidents.append({
                        "type": "Successful Login After Repeated Failures",
                        "severity": "HIGH",
                        "details": f"{username} successfully logged in from {ip} after repeated failures"
                    })
                    break

    for activity in privileged_activities:
        incidents.append({
            "type": "Privileged Command Activity",
            "severity": "MEDIUM",
            "details": activity
        })


def generate_report():

    with REPORT_FILE.open("w") as report:
        report.write("MINI-SOC SECURITY INCIDENT REPORT\n")
        report.write("=" * 45 + "\n\n")

        report.write("INCIDENT SUMMARY\n")
        report.write(f"Total failed logins: {sum(failed_attempts.values())}\n")
        report.write(f"Total successful logins: {len(successful_logins)}\n")
        report.write(f"Privileged activities: {len(privileged_activities)}\n")
        report.write(f"Total incidents detected: {len(incidents)}\n\n")

        report.write("DETECTED INCIDENTS\n")

        if incidents:
            for number, incident in enumerate(incidents, start=1):
                report.write(f"\nIncident {number}\n")
                report.write(f"Type: {incident['type']}\n")
                report.write(f"Severity: {incident['severity']}\n")
                report.write(f"Details: {incident['details']}\n")
        else:
            report.write("No suspicious incidents detected.\n")

        report.write("\nEVENT TIMELINE\n")
        for event in timeline:
            report.write("- " + event + "\n")

        report.write("\nRECOMMENDATIONS\n")
        report.write("- Investigate repeated failed login attempts.\n")
        report.write("- Verify successful logins following repeated failures.\n")
        report.write("- Review privileged commands for authorization.\n")
        report.write("- Strengthen passwords and enable multi-factor authentication.\n")

        report.write("\nLIMITATIONS\n")
        report.write(
            "This tool analyses supplied sample logs only. "
            "Severity levels are rule-based and require human investigation. "
            "Alerts do not prove that a system has been compromised.\n"
        )

    print("\nSecurity log analysis completed!")
    print("Failed login attempts:", sum(failed_attempts.values()))
    print("Successful logins:", len(successful_logins))
    print("Privileged activities:", len(privileged_activities))
    print("Total incidents detected:", len(incidents))
    print("Report saved to:", REPORT_FILE)


if __name__ == "__main__":
    analyze_logs()

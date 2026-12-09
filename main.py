import re
import html
from collections import defaultdict
from pathlib import Path

LOG_FILE = Path("sample_logs/auth.log")
REPORT_FILE = Path("reports/incident_report.txt")
HTML_REPORT = Path("reports/incident_report.html")

THRESHOLD = 3

# Terminal colours
RED = "\033[91m"
ORANGE = "\033[38;5;208m"
GREEN = "\033[92m"
RESET = "\033[0m"

SEVERITY_COLORS = {
    "HIGH": RED,
    "MEDIUM": ORANGE,
    "LOW": GREEN
}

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
    generate_html_report()
    display_results()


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

    for username, ip in successful_logins:
        if (username, ip) not in failed_attempts:
            incidents.append({
                "type": "Normal Successful Login",
                "severity": "LOW",
                "details": f"{username} successfully logged in from {ip} without preceding failed attempts"
            })
def generate_report():

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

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


def generate_html_report():

    HTML_REPORT.parent.mkdir(parents=True, exist_ok=True)

    with HTML_REPORT.open("w") as report:
        report.write("""
<!DOCTYPE html>
<html>
<head>
<title>Mini-SOC Incident Report</title>
<style>
body {
    font-family: Arial, sans-serif;
    margin: 40px;
    background: #f4f6f9;
    color: #222;
}
h1, h2 {
    color: #17365d;
}
.card {
    background: white;
    padding: 20px;
    margin-bottom: 20px;
    border-radius: 8px;
}
.incident {
    background: white;
    padding: 15px;
    margin-bottom: 12px;
    border-left: 6px solid #999;
    border-radius: 5px;
}
.HIGH {
    color: red;
    font-weight: bold;
}
.MEDIUM {
    color: #e67e00;
    font-weight: bold;
}
.LOW {
    color: green;
    font-weight: bold;
}
.timeline {
    background: white;
    padding: 15px;
    overflow-wrap: anywhere;
}
</style>
</head>
<body>

<h1>MINI-SOC SECURITY INCIDENT REPORT</h1>

<div class="card">
<h2>Incident Summary</h2>
""")

        report.write(f"<p>Total failed logins: {sum(failed_attempts.values())}</p>")
        report.write(f"<p>Total successful logins: {len(successful_logins)}</p>")
        report.write(f"<p>Privileged activities: {len(privileged_activities)}</p>")
        report.write(f"<p>Total incidents detected: {len(incidents)}</p>")
        report.write("</div><h2>Detected Incidents</h2>")

        if incidents:
            for number, incident in enumerate(incidents, start=1):
                severity = html.escape(incident["severity"])
                report.write(f"""
<div class="incident">
<h3>Incident {number}: {html.escape(incident['type'])}</h3>
<p>Severity: <span class="{severity}">{severity}</span></p>
<p>Details: {html.escape(incident['details'])}</p>
</div>
""")
        else:
            report.write("<p>No suspicious incidents detected.</p>")

        report.write("<h2>Event Timeline</h2><div class='timeline'>")

        for event in timeline:
            report.write(f"<p>{html.escape(event)}</p>")

        report.write("</div>")

        report.write("""
<h2>Recommendations</h2>
<div class="card">
<ul>
<li>Investigate repeated failed login attempts.</li>
<li>Verify successful logins following repeated failures.</li>
<li>Review privileged commands for authorization.</li>
<li>Strengthen passwords and enable multi-factor authentication.</li>
</ul>
</div>

<h2>Limitations</h2>
<div class="card">
<p>This tool analyses supplied sample logs only.
Severity levels are rule-based and require human investigation.
Alerts do not prove that a system has been compromised.</p>
</div>

</body>
</html>
""")


def display_results():

    print("\nSecurity log analysis completed!")
    print("Failed login attempts:", sum(failed_attempts.values()))
    print("Successful logins:", len(successful_logins))
    print("Privileged activities:", len(privileged_activities))
    print("Total incidents detected:", len(incidents))

    print("\nDETECTED SECURITY INCIDENTS")

    for number, incident in enumerate(incidents, start=1):
        severity = incident["severity"]
        colour = SEVERITY_COLORS.get(severity, RESET)

        print(f"\nIncident {number}: {incident['type']}")
        print(f"Severity: {colour}{severity}{RESET}")
        print(f"Details: {incident['details']}")

    print("\nText report saved to:", REPORT_FILE)
    print("HTML report saved to:", HTML_REPORT)


if __name__ == "__main__":
    analyze_logs()

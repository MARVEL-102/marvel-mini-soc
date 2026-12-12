# Python-Based Security Log Monitoring and Incident Detection Tool

## 1. Project Overview

This project is a Python-based Mini-SOC tool developed to analyse Linux authentication logs, identify suspicious activities, classify security incidents and generate incident reports.

The application uses simulated Linux authentication logs to demonstrate basic security monitoring and incident detection.

## 2. Project Objectives

- Analyse Linux authentication logs.
- Detect repeated failed login attempts.
- Identify successful logins following repeated failures.
- Detect privileged command activities.
- Identify successful logins without matching failed login records.
- Classify detected incidents according to severity.
- Generate automated text and HTML incident reports.

## 3. Technologies Used

- Kali Linux
- Python 3
- Regular Expressions
- HTML
- CSS
- Linux Authentication Logs
- Nano Text Editor
- Git and GitHub

No external Python packages are required.

## 4. Project Structure

```text
marvel-mini-soc/
├── main.py
├── README.md
├── sample_logs/
│   └── auth.log
├── reports/
│   ├── incident_report.txt
│   └── incident_report.html
├── screenshots/
└── documentation/
```

## 5. Detection Capabilities

The application implements the following detection rules:

### A. Repeated Failed Login Attempts
Detects three or more failed login attempts involving the same username and source IP address.

**Severity: MEDIUM**

### B. Successful Login After Repeated Failures
Identifies a successful login involving the same username and source IP address after repeated failed attempts.

**Severity: HIGH**

### C. Privileged Command Activity
Identifies recorded privileged command activity in authentication logs.

**Severity: MEDIUM**

### D. Normal Successful Login
Identifies successful logins without matching failed login records for the same username and source IP address.

**Severity: LOW**

These severity classifications are rule-based investigation priorities and do not independently confirm whether a system has been compromised.

## 6. Alert Severity Classification

- **HIGH:** Serious security concerns requiring urgent investigation.
- **MEDIUM:** Suspicious activities requiring attention.
- **LOW:** Events without suspicious patterns identified by the current detection rules.

Severity levels are displayed using colours in the terminal and HTML incident report.

## 7. Installation and Execution

### Step 1: Clone the repository

```bash
git clone https://github.com/MARVEL-102/marvel-mini-soc.git
```

### Step 2: Enter the project directory

```bash
cd marvel-mini-soc
```

### Step 3: Run the application

```bash
python3 main.py
```

### Step 4: View the text report

```bash
cat reports/incident_report.txt
```

### Step 5: View the HTML report

```bash
firefox reports/incident_report.html
```

## 8. Testing and Expected Results

When the supplied sample authentication log is analysed, the application identifies:

- 4 failed login attempts.
- 3 successful login records.
- 1 privileged command activity.
- 5 detected incident entries.

The results are based on the supplied synthetic training logs.

## 9. Generated Reports

The application automatically generates two reports:

- `incident_report.txt`
- `incident_report.html`

Both reports contain an incident summary, detected incidents, severity classifications, event timeline, recommendations and limitations.

## 10. Limitations

- The application analyses supplied log files rather than monitoring a live system.
- Detection depends on predefined rules.
- It does not independently confirm account compromise.
- It does not automatically block suspicious IP addresses.
- Findings require human investigation.

## 11. Conclusion

This project demonstrates how Python can be used to perform basic security log analysis, identify suspicious authentication patterns, classify incidents and generate security reports.

It provides practical experience in security monitoring, event analysis, incident detection and incident response documentation.

**Project Type:** Defensive Cybersecurity / Mini-SOC

**Author:** MARVEL-102

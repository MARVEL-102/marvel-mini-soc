# Python-Based Security Log Monitoring and Incident Detection Tool

## 1. Project Overview

This project is a simple Python-based Security Operations Center (Mini-SOC) tool developed to analyse authentication logs, identify suspicious activities, classify security incidents, and generate incident reports.

The tool demonstrates basic security monitoring and incident detection using simulated Linux authentication logs.

## 2. Project Objectives

- Analyse Linux authentication logs.
- Detect repeated failed login attempts.
- Identify successful logins following repeated failures.
- Detect privileged command activities.
- Classify detected incidents according to severity.
- Generate an automated security incident report.

## 3. Technologies Used

- Kali Linux
- Python 3
- Regular Expressions
- Nano Text Editor
- Linux Authentication Logs

No external Python packages are required.

## 4. Project Structure

```text
mini-soc-project/
│
├── main.py
├── README.md
│
├── sample_logs/
│   └── auth.log
│
├── reports/
│   └── incident_report.txt
│
├── screenshots/
│
└── documentation/
```

## 5. Detection Capabilities

The tool implements three basic detection rules:

### A. Repeated Failed Login Attempts
Detects three or more failed login attempts involving the same username and source IP address.

Severity: MEDIUM.

### B. Successful Login After Repeated Failures
Identifies a successful login involving the same username and source IP address after repeated failed attempts.

Severity: HIGH.

### C. Privileged Command Activity
Identifies recorded privileged command activity in the authentication logs.

Severity: MEDIUM.

These severity levels are rule-based investigation priorities and do not confirm that a system has been compromised.
### Alert Severity Classification

The Mini-SOC classifies detected security events into three severity levels:

- 🔴 HIGH: Serious security concerns requiring urgent investigation.
- 🟠 MEDIUM: Suspicious activities requiring attention.
- 🟢 LOW: Events with no suspicious pattern identified by the current detection rules.

Severity levels are displayed using colours in the Kali terminal and HTML incident report.

Note: Severity classifications are rule-based and do not independently confirm whether an account or system has been compromised.
## 6. Installation and Execution

### Step 1: Clone the repository

```bash
git clone https://github.com/MARVEL-102/mini-soc-project.git
```

### Step 2: Enter the project directory

```bash
cd mini-soc-project
```

### Step 3: Run the application

```bash
python3 main.py
```

### Step 4: View the generated report

```bash
cat reports/incident_report.txt
```

## 7. Expected Results

When the supplied sample log file is analysed, the tool should identify:

- 4 failed login attempts.
- 2 successful logins.
- 1 privileged activity.
- 3 detected incidents.

The results are based on the supplied synthetic training logs.

## 8. Limitations

- The application analyses a supplied log file rather than monitoring a live system.
- Detection depends on predefined rules.
- It does not independently confirm account compromise.
- It does not automatically block suspicious IP addresses.
- Findings require human investigation.

## 9. Conclusion

This project demonstrates how Python can be used to perform basic security log analysis, identify suspicious authentication patterns, classify incidents, and generate security reports.

It provides practical experience in security monitoring, event analysis, incident detection, and basic incident response documentation.

**Project Type:** Defensive Cybersecurity / Mini-SOC

**Author:** MARVEL-102

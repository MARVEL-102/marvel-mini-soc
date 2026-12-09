# Solution Guide

## 1. Introduction

This guide explains how to operate the Python-Based Security Log Monitoring and Incident Detection Tool and interpret its findings.

The application analyses authentication logs and identifies suspicious security events using predefined detection rules.

## 2. Running the Application

Execute the following command from the project directory:

```bash
python3 main.py
```

The application reads the authentication log stored in:

`sample_logs/auth.log`

After analysis, it generates a report at:

`reports/incident_report.txt`

## 3. Understanding the Detection Rules

### Detection 1: Repeated Failed Login Attempts

The application counts failed login attempts associated with the same username and source IP address.

The detection threshold is three attempts.

**Expected result:** MEDIUM severity.

**Recommended response:**
- Investigate the source of the attempts.
- Review the affected account.
- Consider appropriate account protection measures.

### Detection 2: Successful Login After Repeated Failures

The application checks whether a successful login occurs for the same username and source IP address after repeated failed attempts.

**Expected result:** HIGH severity.

**Recommended response:**
- Review the successful login.
- Verify whether the activity was legitimate.
- Examine other available authentication records.
- Reset credentials if unauthorized access is suspected.

### Detection 3: Privileged Command Activity

The application identifies recorded sudo command activity in the authentication logs.

**Expected result:** MEDIUM severity.

**Recommended response:**
- Review the command executed.
- Verify whether the user was authorized.
- Investigate access to sensitive system files.

## 4. Understanding the Incident Report

The generated report contains:

- Incident summary.
- Number of failed logins.
- Number of successful logins.
- Number of privileged activities.
- Detected incidents and severity levels.
- Event timeline.
- Security recommendations.
- Project limitations.

## Alert Severity Classification

The Mini-SOC uses three severity levels:

- HIGH (Red): Successful login after repeated failed login attempts.
- MEDIUM (Orange): Repeated failed login attempts and privileged command activity.
- LOW (Green): Successful login without recorded failed attempts from the same username and IP.

The severity colours are displayed in the Kali terminal and HTML incident report.

These classifications are rule-based and should be treated as alerts requiring appropriate human investigation.
## 5. Expected Results

Using the supplied training log, the expected results are:

| Event | Result |
|---|---:|
| Failed login attempts | 4 |
| Successful logins | 2 |
| Privileged activities | 1 |
| Detected incidents | 3 |

## 6. Incident Response Process

When suspicious activity is detected, an analyst should:

1. Identify the affected account and source IP.
2. Examine the event timeline.
3. Verify whether the activity is authorized.
4. Determine the potential impact.
5. Recommend appropriate containment measures.
6. Document findings and recovery recommendations.

## 7. Limitations

The tool uses synthetic training logs and predefined detection rules. It does not provide live monitoring, automatic containment, or proof of successful system compromise.

All findings require human review.

## 8. Conclusion

The project demonstrates basic security event monitoring, log analysis, incident classification, and incident response documentation using Python.

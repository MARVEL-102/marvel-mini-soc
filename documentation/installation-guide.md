# Installation Guide

## 1. Requirements

The following are required:

- Kali Linux or another Linux distribution.
- Python 3.
- Git.
- Basic terminal knowledge.

No external Python libraries are required.

## 2. Installation

### Step 1: Obtain the Project

Clone the project repository:

```bash
git clone https://github.com/MARVEL-102/mini-soc-project.git
```

### Step 2: Enter the Project Directory

```bash
cd mini-soc-project
```

### Step 3: Verify Python

```bash
python3 --version
```

### Step 4: Run the Application

```bash
python3 main.py
```

## 3. Viewing the Incident Report

After successful execution, the application generates an incident report.

To view it, run:

```bash
cat reports/incident_report.txt
```

## 4. Troubleshooting

**Problem: Python command not found**

Check whether Python 3 is installed:

```bash
python3 --version
```

**Problem: Authentication log file not found**

Confirm that the sample log file exists:

```bash
ls sample_logs/
```

The expected file is `auth.log`.

**Problem: Report directory not found**

Confirm that the reports directory exists:

```bash
ls
```

## 5. Conclusion

The application can be executed using Python 3 without installing additional packages. It analyses the supplied authentication log and generates a security incident report.

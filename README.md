# Python Security Event Correlation Analyser

## Project Overview

A beginner-friendly Python cybersecurity project that analyses login events to identify potentially suspicious authentication activities.

The analyser uses multiple detection methods to examine failed login attempts, correlate user activities, and generate a security report.

## Project Objectives

- Analyse login events chronologically.
- Track failed login attempts by employee and source IP address.
- Identify repeated failed attempts before successful logins.
- Correlate alerts from multiple detection methods.
- Generate a readable security analysis report.

## Detection Methods

### 1. IP-Based Detection
Counts failed login attempts for each employee and source IP combination.

### 2. Failed Attempts Before Successful Login
Tracks the number of failed login attempts occurring before each successful login.

### 3. Correlation Analysis
Compares alerts from both detection methods to identify employees flagged by both.

## Detection Configuration

- Failed login threshold: 3 attempts
- Alert classification: `POTENTIALLY SUSPICIOUS`
- Below threshold classification: `BELOW ALERT THRESHOLD`

## Sample Analysis Results

| Detection | Employee | Failed Attempts |
|---|---|---:|
| IP-based | employee01 | 5 |
| IP-based | employee02 | 2 |
| IP-based | employee01 | 1 |
| Before success | employee01 | 6 |
| Before success | employee02 | 1 |

**Correlation result:** employee01 was identified by both detection methods.

These alerts indicate potentially suspicious activity and do not independently prove account compromise.

## Project Files

- `analyser.py` — Main Python security analysis program.
- `report.txt` — Generated security analysis report.
- `security_event_correlation_03.ipynb` — Google Colab development notebook.

## Requirements

- Python 3.x
- No external Python packages required.

## How to Run

Clone or download this repository.

Run the analyser from the project directory:

```bash
python analyser.py
```

The analysis results will be displayed in the terminal.

## Skills Demonstrated

- Python dictionaries and lists
- Loops and conditional statements
- Sorting chronological events
- Tuple-based dictionary keys
- Sets and set intersection
- Login event correlation
- File handling and report generation

## Learning Outcomes

This project demonstrates beginner-level practical Python programming applied to cybersecurity event analysis, authentication monitoring, and basic security alert correlation.

**Disclaimer:** This is an educational project using sample login events. It is not a production-grade security monitoring system.

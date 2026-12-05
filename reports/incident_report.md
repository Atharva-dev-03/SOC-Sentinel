# SOC Sentinel — Incident Triage Report

## Executive summary
- Total alerts generated: **6**
- Critical: **1**
- High: **4**
- Medium: **1**

## Alert details
### 1. Successful Login After Repeated Failures — Critical
- Timestamp: 2026-12-01 10:06:00
- Source: `192.0.2.10`
- Description: Account admin logged in successfully after 5 failures from the same IP.
- Evidence:
  - `Failed: 2026-12-01 10:00:00`
  - `Failed: 2026-12-01 10:01:00`
  - `Failed: 2026-12-01 10:02:00`
  - `Failed: 2026-12-01 10:03:00`
  - `Failed: 2026-12-01 10:04:00`
  - `Success: 2026-12-01 10:06:00`
- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings.
### 2. Brute Force — High
- Timestamp: 2026-12-01 10:04:00
- Source: `192.0.2.10`
- Description: 5 failed logins from 192.0.2.10 within 10 minutes.
- Evidence:
  - `admin: 2026-12-01 10:00:00`
  - `admin: 2026-12-01 10:01:00`
  - `admin: 2026-12-01 10:02:00`
  - `admin: 2026-12-01 10:03:00`
  - `admin: 2026-12-01 10:04:00`
- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings.
### 3. Possible SQL Injection — High
- Timestamp: 2026-12-01 11:00:00
- Source: `203.0.113.5`
- Description: Web request contains a suspicious SQL pattern.
- Evidence:
  - `/login?q=' OR 1=1`
- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings.
### 4. Possible Directory Traversal — High
- Timestamp: 2026-12-01 11:01:00
- Source: `203.0.113.6`
- Description: Web request contains a path traversal pattern.
- Evidence:
  - `/../../etc/passwd`
- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings.
### 5. Suspicious PowerShell Pattern — High
- Timestamp: 2026-12-01 11:02:00
- Source: `203.0.113.7`
- Description: Command contains a suspicious PowerShell execution/download pattern.
- Evidence:
  - `powershell.exe -enc VGVzdA==`
- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings.
### 6. Possible Port Scan — Medium
- Timestamp: 2026-12-01 12:00:09
- Source: `203.0.113.50`
- Description: 10 distinct destination ports contacted within 60 seconds.
- Evidence:
  - `Port 20`
  - `Port 21`
  - `Port 22`
  - `Port 23`
  - `Port 24`
  - `Port 25`
  - `Port 26`
  - `Port 27`
  - `Port 28`
  - `Port 29`
- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings.

## Important
This report is generated from synthetic training data. Alerts require analyst validation and are not proof of compromise.

# GRC Risk Automation: NIST NVD API Integrator

## Overview
This Python-based tool automates the prioritization of security vulnerabilities for **Informatica Qatar (IQ)**. By integrating directly with the **NIST National Vulnerability Database (NVD) API**, the script bridges the gap between technical vulnerability data and business risk management.

## The Logic
The script calculates risk using the following formula:
Risk Score = Asset Criticality x CVSS Base Score

- **Asset Criticality:** A 1-5 scale based on the business value of the asset at IQ.
- **CVSS Base Score:** The technical severity score pulled in real-time via the NVD API.

## Features
- **Live API Integration:** Fetches real-time CVE data from NIST.
- **Weighted Risk Scoring:** Custom logic to prioritize remediation based on business impact.
- **Automated Reporting:** Generates a prioritized Risk Register in CSV format for executive review.

## 📊 Automated Risk Output
![Risk Chart](engineering_risk_chart.png)
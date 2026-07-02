# Cloud Security Compliance Checker

Automated cloud security compliance checker mapping GCP infrastructure against NIST CSF controls.

## Features
- IAM policy analysis (least privilege violations)
- Encryption at rest/transit checks
- Firewall rule security assessment
- Monitoring and alerting verification
- Incident response readiness check
- Excel compliance report generation

## Tech Stack
Python, pandas, openpyxl, colorama, NIST CSF

## Run
```bash
pip install pandas openpyxl colorama reportlab
python main.py
```

## Output
- Console report with color-coded findings
- Excel report with Summary, All Findings, Failed Controls, High Risk sheets

## Framework
NIST Cybersecurity Framework (CSF)
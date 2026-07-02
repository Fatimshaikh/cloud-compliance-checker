# NIST CSF Security Controls Database
NIST_CSF_CONTROLS = {
    "ID.AM-1": {
        "name": "Asset Inventory",
        "description": "Physical devices and systems are inventoried",
        "category": "Identify",
        "check": "inventory_check"
    },
    "PR.AC-1": {
        "name": "Identity Management",
        "description": "Identities and credentials are managed",
        "category": "Protect",
        "check": "iam_check"
    },
    "PR.AC-3": {
        "name": "Remote Access Management",
        "description": "Remote access is managed",
        "category": "Protect",
        "check": "remote_access_check"
    },
    "PR.DS-1": {
        "name": "Data at Rest Protection",
        "description": "Data at rest is protected",
        "category": "Protect",
        "check": "encryption_check"
    },
    "PR.DS-2": {
        "name": "Data in Transit Protection",
        "description": "Data in transit is protected",
        "category": "Protect",
        "check": "transit_check"
    },
    "PR.IP-1": {
        "name": "Baseline Configuration",
        "description": "Baseline configuration maintained",
        "category": "Protect",
        "check": "baseline_check"
    },
    "DE.CM-1": {
        "name": "Network Monitoring",
        "description": "Network is monitored for attacks",
        "category": "Detect",
        "check": "monitoring_check"
    },
    "DE.CM-7": {
        "name": "Unauthorized Activity Monitoring",
        "description": "Monitoring for unauthorized activity",
        "category": "Detect",
        "check": "unauthorized_check"
    },
    "RS.RP-1": {
        "name": "Response Plan",
        "description": "Response plan is executed during event",
        "category": "Respond",
        "check": "response_check"
    },
    "RC.RP-1": {
        "name": "Recovery Plan",
        "description": "Recovery plan is executed during event",
        "category": "Recover",
        "check": "recovery_check"
    },
}

# Risk levels
RISK_LEVELS = {
    "HIGH": {"score": 3, "color": "RED"},
    "MEDIUM": {"score": 2, "color": "YELLOW"},
    "LOW": {"score": 1, "color": "GREEN"},
}

# Compliance frameworks mapping
COMPLIANCE_FRAMEWORKS = {
    "NIST_CSF": "NIST Cybersecurity Framework",
    "HIPAA": "Health Insurance Portability Act",
    "SOC2": "Service Organization Control 2",
    "ISO27001": "ISO/IEC 27001",
}
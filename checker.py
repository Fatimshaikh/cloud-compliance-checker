import json
import pandas as pd
from datetime import datetime
from colorama import Fore, Style, init
from controls import NIST_CSF_CONTROLS

# Initialize colorama
init(autoreset=True)


class ComplianceChecker:
    def __init__(self, config_file):
        with open(config_file) as f:
            self.config = json.load(f)
        self.results = []
        self.project_name = self.config.get("project_name", "Unknown")
        self.environment = self.config.get("environment", "Unknown")
        self.assessed_by = self.config.get("assessed_by", "Unknown")

    # ─── IAM CHECKS ───────────────────────────────────────────────
    def check_iam_policies(self):
        users = self.config.get("users", [])
        for user in users:
            # Check for owner role violation
            if "roles/owner" in user.get("roles", []):
                self.results.append({
                    "control_id": "PR.AC-1",
                    "control_name": "Identity Management",
                    "status": "FAIL",
                    "resource": user["email"],
                    "finding": "Owner role assigned - violates least privilege principle",
                    "risk": "HIGH",
                    "recommendation": "Replace roles/owner with specific, minimal roles",
                    "category": "Protect"
                })
            else:
                self.results.append({
                    "control_id": "PR.AC-1",
                    "control_name": "Identity Management",
                    "status": "PASS",
                    "resource": user["email"],
                    "finding": "Appropriate role assignment",
                    "risk": "LOW",
                    "recommendation": "No action needed",
                    "category": "Protect"
                })

            # Check MFA
            if not user.get("mfa_enabled", False):
                self.results.append({
                    "control_id": "PR.AC-3",
                    "control_name": "Remote Access Management",
                    "status": "FAIL",
                    "resource": user["email"],
                    "finding": "MFA not enabled for this account",
                    "risk": "HIGH",
                    "recommendation": "Enable Multi-Factor Authentication immediately",
                    "category": "Protect"
                })
            else:
                self.results.append({
                    "control_id": "PR.AC-3",
                    "control_name": "Remote Access Management",
                    "status": "PASS",
                    "resource": user["email"],
                    "finding": "MFA is enabled",
                    "risk": "LOW",
                    "recommendation": "No action needed",
                    "category": "Protect"
                })

    # ─── ENCRYPTION CHECKS ────────────────────────────────────────
    def check_encryption(self):
        storage = self.config.get("storage", [])
        for bucket in storage:
            if not bucket.get("encryption_enabled"):
                self.results.append({
                    "control_id": "PR.DS-1",
                    "control_name": "Data at Rest Protection",
                    "status": "FAIL",
                    "resource": bucket["name"],
                    "finding": "Encryption at rest not enabled",
                    "risk": "HIGH",
                    "recommendation": "Enable encryption at rest for this bucket",
                    "category": "Protect"
                })
            else:
                self.results.append({
                    "control_id": "PR.DS-1",
                    "control_name": "Data at Rest Protection",
                    "status": "PASS",
                    "resource": bucket["name"],
                    "finding": "Encryption at rest is enabled",
                    "risk": "LOW",
                    "recommendation": "No action needed",
                    "category": "Protect"
                })

            # Check public access
            if bucket.get("public_access"):
                self.results.append({
                    "control_id": "PR.DS-2",
                    "control_name": "Data in Transit Protection",
                    "status": "FAIL",
                    "resource": bucket["name"],
                    "finding": "Bucket is publicly accessible - data exposure risk",
                    "risk": "HIGH",
                    "recommendation": "Disable public access unless explicitly required",
                    "category": "Protect"
                })
            else:
                self.results.append({
                    "control_id": "PR.DS-2",
                    "control_name": "Data in Transit Protection",
                    "status": "PASS",
                    "resource": bucket["name"],
                    "finding": "Bucket is not publicly accessible",
                    "risk": "LOW",
                    "recommendation": "No action needed",
                    "category": "Protect"
                })

    # ─── FIREWALL CHECKS ──────────────────────────────────────────
    def check_firewall(self):
        firewall_rules = self.config.get("firewall_rules", [])
        for rule in firewall_rules:
            if "0-65535" in rule.get("ports", []):
                self.results.append({
                    "control_id": "DE.CM-1",
                    "control_name": "Network Monitoring",
                    "status": "FAIL",
                    "resource": rule["name"],
                    "finding": "Firewall allows ALL ports - major security risk",
                    "risk": "HIGH",
                    "recommendation": "Restrict firewall to only necessary ports",
                    "category": "Detect"
                })
            elif rule.get("source") == "0.0.0.0/0" and "22" in rule.get("ports", []):
                self.results.append({
                    "control_id": "DE.CM-1",
                    "control_name": "Network Monitoring",
                    "status": "FAIL",
                    "resource": rule["name"],
                    "finding": "SSH port open to all internet traffic",
                    "risk": "HIGH",
                    "recommendation": "Restrict SSH access to specific IP ranges",
                    "category": "Detect"
                })
            else:
                self.results.append({
                    "control_id": "DE.CM-1",
                    "control_name": "Network Monitoring",
                    "status": "PASS",
                    "resource": rule["name"],
                    "finding": "Firewall rule is appropriately configured",
                    "risk": "LOW",
                    "recommendation": "No action needed",
                    "category": "Detect"
                })

    # ─── MONITORING CHECKS ────────────────────────────────────────
    def check_monitoring(self):
        monitoring = self.config.get("monitoring", {})

        if not monitoring.get("alerting_enabled"):
            self.results.append({
                "control_id": "DE.CM-7",
                "control_name": "Unauthorized Activity Monitoring",
                "status": "FAIL",
                "resource": "Monitoring System",
                "finding": "Security alerting is not enabled",
                "risk": "MEDIUM",
                "recommendation": "Enable security alerting for suspicious activities",
                "category": "Detect"
            })
        else:
            self.results.append({
                "control_id": "DE.CM-7",
                "control_name": "Unauthorized Activity Monitoring",
                "status": "PASS",
                "resource": "Monitoring System",
                "finding": "Security alerting is enabled",
                "risk": "LOW",
                "recommendation": "No action needed",
                "category": "Detect"
            })

        if not monitoring.get("siem_connected"):
            self.results.append({
                "control_id": "DE.CM-7",
                "control_name": "Unauthorized Activity Monitoring",
                "status": "FAIL",
                "resource": "SIEM System",
                "finding": "No SIEM system connected for centralized monitoring",
                "risk": "MEDIUM",
                "recommendation": "Connect a SIEM solution like Google Security Command Center",
                "category": "Detect"
            })

    # ─── INCIDENT RESPONSE CHECKS ─────────────────────────────────
    def check_incident_response(self):
        ir = self.config.get("incident_response", {})

        if not ir.get("team_trained"):
            self.results.append({
                "control_id": "RS.RP-1",
                "control_name": "Response Plan",
                "status": "FAIL",
                "resource": "Incident Response Team",
                "finding": "Incident response team not trained",
                "risk": "MEDIUM",
                "recommendation": "Conduct incident response training and tabletop exercises",
                "category": "Respond"
            })
        else:
            self.results.append({
                "control_id": "RS.RP-1",
                "control_name": "Response Plan",
                "status": "PASS",
                "resource": "Incident Response Team",
                "finding": "Team is trained for incident response",
                "risk": "LOW",
                "recommendation": "Continue regular training exercises",
                "category": "Respond"
            })

    # ─── RECOVERY CHECKS ──────────────────────────────────────────
    def check_recovery(self):
        recovery = self.config.get("recovery", {})

        if not recovery.get("recovery_plan_exists"):
            self.results.append({
                "control_id": "RC.RP-1",
                "control_name": "Recovery Plan",
                "status": "FAIL",
                "resource": "Recovery Plan",
                "finding": "No documented recovery plan exists",
                "risk": "HIGH",
                "recommendation": "Create and document a comprehensive recovery plan",
                "category": "Recover"
            })
        else:
            self.results.append({
                "control_id": "RC.RP-1",
                "control_name": "Recovery Plan",
                "status": "PASS",
                "resource": "Recovery Plan",
                "finding": "Recovery plan is documented",
                "risk": "LOW",
                "recommendation": "Test recovery plan regularly",
                "category": "Recover"
            })

    # ─── RISK SCORE ───────────────────────────────────────────────
    def calculate_risk_score(self):
        total = len(self.results)
        if total == 0:
            return 0
        passed = sum(1 for r in self.results if r["status"] == "PASS")
        return round((passed / total) * 100, 1)

    # ─── GENERATE REPORT ──────────────────────────────────────────
    def generate_report(self):
        df = pd.DataFrame(self.results)
        score = self.calculate_risk_score()
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        filename = f"compliance_report_{timestamp}.xlsx"

        with pd.ExcelWriter(filename, engine="openpyxl") as writer:
            # Summary sheet
            high = sum(1 for r in self.results if r["risk"] == "HIGH" and r["status"] == "FAIL")
            medium = sum(1 for r in self.results if r["risk"] == "MEDIUM" and r["status"] == "FAIL")
            low = sum(1 for r in self.results if r["risk"] == "LOW" and r["status"] == "FAIL")

            summary = pd.DataFrame([{
                "Project": self.project_name,
                "Environment": self.environment,
                "Assessed By": self.assessed_by,
                "Assessment Date": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "Framework": "NIST CSF",
                "Total Controls Checked": len(self.results),
                "Passed": sum(1 for r in self.results if r["status"] == "PASS"),
                "Failed": sum(1 for r in self.results if r["status"] == "FAIL"),
                "Compliance Score": f"{score}%",
                "Risk Level": "LOW" if score >= 80 else "MEDIUM" if score >= 60 else "HIGH",
                "High Risk Findings": high,
                "Medium Risk Findings": medium,
                "Low Risk Findings": low,
            }])
            summary.to_excel(writer, sheet_name="Summary", index=False)

            # All findings
            df.to_excel(writer, sheet_name="All Findings", index=False)

            # Failed only
            failed = df[df["status"] == "FAIL"]
            if not failed.empty:
                failed.to_excel(writer, sheet_name="Failed Controls", index=False)

            # High risk only
            high_risk = df[(df["risk"] == "HIGH") & (df["status"] == "FAIL")]
            if not high_risk.empty:
                high_risk.to_excel(writer, sheet_name="High Risk Items", index=False)

        return score, filename

    # ─── RUN ALL CHECKS ───────────────────────────────────────────
    def run_all_checks(self):
        print(Fore.CYAN + "\n🔍 Running IAM Policy Checks...")
        self.check_iam_policies()

        print(Fore.CYAN + "🔒 Running Encryption Checks...")
        self.check_encryption()

        print(Fore.CYAN + "🛡️  Running Firewall Checks...")
        self.check_firewall()

        print(Fore.CYAN + "📡 Running Monitoring Checks...")
        self.check_monitoring()

        print(Fore.CYAN + "🚨 Running Incident Response Checks...")
        self.check_incident_response()

        print(Fore.CYAN + "♻️  Running Recovery Checks...")
        self.check_recovery()
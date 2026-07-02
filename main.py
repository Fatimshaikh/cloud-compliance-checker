from colorama import Fore, Style, init
from checker import ComplianceChecker

init(autoreset=True)


def print_banner():
    print(Fore.CYAN + """
╔═══════════════════════════════════════════════════╗
║     Cloud Security Compliance Checker             ║
║     Framework: NIST CSF                           ║
║     Target: Google Cloud Infrastructure           ║
║     Author: Fatima Shaikh                         ║
╚═══════════════════════════════════════════════════╝
    """)


def print_results(checker):
    print(Fore.YELLOW + "\n" + "="*55)
    print(Fore.YELLOW + "         DETAILED FINDINGS")
    print(Fore.YELLOW + "="*55)

    for result in checker.results:
        if result["status"] == "FAIL":
            status_color = Fore.RED
            icon = "❌"
        else:
            status_color = Fore.GREEN
            icon = "✅"

        risk_color = (
            Fore.RED if result["risk"] == "HIGH"
            else Fore.YELLOW if result["risk"] == "MEDIUM"
            else Fore.GREEN
        )

        print(f"\n{icon} {status_color}{result['control_id']} - {result['control_name']}")
        print(f"   Resource  : {result['resource']}")
        print(f"   Finding   : {result['finding']}")
        print(f"   Risk      : {risk_color}{result['risk']}")
        if result["status"] == "FAIL":
            print(f"   Fix       : {Fore.WHITE}{result['recommendation']}")


def print_summary(checker, score, filename):
    total = len(checker.results)
    passed = sum(1 for r in checker.results if r["status"] == "PASS")
    failed = sum(1 for r in checker.results if r["status"] == "FAIL")
    high = sum(1 for r in checker.results
               if r["risk"] == "HIGH" and r["status"] == "FAIL")
    medium = sum(1 for r in checker.results
                 if r["risk"] == "MEDIUM" and r["status"] == "FAIL")

    print(Fore.YELLOW + "\n" + "="*55)
    print(Fore.YELLOW + "         COMPLIANCE SUMMARY")
    print(Fore.YELLOW + "="*55)
    print(f"  Project       : {checker.project_name}")
    print(f"  Environment   : {checker.environment}")
    print(f"  Assessed By   : {checker.assessed_by}")
    print(f"  Framework     : NIST CSF")
    print(Fore.YELLOW + "-"*55)
    print(f"  Total Checks  : {total}")
    print(Fore.GREEN + f"  Passed        : {passed}")
    print(Fore.RED + f"  Failed        : {failed}")
    print(Fore.RED + f"  High Risk     : {high}")
    print(Fore.YELLOW + f"  Medium Risk   : {medium}")
    print(Fore.YELLOW + "-"*55)

    if score >= 80:
        color = Fore.GREEN
        status = "COMPLIANT ✅"
    elif score >= 60:
        color = Fore.YELLOW
        status = "PARTIALLY COMPLIANT ⚠️"
    else:
        color = Fore.RED
        status = "NON-COMPLIANT ❌"

    print(color + f"  Score         : {score}%")
    print(color + f"  Status        : {status}")
    print(Fore.YELLOW + "="*55)
    print(Fore.CYAN + f"\n📊 Report saved: {filename}")
    print(Fore.CYAN + "   Open the Excel file to see full details!\n")


def main():
    print_banner()

    print(Fore.WHITE + "Loading configuration: sample_config.json")
    checker = ComplianceChecker("sample_config.json")

    print(Fore.WHITE + f"Project: {checker.project_name}")
    print(Fore.WHITE + f"Environment: {checker.environment}")

    checker.run_all_checks()

    print_results(checker)

    score, filename = checker.generate_report()

    print_summary(checker, score, filename)


if __name__ == "__main__":
    main()
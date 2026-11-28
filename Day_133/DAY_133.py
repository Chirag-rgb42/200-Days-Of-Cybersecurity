# ==========================================
# Day 133: Automated SQL Injection (SQLi) Query & Parameterization Auditor
# Purpose: Statically audit database repository code for unparameterized SQL string interpolation and enforce prepared statements
# ==========================================

import re

print("=== AUTOMATED SQL INJECTION & PARAMETERIZATION AUDITOR ===")

# Regex patterns to detect raw SQL statements built via unsafe string interpolation
UNSAFE_FSTRING_SQL = re.compile(
    r"""cursor\.execute\(\s*f["']\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\b""",
    re.IGNORECASE
)
UNSAFE_CONCAT_OR_FORMAT_SQL = re.compile(
    r"""cursor\.execute\(\s*["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*(\+|%|\.format\()""",
    re.IGNORECASE
)
SAFE_PARAMETERIZED_SQL = re.compile(
    r"""cursor\.execute\(\s*["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"']*(\?|%s|:\w+)[^"']*["']\s*,\s*[\(\[\{]""",
    re.IGNORECASE
)

# Simulated backend database repository modules
repository_files = {
    "repositories/user_repo.py": [
        "def get_user_by_email(cursor, email):",
        "    # Secure: Parameterized query using placeholder tuple",
        "    cursor.execute(\"SELECT id, email, role FROM users WHERE email = %s\", (email,))",
        "    return cursor.fetchone()"
    ],
    "repositories/legacy_search.py": [
        "def search_orders_by_status(cursor, status, customer_id):",
        "    # Vulnerable: f-string interpolation directly inside SQL execution!",
        "    cursor.execute(f\"SELECT * FROM orders WHERE status = '{status}' AND customer_id = {customer_id}\")",
        "    return cursor.fetchall()"
    ],
    "repositories/audit_export.py": [
        "def fetch_logs_by_ip(cursor, client_ip):",
        "    # Vulnerable: String concatenation (+) in SQL query!",
        "    cursor.execute(\"SELECT timestamp, event FROM audit_logs WHERE ip = '\" + client_ip + \"'\")",
        "    return cursor.fetchall()"
    ]
}

def audit_sql_repositories(files_dict):
    print("[*] Scanning database repository modules for SQL injection risks...\n")
    sqli_alerts = 0

    for filepath, lines in files_dict.items():
        findings = []
        parameterized_count = 0

        for line_num, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if UNSAFE_FSTRING_SQL.search(stripped):
                findings.append(
                    f"Line {line_num} [Critical - SQLi via f-string]: Replace f-string interpolation with parameterized placeholders (%s or ?)."
                )
            elif UNSAFE_CONCAT_OR_FORMAT_SQL.search(stripped):
                findings.append(
                    f"Line {line_num} [Critical - SQLi via Concatenation/Format]: Never build SQL queries using '+', '%', or '.format()'."
                )
            elif SAFE_PARAMETERIZED_SQL.search(stripped):
                parameterized_count += 1

        print(f"[-] Auditing Repository File: {filepath}")
        print(f"    └─ Verified Parameterized Queries: {parameterized_count}")

        if findings:
            sqli_alerts += 1
            print(f"  🚨 [VULNERABILITY DETECTED]: {len(findings)} SQL Injection risk(s) found!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [SECURE]: All database queries enforce prepared statements / parameterization.\n")

    return sqli_alerts

# Execute the SQLi parameterization audit
total_vulnerable = audit_sql_repositories(repository_files)

print("--- SQL INJECTION AUDIT SUMMARY ---")
if total_vulnerable > 0:
    print(f"  ⚠️ [ALERT]: Flagged {total_vulnerable} database module(s) with unparameterized SQL queries!")
    print(f"     └─ Action Required: Refactor all f-string, '+', and '.format()' SQL statements to use bound parameters.")
else:
    print("  ✅ [SECURE]: All audited database modules enforce parameterized queries.")

print("==========================================")
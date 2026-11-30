# ==========================================
# Day 135: Automated BOLA (Broken Object-Level Authorization) & Access Control Auditor
# Purpose: Audit API route configurations and simulated access-control policies for missing object-ownership checks (IDOR)
# ==========================================

import re

print("=== AUTOMATED BOLA / IDOR ACCESS CONTROL SECURITY AUDITOR ===")

# Regex to detect predictable sequential integer path parameters (e.g., /invoices/1042)
SEQUENTIAL_ID_PATTERN = re.compile(r"/\d+(?:/|$)")

# Simulated API endpoint security metadata and access-control test matrix
api_routes_audit = [
    {
        "route": "/api/v1/invoices/9f8a2c1e-4b7d-4e9a-8c12-3d5f6a7b8c9d",
        "method": "GET",
        "auth_required": True,
        "ownership_check_enforced": True,
        "requester_id": "user_101",
        "resource_owner_id": "user_102",
        "actual_http_status": 403  # Properly blocked cross-user access!
    },
    {
        "route": "/api/v1/invoices/1042",
        "method": "GET",
        "auth_required": True,
        "ownership_check_enforced": False, # Vulnerable: Missing ownership check!
        "requester_id": "user_101",
        "resource_owner_id": "user_102",
        "actual_http_status": 200          # Vulnerable: Returned user_102's invoice to user_101!
    },
    {
        "route": "/api/v1/users/55/export-data",
        "method": "POST",
        "auth_required": False,            # Vulnerable: Missing authentication middleware entirely!
        "ownership_check_enforced": False,
        "requester_id": "anonymous",
        "resource_owner_id": "user_55",
        "actual_http_status": 200
    }
]

def audit_bola_access_controls(routes):
    print("[*] Evaluating API routes for Broken Object-Level Authorization (BOLA / IDOR)...\n")
    bola_alerts = 0

    for item in routes:
        route = item["route"]
        method = item["method"]
        auth_req = item["auth_required"]
        owner_check = item["ownership_check_enforced"]
        requester = item["requester_id"]
        owner = item["resource_owner_id"]
        status = item["actual_http_status"]
        findings = []

        # 1. Verify authentication enforcement
        if not auth_req:
            findings.append("Critical - Missing Authentication Middleware: Sensitive object endpoint allows unauthenticated requests.")

        # 2. Verify object-level ownership policy & cross-tenant test result
        is_cross_user_request = (requester != owner)
        if not owner_check or (is_cross_user_request and status == 200):
            findings.append(
                f"Critical - BOLA / IDOR Vulnerability: Requester '{requester}' accessed resource owned by '{owner}' (HTTP {status}). "
                "Enforce strict 'resource.owner_id == current_user.id' validation."
            )

        # 3. Check for easily enumerable sequential integer IDs
        if SEQUENTIAL_ID_PATTERN.search(route):
            findings.append(
                "Low - Predictable Sequential Object ID: Replace incremental integers with UUIDv4 identifiers to hinder enumeration."
            )

        print(f"[-] Auditing Endpoint: {method} {route}")
        print(f"    ├─ Requester vs. Owner : {requester} -> {owner}")
        print(f"    └─ Ownership Enforced  : {owner_check} (HTTP {status})")

        if findings:
            bola_alerts += 1
            print(f"  🚨 [VULNERABILITY DETECTED]: {len(findings)} authorization issue(s) found!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [SECURE]: Cross-user access properly denied (HTTP 403) and UUID identifier enforced.\n")

    return bola_alerts

# Execute the BOLA / IDOR access control audit
total_vulnerable = audit_bola_access_controls(api_routes_audit)

print("--- BOLA / ACCESS CONTROL AUDIT SUMMARY ---")
if total_vulnerable > 0:
    print(f"  ⚠️ [ALERT]: Flagged {total_vulnerable} API endpoint(s) vulnerable to BOLA / IDOR!")
    print(f"     └─ Action Required: Enforce object-level ownership checks on every data query and migrate sequential IDs to UUIDv4.")
else:
    print("  ✅ [SECURE]: All audited API endpoints enforce strict object-level authorization.")

print("==========================================")
# ==========================================
# Day 150 (3/4 Milestone!): Automated RBAC vs. ABAC Least-Privilege & SoD Auditor
# Purpose: Audit IAM role policies for wildcard permissions, Separation of Duties (SoD) conflicts, and missing ABAC checks
# ==========================================

print("=================================================================")
print("   DAY 150 MILESTONE: RBAC / ABAC LEAST-PRIVILEGE IAM AUDITOR    ")
print("=================================================================")

# Conflicting action pairs that violate Separation of Duties (SoD)
SOD_CONFLICT_PAIRS = [
    ("payment:create", "payment:approve"),
    ("iam:write_policy", "audit:delete_logs"),
    ("code:push_main", "release:approve_prod")
]

# Simulated IAM role & ABAC policy definitions
iam_policies = [
    {
        "role_name": "billing-approver-prod",
        "actions": ["payment:read", "payment:approve"],
        "resources": ["arn:corp:payments:prod/*"],
        "environment": "production",
        "conditions": {
            "mfa_verified": True,
            "managed_device": True
        }
    },
    {
        "role_name": "legacy-super-ops",
        "actions": ["*"],                                   # Critical: Unscoped wildcard action!
        "resources": ["*"],                                 # Critical: Unscoped wildcard resource!
        "environment": "production",
        "conditions": {
            "mfa_verified": False,                          # High: Missing MFA requirement for prod!
            "managed_device": False
        }
    },
    {
        "role_name": "finance-all-in-one",
        "actions": ["payment:create", "payment:approve"],   # Critical: Separation of Duties conflict!
        "resources": ["arn:corp:payments:prod/ledger"],
        "environment": "production",
        "conditions": {
            "mfa_verified": True,
            "managed_device": False                         # Medium: Unmanaged device allowed in prod!
        }
    }
]

def audit_iam_policies(policies):
    print("[*] Auditing IAM policies for Least Privilege, SoD conflicts, and ABAC conditions...\n")
    flagged_roles = 0

    for policy in policies:
        role = policy["role_name"]
        actions = set(policy["actions"])
        resources = policy["resources"]
        env = policy["environment"]
        conds = policy["conditions"]
        findings = []

        # 1. Check for wildcard actions or resources
        if "*" in actions:
            findings.append("Critical - Wildcard Action ('*'): Replace with explicit least-privilege action list.")
        if "*" in resources:
            findings.append("Critical - Wildcard Resource ('*'): Scope policy to explicit resource ARNs.")

        # 2. Check Separation of Duties (SoD) conflicts
        for act_a, act_b in SOD_CONFLICT_PAIRS:
            if act_a in actions and act_b in actions:
                findings.append(
                    f"Critical - Separation of Duties (SoD) Conflict: Role combines '{act_a}' and '{act_b}'."
                )

        # 3. Verify Zero-Trust ABAC conditions for production environments
        if env == "production":
            if not conds.get("mfa_verified"):
                findings.append("High - Missing ABAC Condition: Require 'mfa_verified=True' for production access.")
            if not conds.get("managed_device"):
                findings.append("Medium - Missing ABAC Condition: Require 'managed_device=True' for production access.")

        print(f"[-] Auditing Role: {role} (Env: {env})")
        print(f"    ├─ Actions    : {', '.join(sorted(actions))}")
        print(f"    └─ Conditions : {conds}")

        if findings:
            flagged_roles += 1
            print(f"  🚨 [IAM FINDING]: {len(findings)} violation(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [COMPLIANT]: Least-privilege scope, zero SoD conflicts, and ABAC conditions enforced.\n")

    return flagged_roles

total_flagged = audit_iam_policies(iam_policies)

print("--- DAY 150 RBAC / ABAC AUDIT SUMMARY ---")
print(f"  🛡️ Total Roles Audited : {len(iam_policies)}")
print(f"  ⚠️ Roles Flagged       : {total_flagged}")
print("  ✅ IAM Standard        : Explicit actions/ARNs, enforced SoD, and ABAC context checks.")
print("=================================================================")

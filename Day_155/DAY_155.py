# ==========================================
# Day 155: Automated Privileged Access Management (PAM) & JIT Elevation Auditor
# Purpose: Audit standing admin privileges, JIT elevation TTLs, self-approvals, and ticket justifications
# ==========================================

from datetime import datetime, timezone

print("=== AUTOMATED PAM & JUST-IN-TIME (JIT) ELEVATION AUDITOR ===")

CURRENT_AUDIT_TIME = datetime(2026, 12, 24, 16, 20, tzinfo=timezone.utc)
MAX_JIT_DURATION_HOURS = 4
PRIVILEGED_ROLES = {"prod-admin", "iam-admin", "kms-admin", "root-breakglass"}

# Simulated IAM role assignments (checking for standing privilege)
role_assignments = [
    {
        "principal": "alice.sre@corp.local",
        "role": "prod-viewer",
        "assignment_type": "standing"
    },
    {
        "principal": "legacy_ops_bob@corp.local",
        "role": "prod-admin",
        "assignment_type": "standing"          # Critical: Permanent standing admin access!
    }
]

# Simulated Just-in-Time (JIT) elevation requests
jit_elevation_logs = [
    {
        "grant_id": "JIT-701",
        "requester": "charlie.devops@corp.local",
        "approver": "dana.lead@corp.local",
        "role": "prod-admin",
        "ticket_id": "INC-44812",
        "mfa_verified": True,
        "granted_at": datetime(2026, 12, 24, 14, 0, tzinfo=timezone.utc),
        "expires_at": datetime(2026, 12, 24, 16, 0, tzinfo=timezone.utc),
        "still_active": False
    },
    {
        "grant_id": "JIT-702",
        "requester": "eve.engineer@corp.local",
        "approver": "eve.engineer@corp.local", # Critical: Self-approved elevation!
        "role": "iam-admin",
        "ticket_id": "",                       # High: Missing ticket / justification!
        "mfa_verified": False,                 # High: Elevation without MFA!
        "granted_at": datetime(2026, 12, 24, 8, 0, tzinfo=timezone.utc),
        "expires_at": datetime(2026, 12, 24, 16, 0, tzinfo=timezone.utc),  # Overlong 8h TTL + still active past expiry!
        "still_active": True
    }
]

def audit_standing_privileges(assignments):
    print("[*] Checking IAM assignments for permanent standing privileges...\n")
    flagged = 0

    for item in assignments:
        if item["assignment_type"] == "standing" and item["role"] in PRIVILEGED_ROLES:
            flagged += 1
            print(f"[-] Principal: {item['principal']} | Role: {item['role']}")
            print("  🚨 [ZSP VIOLATION]: Permanent standing privileged role detected! Convert to JIT elevation.\n")
        else:
            print(f"[-] Principal: {item['principal']} | Role: {item['role']}")
            print("  ✅ [COMPLIANT]: Low-privilege standing baseline.\n")

    return flagged

def audit_jit_elevations(grants, now_utc):
    print(f"[*] Auditing JIT elevation grants as of {now_utc.strftime('%Y-%m-%d %H:%M UTC')}...\n")
    flagged = 0

    for g in grants:
        gid = g["grant_id"]
        duration_hrs = (g["expires_at"] - g["granted_at"]).total_seconds() / 3600
        findings = []

        if g["requester"] == g["approver"]:
            findings.append("Critical - Self-Approved Elevation: Independent peer/manager approval required.")
        if not g["ticket_id"].strip():
            findings.append("High - Missing Justification Ticket: Require change/incident ticket ID.")
        if not g["mfa_verified"]:
            findings.append("High - Missing MFA Step-Up: Require phishing-resistant MFA on elevation.")
        if duration_hrs > MAX_JIT_DURATION_HOURS:
            findings.append(
                f"Medium - Excessive JIT Duration ({duration_hrs:.1f}h > {MAX_JIT_DURATION_HOURS}h): Cap elevation window."
            )
        if g["still_active"] and now_utc > g["expires_at"]:
            findings.append("Critical - Zombie Elevation Active Past Expiry: Revoke session immediately!")

        print(f"[-] Grant: {gid} | Role: {g['role']} | Requester: {g['requester']} ({duration_hrs:.1f}h)")
        if findings:
            flagged += 1
            print(f"  🚨 [PAM / JIT ALERT]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [JIT COMPLIANT]: Peer-approved, ticketed, MFA-verified, and revoked on time.\n")

    return flagged

standing_alerts = audit_standing_privileges(role_assignments)
jit_alerts = audit_jit_elevations(jit_elevation_logs, CURRENT_AUDIT_TIME)

print("--- PAM & JIT ELEVATION AUDIT SUMMARY ---")
print(f"  ⚠️ Standing Admin Violations : {standing_alerts}/{len(role_assignments)}")
print(f"  ⚠️ JIT Grants Flagged        : {jit_alerts}/{len(jit_elevation_logs)}")
print("  ✅ Zero-Trust PAM Baseline   : Zero Standing Privilege, peer-approved JIT, <=4h TTL, MFA step-up.")
print("=========================================")

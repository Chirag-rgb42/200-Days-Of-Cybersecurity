# ==========================================
# Day 136: Automated Mass Assignment & API Schema Allowlist Validator
# Purpose: Defensively filter incoming JSON payloads against explicit DTO allowlists to block unauthorized property mutation
# ==========================================

print("=== AUTOMATED MASS ASSIGNMENT & API SCHEMA VALIDATOR ===")

# Explicit allowlist of fields a standard user is permitted to update on their profile
USER_PROFILE_ALLOWED_FIELDS = {
    "display_name",
    "bio",
    "timezone",
    "notification_email"
}

# Sensitive internal fields that must never be modified via public profile endpoints
RESTRICTED_SYSTEM_FIELDS = {
    "role",
    "is_admin",
    "permissions",
    "email_verified",
    "account_balance"
}

# Simulated incoming JSON payloads sent to PATCH /api/v1/users/me
incoming_api_payloads = [
    {
        "request_id": "REQ-401",
        "user": "usr_204",
        "payload": {
            "display_name": "Chirag Security",
            "bio": "Building AppSec tools every day.",
            "timezone": "Asia/Kolkata"
        }
    },
    {
        "request_id": "REQ-402",
        "user": "usr_519",
        "payload": {
            "display_name": "Regular User",
            "role": "superadmin",        # Vulnerable: Privilege escalation via Mass Assignment!
            "is_admin": True             # Vulnerable: Unauthorized admin flag injection!
        }
    },
    {
        "request_id": "REQ-403",
        "user": "usr_773",
        "payload": {
            "timezone": "UTC",
            "email_verified": True,      # Vulnerable: Bypassing email verification workflow!
            "account_balance": 50000.00  # Vulnerable: Tampering with internal financial balance!
        }
    }
]

def validate_and_sanitize_payload(payload):
    """Validates incoming JSON keys against an explicit allowlist and flags Mass Assignment attempts."""
    unauthorized_keys = []
    privileged_injections = []
    sanitized_dto = {}

    for key, value in payload.items():
        if key in USER_PROFILE_ALLOWED_FIELDS:
            sanitized_dto[key] = value
        else:
            unauthorized_keys.append(key)
            if key in RESTRICTED_SYSTEM_FIELDS:
                privileged_injections.append(key)

    return sanitized_dto, unauthorized_keys, privileged_injections

def run_mass_assignment_audit(requests_list):
    print("[*] Evaluating incoming API JSON payloads against strict DTO allowlist...\n")
    blocked_attempts = 0

    for req in requests_list:
        req_id = req["request_id"]
        user = req["user"]
        raw_payload = req["payload"]

        clean_data, unknown_fields, restricted_hits = validate_and_sanitize_payload(raw_payload)

        print(f"[-] Inspecting Request {req_id} (User: {user})")
        print(f"    └─ Submitted Keys : {list(raw_payload.keys())}")

        if restricted_hits:
            blocked_attempts += 1
            print(f"  🚨 [MASS ASSIGNMENT BLOCKED]: Detected unauthorized privileged property injection!")
            print(f"     ├─ Restricted Fields Rejected : {restricted_hits}")
            print(f"     └─ Safe Sanitized DTO Output  : {clean_data}\n")
        elif unknown_fields:
            blocked_attempts += 1
            print(f"  ⚠️ [SCHEMA VIOLATION]: Rejected unapproved fields {unknown_fields}; kept {clean_data}\n")
        else:
            print(f"  ✅ [ALLOWED]: Payload matches strict DTO schema ({clean_data}).\n")

    return blocked_attempts

# Execute the Mass Assignment schema audit
total_blocked = run_mass_assignment_audit(incoming_api_payloads)

print("--- MASS ASSIGNMENT VALIDATION SUMMARY ---")
print(f"  🛡️ Total Payloads Evaluated : {len(incoming_api_payloads)}")
print(f"  ⛔ Malicious Payloads Caught: {total_blocked}")
print("  ✅ Defense Mechanism        : Strict DTO property allowlisting active; internal model fields isolated.")
print("==========================================")
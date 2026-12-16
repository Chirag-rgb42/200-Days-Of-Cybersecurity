# ==========================================
# Day 148: Automated WebAuthn / FIDO2 Phishing-Resistant MFA Auditor
# Purpose: Audit FIDO2 Relying Party policies and verify WebAuthn assertion rpIdHash, UV flags, and signCount monotonicity
# ==========================================

import hashlib

print("=== AUTOMATED WEBAUTHN / FIDO2 PHISHING-RESISTANT MFA AUDITOR ===")

EXPECTED_RP_ID = "sso.corp.local"
EXPECTED_RP_ID_HASH = hashlib.sha256(EXPECTED_RP_ID.encode("utf-8")).hexdigest()

# Simulated IAM Relying Party (RP) policy configuration
webauthn_rp_policy = {
    "rp_id": "sso.corp.local",
    "allow_legacy_sms_fallback": True,      # Vulnerable: SMS fallback allows AiTM phishing downgrade!
    "user_verification_requirement": "required",
    "attestation_conveyance": "direct"
}

# Simulated incoming WebAuthn authentication assertions
incoming_fido2_assertions = [
    {
        "attempt_id": "FIDO-301",
        "user": "alice.admin@corp.local",
        "credential_id": "cred_yubikey_991a",
        "claimed_origin_domain": "sso.corp.local",
        "rp_id_hash_hex": hashlib.sha256(b"sso.corp.local").hexdigest(),
        "user_present_flag": True,
        "user_verified_flag": True,
        "stored_sign_count": 41,
        "received_sign_count": 42
    },
    {
        "attempt_id": "FIDO-302",
        "user": "bob.devops@corp.local",
        "credential_id": "cred_passkey_442b",
        "claimed_origin_domain": "sso-corp-login.com",  # Phishing lookalike domain!
        "rp_id_hash_hex": hashlib.sha256(b"sso-corp-login.com").hexdigest(),
        "user_present_flag": True,
        "user_verified_flag": True,
        "stored_sign_count": 15,
        "received_sign_count": 16
    },
    {
        "attempt_id": "FIDO-303",
        "user": "charlie.secops@corp.local",
        "credential_id": "cred_token_778c",
        "claimed_origin_domain": "sso.corp.local",
        "rp_id_hash_hex": hashlib.sha256(b"sso.corp.local").hexdigest(),
        "user_present_flag": True,
        "user_verified_flag": False,                   # Missing PIN/biometric User Verification!
        "stored_sign_count": 88,
        "received_sign_count": 85                      # Counter rollback -> cloned authenticator!
    }
]

def audit_rp_policy(policy):
    print("[*] Auditing WebAuthn Relying Party (RP) IAM Policy...")
    warnings = []
    if policy["allow_legacy_sms_fallback"]:
        warnings.append(
            "High - Phishable MFA Downgrade Enabled: Disable SMS/voice OTP fallback for FIDO2-enrolled accounts to prevent AiTM bypass."
        )
    if policy["user_verification_requirement"] != "required":
        warnings.append(
            "Medium - Weak User Verification Policy: Set 'userVerification' to 'required' (biometric/PIN)."
        )
    for w in warnings:
        print(f"  ⚠️  [RP POLICY FINDING]: {w}")
    print()
    return len(warnings)

def verify_fido2_assertions(assertions):
    print(f"[*] Verifying FIDO2 Assertions against Expected RP ID '{EXPECTED_RP_ID}'...\n")
    blocked_attempts = 0

    for item in assertions:
        aid = item["attempt_id"]
        user = item["user"]
        findings = []

        # 1. Cryptographic RP ID Hash check (blocks AiTM phishing proxies)
        if item["rp_id_hash_hex"] != EXPECTED_RP_ID_HASH:
            findings.append(
                f"Critical - RP ID Hash Mismatch (Signed for '{item['claimed_origin_domain']}'): Blocked phishing proxy / origin mismatch!"
            )

        # 2. Check User Presence (UP) and User Verification (UV) flags
        if not item["user_present_flag"] or not item["user_verified_flag"]:
            findings.append(
                f"High - Insufficient Authenticator Flags (UP={item['user_present_flag']}, UV={item['user_verified_flag']}): Enforce biometric/PIN User Verification."
            )

        # 3. Check signCount monotonicity for cloned authenticator detection
        if item["received_sign_count"] <= item["stored_sign_count"]:
            findings.append(
                f"Critical - Signature Counter Anomaly (received {item['received_sign_count']} <= stored {item['stored_sign_count']}): Possible cloned authenticator! Lock credential."
            )

        print(f"[-] Evaluating Assertion {aid} (User: {user} | Key: {item['credential_id']})")
        if findings:
            blocked_attempts += 1
            print(f"  🚨 [FIDO2 ASSERTION REJECTED]: {len(findings)} security check(s) failed!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [FIDO2 VERIFIED]: Origin rpIdHash matched, UP+UV verified, and signCount incremented ({item['stored_sign_count']} -> {item['received_sign_count']}).\n")

    return blocked_attempts

# Execute RP policy and FIDO2 assertion audits
policy_issues = audit_rp_policy(webauthn_rp_policy)
total_blocked = verify_fido2_assertions(incoming_fido2_assertions)

print("--- WEBAUTHN / FIDO2 IAM AUDIT SUMMARY ---")
print(f"  ⚠️ Relying Party Policy Warnings : {policy_issues}")
print(f"  ⛔ Malicious Assertions Blocked  : {total_blocked}/{len(incoming_fido2_assertions)}")
print("  ✅ Phishing-Resistant Standard   : Strict SHA-256 rpIdHash binding, UV=required, and monotonic signCount.")
print("==========================================")

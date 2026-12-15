# ==========================================
# Day 147: Automated SAML 2.0 XML Signature & Assertion Security Auditor
# Purpose: Audit SAML 2.0 SSO assertions for XML signature binding, SHA-256 algorithms, Audience matching, and expiry windows
# ==========================================

from datetime import datetime, timezone

print("=== AUTOMATED SAML 2.0 SSO ASSERTION SECURITY AUDITOR ===")

EXPECTED_SP_ENTITY_ID = "https://cloud-console.corp.local/saml/metadata"
EXPECTED_ACS_URL = "https://cloud-console.corp.local/saml/acs"
CURRENT_VALIDATION_TIME = datetime(2026, 12, 15, 17, 30, tzinfo=timezone.utc)

# Simulated parsed SAML 2.0 assertions received at the Service Provider ACS endpoint
incoming_saml_assertions = [
    {
        "assertion_id": "_saml_assert_88412",
        "subject_name_id": "alice.engineer@corp.local",
        "assertion_signed": True,
        "signature_covers_parsed_node": True,
        "signature_algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "audience": "https://cloud-console.corp.local/saml/metadata",
        "recipient_acs": "https://cloud-console.corp.local/saml/acs",
        "not_before": datetime(2026, 12, 15, 17, 28, tzinfo=timezone.utc),
        "not_on_or_after": datetime(2026, 12, 15, 17, 33, tzinfo=timezone.utc)
    },
    {
        "assertion_id": "_saml_assert_99104",
        "subject_name_id": "superadmin@corp.local",
        "assertion_signed": True,
        "signature_covers_parsed_node": False,  # Critical: XML Signature Wrapping (XSW) vulnerability!
        "signature_algorithm": "http://www.w3.org/2000/09/xmldsig#rsa-sha1",  # Weak SHA-1 signature!
        "audience": "https://cloud-console.corp.local/saml/metadata",
        "recipient_acs": "https://cloud-console.corp.local/saml/acs",
        "not_before": datetime(2026, 12, 15, 17, 29, tzinfo=timezone.utc),
        "not_on_or_after": datetime(2026, 12, 15, 17, 34, tzinfo=timezone.utc)
    },
    {
        "assertion_id": "_saml_assert_77320",
        "subject_name_id": "bob.analyst@corp.local",
        "assertion_signed": True,
        "signature_covers_parsed_node": True,
        "signature_algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "audience": "https://internal-wiki.corp.local/saml/metadata",  # Cross-SP Assertion Replay!
        "recipient_acs": "https://cloud-console.corp.local/saml/acs",
        "not_before": datetime(2026, 12, 15, 16, 00, tzinfo=timezone.utc),
        "not_on_or_after": datetime(2026, 12, 15, 16, 5, tzinfo=timezone.utc)  # Expired assertion!
    }
]

def audit_saml_assertions(assertions, now_utc):
    print(f"[*] Target SP Entity ID : {EXPECTED_SP_ENTITY_ID}")
    print(f"[*] Validation Time     : {now_utc.strftime('%Y-%m-%d %H:%M UTC')}\n")
    rejected_count = 0

    for item in assertions:
        aid = item["assertion_id"]
        user = item["subject_name_id"]
        sig_alg = item["signature_algorithm"]
        findings = []

        # 1. Verify assertion signature presence and XML Signature Wrapping (XSW) node binding
        if not item["assertion_signed"]:
            findings.append("Critical - Unsigned SAML Assertion: Reject unsigned XML assertions immediately.")
        elif not item["signature_covers_parsed_node"]:
            findings.append(
                "Critical - XML Signature Wrapping (XSW) Risk: Signature URI does not bind to the parsed <saml:Assertion> node!"
            )

        # 2. Enforce RSA-SHA256 XML signature algorithm
        if "rsa-sha1" in sig_alg.lower():
            findings.append(
                "High - Deprecated XML Signature Algorithm ('rsa-sha1'): Migrate IdP/SP signing to 'rsa-sha256'."
            )

        # 3. Validate Audience Restriction & Recipient ACS URL
        if item["audience"] != EXPECTED_SP_ENTITY_ID:
            findings.append(
                f"Critical - Audience Mismatch ('{item['audience']}'): Assertion issued for a different Service Provider!"
            )
        if item["recipient_acs"] != EXPECTED_ACS_URL:
            findings.append(
                f"High - Recipient ACS URL Mismatch ('{item['recipient_acs']}'): Reject assertion."
            )

        # 4. Validate NotBefore and NotOnOrAfter temporal conditions
        if not (item["not_before"] <= now_utc < item["not_on_or_after"]):
            findings.append(
                f"High - Assertion Outside Validity Window ({item['not_before'].strftime('%H:%M')} - {item['not_on_or_after'].strftime('%H:%M')} UTC): Reject expired/replayed token."
            )

        print(f"[-] Inspecting SAML Assertion: {aid} (Subject: {user})")
        print(f"    └─ Audience: {item['audience']}")

        if findings:
            rejected_count += 1
            print(f"  🚨 [SAML SSO REJECTED]: {len(findings)} security validation failure(s)!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [SAML SSO VERIFIED]: Valid RSA-SHA256 node-bound signature, matching Audience, and active window.\n")

    return rejected_count

# Execute the SAML 2.0 SSO security audit
total_rejected = audit_saml_assertions(incoming_saml_assertions, CURRENT_VALIDATION_TIME)

print("--- SAML 2.0 SSO SECURITY AUDIT SUMMARY ---")
print(f"  🛡️ Total Assertions Evaluated : {len(incoming_saml_assertions)}")
print(f"  ⛔ Forged/Invalid Rejected    : {total_rejected}")
print("  ✅ Enterprise SSO Standard    : Node-bound RSA-SHA256 signatures, strict Audience/ACS matching, and tight TTLs.")
print("===========================================")
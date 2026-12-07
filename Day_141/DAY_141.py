# ==========================================
# Day 141: Automated X.509 TLS Certificate Lifecycle & Expiration Auditor
# Purpose: Audit TLS/PKI certificate metadata for expiration thresholds, weak signature algorithms, key sizes, and SANs
# ==========================================

from datetime import datetime, timezone

print("=== AUTOMATED X.509 TLS CERTIFICATE & PKI SECURITY AUDITOR ===")

# Reference audit timestamp (UTC)
CURRENT_AUDIT_TIME = datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc)

# Simulated X.509 certificate inventory across external gateways and internal mTLS services
certificate_inventory = [
    {
        "service": "api.payments-gateway.com",
        "issuer": "DigiCert Global G2 TLS RSA SHA256",
        "expires_at": datetime(2027, 4, 15, 23, 59, tzinfo=timezone.utc),
        "key_algorithm": "RSA",
        "key_bits": 2048,
        "signature_algorithm": "sha256WithRSAEncryption",
        "san_entries": ["api.payments-gateway.com", "payments-gateway.com"]
    },
    {
        "service": "auth.corp-internal.local",
        "issuer": "Corp Internal Root CA",
        "expires_at": datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc),  # Critical: Expires in 4 days!
        "key_algorithm": "ECDSA",
        "key_bits": 256,
        "signature_algorithm": "ecdsa-with-SHA256",
        "san_entries": ["auth.corp-internal.local"]
    },
    {
        "service": "legacy-portal.corp-internal.local",
        "issuer": "Legacy Internal CA",
        "expires_at": datetime(2027, 6, 1, 0, 0, tzinfo=timezone.utc),
        "key_algorithm": "RSA",
        "key_bits": 1024,                                                # Vulnerable: Weak 1024-bit RSA key!
        "signature_algorithm": "sha1WithRSAEncryption",                  # Vulnerable: Deprecated SHA-1 signature!
        "san_entries": []                                                # Vulnerable: Missing Subject Alternative Name!
    }
]

def audit_x509_certificates(certs, now_utc):
    print(f"[*] Reference Audit Timestamp (UTC): {now_utc.strftime('%Y-%m-%d %H:%M UTC')}\n")
    flagged_certs = 0

    for cert in certs:
        svc = cert["service"]
        days_remaining = (cert["expires_at"] - now_utc).days
        key_alg = cert["key_algorithm"]
        key_bits = cert["key_bits"]
        sig_alg = cert["signature_algorithm"]
        sans = cert["san_entries"]
        findings = []

        # 1. Check certificate expiration window
        if days_remaining < 0:
            findings.append(f"Critical - Certificate EXPIRED ({abs(days_remaining)} day(s) ago): Immediate outage risk!")
        elif days_remaining <= 7:
            findings.append(f"Critical - Imminent Expiration ({days_remaining} day(s) remaining): Trigger emergency ACME/PKI renewal.")
        elif days_remaining <= 30:
            findings.append(f"Medium - Upcoming Expiration ({days_remaining} day(s) remaining): Schedule automated certificate rotation.")

        # 2. Validate cryptographic key strength
        if key_alg == "RSA" and key_bits < 2048:
            findings.append(f"High - Weak RSA Key Size ({key_bits}-bit): Upgrade immediately to >= 2048-bit RSA or P-256 ECDSA.")
        elif key_alg == "ECDSA" and key_bits < 256:
            findings.append(f"High - Weak ECDSA Curve ({key_bits}-bit): Enforce >= 256-bit (P-256) elliptic curve keys.")

        # 3. Validate signature hash algorithm
        if "sha1" in sig_alg.lower() or "md5" in sig_alg.lower():
            findings.append(f"Critical - Broken Signature Algorithm ('{sig_alg}'): Re-issue certificate with SHA-256 or SHA-384.")

        # 4. Verify Subject Alternative Name (SAN) coverage
        if svc not in sans:
            findings.append(f"High - Missing SAN Entry: Hostname '{svc}' not present in Subject Alternative Names ({sans}).")

        print(f"[-] Auditing TLS Certificate: {svc}")
        print(f"    ├─ Issuer & Expiry : {cert['issuer']} ({days_remaining} days left)")
        print(f"    └─ Crypto Profile  : {key_alg}-{key_bits} | {sig_alg}")

        if findings:
            flagged_certs += 1
            print(f"  🚨 [PKI FINDING]: {len(findings)} certificate hygiene issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [COMPLIANT]: Strong cryptography, valid SANs, and healthy renewal window.\n")

    return flagged_certs

# Execute the X.509 certificate lifecycle audit
total_flagged = audit_x509_certificates(certificate_inventory, CURRENT_AUDIT_TIME)

print("--- X.509 TLS CERTIFICATE AUDIT SUMMARY ---")
print(f"  🛡️ Total Certificates Audited : {len(certificate_inventory)}")
print(f"  ⚠️ Certificates Flagged       : {total_flagged}")
print("  ✅ PKI Policy Standard        : >= 30-day renewal buffer, >= 2048-bit RSA / P-256 ECDSA, SHA-256+, and strict SANs.")
print("==========================================")
# ==========================================
# Day 142: Automated TLS Protocol & Cipher Suite Hardening Auditor
# Purpose: Audit server TLS configurations for deprecated protocols (TLS 1.0/1.1), weak ciphers, and Perfect Forward Secrecy
# ==========================================

print("=== AUTOMATED TLS PROTOCOL & CIPHER SUITE HARDENING AUDITOR ===")

DEPRECATED_PROTOCOLS = {"SSLv3", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_INDICATORS = ("RC4", "3DES", "DES", "MD5", "NULL", "EXPORT", "CBC")

# Simulated edge gateway and internal service TLS endpoint configurations
tls_endpoints_config = [
    {
        "endpoint": "api.payments-gateway.com:443",
        "enabled_protocols": ["TLSv1.2", "TLSv1.3"],
        "cipher_suites": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256"
        ]
    },
    {
        "endpoint": "legacy-vpn.corp-internal.local:443",
        "enabled_protocols": ["TLSv1.0", "TLSv1.1", "TLSv1.2"],  # Vulnerable: Deprecated TLS 1.0 & 1.1 enabled!
        "cipher_suites": [
            "TLS_RSA_WITH_AES_128_CBC_SHA",                        # Vulnerable: Static RSA (no PFS) + CBC mode!
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA"                        # Vulnerable: Weak 3DES cipher!
        ]
    },
    {
        "endpoint": "partner-webhook.corp-internal.local:8443",
        "enabled_protocols": ["TLSv1.2"],
        "cipher_suites": [
            "ECDHE-RSA-AES256-GCM-SHA384",
            "TLS_RSA_WITH_AES_256_GCM_SHA384"                      # Vulnerable: Lacks ECDHE Perfect Forward Secrecy!
        ]
    }
]

def audit_tls_configurations(endpoints):
    print("[*] Evaluating server TLS protocols and cipher suite policies...\n")
    non_compliant_endpoints = 0

    for ep in endpoints:
        target = ep["endpoint"]
        protocols = ep["enabled_protocols"]
        ciphers = ep["cipher_suites"]
        findings = []

        # 1. Check for deprecated TLS/SSL protocols
        bad_protos = [p for p in protocols if p in DEPRECATED_PROTOCOLS]
        if bad_protos:
            findings.append(
                f"Critical - Deprecated Protocols Enabled ({bad_protos}): Disable SSLv3/TLS 1.0/TLS 1.1; enforce TLS 1.2 and TLS 1.3 only."
            )

        if "TLSv1.3" not in protocols:
            findings.append(
                "Low - TLS 1.3 Not Enabled: Enable TLS 1.3 for faster handshakes and mandatory forward secrecy."
            )

        # 2. Inspect each enabled cipher suite for weak algorithms and Perfect Forward Secrecy
        for cipher in ciphers:
            upper_cipher = cipher.upper()

            # Check weak ciphers / CBC mode
            matched_weak = [w for w in WEAK_CIPHER_INDICATORS if w in upper_cipher]
            if matched_weak:
                findings.append(
                    f"High - Weak Cipher Suite ('{cipher}'): Contains deprecated primitive(s) {matched_weak}. Migrate to AEAD (GCM/ChaCha20)."
                )

            # Check Perfect Forward Secrecy (TLS 1.3 suites inherently enforce PFS; TLS 1.2 requires ECDHE or DHE)
            is_tls13_suite = upper_cipher.startswith("TLS_AES_") or upper_cipher.startswith("TLS_CHACHA20_")
            has_pfs = ("ECDHE" in upper_cipher) or ("DHE" in upper_cipher) or is_tls13_suite
            if not has_pfs:
                findings.append(
                    f"Medium - Missing Perfect Forward Secrecy ('{cipher}'): Static RSA key exchange exposes past sessions if key leaks."
                )

        print(f"[-] Auditing TLS Endpoint: {target}")
        print(f"    ├─ Protocols : {', '.join(protocols)}")
        print(f"    └─ Ciphers   : {len(ciphers)} configured suite(s)")

        if findings:
            non_compliant_endpoints += 1
            print(f"  🚨 [TLS HARDENING FINDING]: {len(findings)} configuration issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [HARDENED]: Enforces TLS 1.2/1.3, AEAD ciphers, and Perfect Forward Secrecy (ECDHE).\n")

    return non_compliant_endpoints

# Execute the TLS protocol and cipher suite audit
total_flagged = audit_tls_configurations(tls_endpoints_config)

print("--- TLS PROTOCOL & CIPHER AUDIT SUMMARY ---")
print(f"  🛡️ Total Endpoints Audited : {len(tls_endpoints_config)}")
print(f"  ⚠️ Endpoints Flagged       : {total_flagged}")
print("  ✅ Hardening Baseline      : TLS 1.2 + TLS 1.3 only, AEAD (GCM / ChaCha20), and mandatory ECDHE Forward Secrecy.")
print("==========================================")
# ==========================================
# Day 145: Automated Mutual TLS (mTLS) & Zero-Trust Service-Mesh Identity Auditor
# Purpose: Audit microservice mTLS enforcement modes, client cert validation, and SPIFFE workload identity allowlists
# ==========================================

import re

print("=== AUTOMATED ZERO-TRUST mTLS & WORKLOAD IDENTITY AUDITOR ===")

SPIFFE_ID_PATTERN = re.compile(r"^spiffe://[a-zA-Z0-9.-]+/ns/[a-zA-Z0-9-]+/sa/[a-zA-Z0-9-]+$")

# Simulated Zero-Trust service mesh policies and incoming mTLS connection attempts
service_mesh_policies = [
    {
        "target_service": "ledger-core-service",
        "namespace": "prod-finance",
        "mtls_mode": "STRICT",
        "verify_client_cert": True,
        "allowed_spiffe_callers": [
            "spiffe://corp.local/ns/prod-finance/sa/payments-gateway",
            "spiffe://corp.local/ns/prod-finance/sa/reconciliation-worker"
        ],
        "observed_caller_spiffe": "spiffe://corp.local/ns/prod-finance/sa/payments-gateway"
    },
    {
        "target_service": "user-profile-service",
        "namespace": "prod-core",
        "mtls_mode": "PERMISSIVE",         # Vulnerable: Allows unencrypted plaintext traffic fallback!
        "verify_client_cert": False,       # Vulnerable: Does not verify client X.509 SVID certificate!
        "allowed_spiffe_callers": [
            "spiffe://corp.local/ns/prod-core/sa/api-edge"
        ],
        "observed_caller_spiffe": "spiffe://corp.local/ns/dev-sandbox/sa/debug-pod"  # Unauthorized cross-namespace caller!
    },
    {
        "target_service": "audit-log-sink",
        "namespace": "prod-security",
        "mtls_mode": "STRICT",
        "verify_client_cert": True,
        "allowed_spiffe_callers": [
            "spiffe://corp.local/ns/prod-finance/sa/payments-gateway"
        ],
        "observed_caller_spiffe": "spiffe://corp.local/ns/prod-marketing/sa/analytics-job"  # Unauthorized caller!
    }
]

def audit_mtls_zero_trust_policies(policies):
    print("[*] Evaluating microservice mTLS enforcement and SPIFFE workload identities...\n")
    non_compliant_services = 0

    for svc in policies:
        name = svc["target_service"]
        ns = svc["namespace"]
        mode = svc["mtls_mode"].upper()
        verify_client = svc["verify_client_cert"]
        allowlist = svc["allowed_spiffe_callers"]
        caller = svc["observed_caller_spiffe"]
        findings = []

        # 1. Enforce STRICT mTLS mode (no plaintext PERMISSIVE fallback)
        if mode != "STRICT":
            findings.append(
                f"Critical - Non-Strict mTLS Mode ('{mode}'): Plaintext HTTP fallback permitted. Enforce 'STRICT' mTLS."
            )

        # 2. Enforce mutual client certificate verification
        if not verify_client:
            findings.append(
                "Critical - Client Certificate Verification Disabled: Server does not validate caller X.509 SVID identity."
            )

        # 3. Validate SPIFFE ID format and explicit service-to-service allowlist
        if not SPIFFE_ID_PATTERN.match(caller):
            findings.append(f"High - Malformed SPIFFE Workload URI ('{caller}'): Reject non-standard identity.")
        elif caller not in allowlist:
            findings.append(
                f"High - Unauthorized Lateral Caller ('{caller}'): Identity not in target service allowlist. Block lateral movement!"
            )

        print(f"[-] Auditing Service: {name} (Namespace: {ns})")
        print(f"    ├─ mTLS Mode & Client Verify : {mode} | verify_client_cert={verify_client}")
        print(f"    └─ Observed Caller Identity  : {caller}")

        if findings:
            non_compliant_services += 1
            print(f"  🚨 [ZERO-TRUST FINDING]: {len(findings)} policy violation(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [ZERO-TRUST COMPLIANT]: STRICT mTLS active and caller SPIFFE ID explicitly authorized.\n")

    return non_compliant_services

# Execute the Zero-Trust mTLS & SPIFFE audit
total_flagged = audit_mtls_zero_trust_policies(service_mesh_policies)

print("--- ZERO-TRUST mTLS & WORKLOAD IDENTITY SUMMARY ---")
print(f"  🛡️ Total Microservices Audited : {len(service_mesh_policies)}")
print(f"  ⚠️ Services Flagged            : {total_flagged}")
print("  ✅ Zero-Trust Baseline         : STRICT mTLS, mandatory client SVID verification, and SPIFFE caller allowlists.")
print("==================================================")
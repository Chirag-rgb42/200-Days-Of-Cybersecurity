# ==========================================
# Day 152: Automated JWT Key Rotation & JWKS Caching Security Auditor
# Purpose: Audit JWT verification policies, signing key age/rotation cadence, and JWKS cache TTLs
# ==========================================

from datetime import datetime, timezone

print("=== AUTOMATED JWT KEY ROTATION & JWKS CACHING AUDITOR ===")

CURRENT_AUDIT_TIME = datetime(2026, 12, 21, 1, 30, tzinfo=timezone.utc)
MAX_SIGNING_KEY_AGE_DAYS = 90
MAX_JWKS_CACHE_TTL_MINUTES = 60
ALLOWED_ASYMMETRIC_ALGS = {"RS256", "ES256"}

# Simulated JWT verifier & JWKS key-ring configurations across microservices
jwt_services_config = [
    {
        "service": "orders-api-gateway",
        "allowed_algorithms": ["RS256", "ES256"],
        "jwks_cache_ttl_minutes": 15,
        "reject_embedded_jwk_header": True,
        "signing_keys": [
            {
                "kid": "key-2026-q4-active",
                "status": "active",
                "created_at": datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
            },
            {
                "kid": "key-2026-q3-retiring",
                "status": "retiring",
                "created_at": datetime(2026, 8, 1, 0, 0, tzinfo=timezone.utc)
            }
        ]
    },
    {
        "service": "legacy-billing-service",
        "allowed_algorithms": ["RS256", "none"],            # Vulnerable: 'none' algorithm permitted!
        "jwks_cache_ttl_minutes": 1440,                     # Risky: 24-hour JWKS cache delays key revocation!
        "reject_embedded_jwk_header": False,                # Vulnerable: Trusts caller-supplied JWK header!
        "signing_keys": [
            {
                "kid": "key-2025-static-01",
                "status": "active",
                "created_at": datetime(2025, 3, 10, 0, 0, tzinfo=timezone.utc)  # Overdue for rotation!
            }
        ]
    }
]

def audit_jwt_jwks_configs(services, now_utc):
    print(f"[*] Auditing JWT & JWKS configurations as of {now_utc.strftime('%Y-%m-%d %H:%M UTC')}...\n")
    flagged_services = 0

    for svc in services:
        name = svc["service"]
        algs = svc["allowed_algorithms"]
        ttl_mins = svc["jwks_cache_ttl_minutes"]
        reject_jwk = svc["reject_embedded_jwk_header"]
        findings = []

        # 1. Check allowed signing algorithms
        if "none" in [a.lower() for a in algs]:
            findings.append("Critical - 'none' JWT Algorithm Allowed: Enables signature bypass; enforce RS256/ES256.")
        disallowed_algs = [a for a in algs if a not in ALLOWED_ASYMMETRIC_ALGS and a.lower() != "none"]
        if disallowed_algs:
            findings.append(f"High - Non-Standard JWT Algorithm(s) {disallowed_algs}: Restrict to {sorted(ALLOWED_ASYMMETRIC_ALGS)}.")

        # 2. Check embedded JWK header rejection
        if not reject_jwk:
            findings.append("Critical - Embedded JWK Header Not Rejected: Verifier must resolve keys only from trusted JWKS.")

        # 3. Check JWKS cache TTL
        if ttl_mins > MAX_JWKS_CACHE_TTL_MINUTES:
            findings.append(
                f"Medium - Long JWKS Cache TTL ({ttl_mins}m > {MAX_JWKS_CACHE_TTL_MINUTES}m): Cap TTL to speed up compromised-key rotation."
            )

        # 4. Check signing key rotation age
        for key in svc["signing_keys"]:
            age_days = (now_utc - key["created_at"]).days
            if key["status"] == "active" and age_days > MAX_SIGNING_KEY_AGE_DAYS:
                findings.append(
                    f"High - Active Key '{key['kid']}' Exceeds Max Age ({age_days}d > {MAX_SIGNING_KEY_AGE_DAYS}d): Rotate signing key."
                )

        print(f"[-] Service: {name} | JWKS Cache TTL: {ttl_mins}m | Reject Embedded JWK: {reject_jwk}")
        if findings:
            flagged_services += 1
            print(f"  🚨 [JWT / JWKS FINDING]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [COMPLIANT]: Strict asymmetric algorithms, bounded JWKS cache, and current key rotation.\n")

    return flagged_services

total_flagged = audit_jwt_jwks_configs(jwt_services_config, CURRENT_AUDIT_TIME)

print("--- JWT KEY ROTATION & JWKS AUDIT SUMMARY ---")
print(f"  🛡️ Services Audited : {len(jwt_services_config)}")
print(f"  ⚠️ Services Flagged  : {total_flagged}")
print("  ✅ Token Baseline   : RS256/ES256 only, no embedded JWK trust, <=60m JWKS TTL, <=90d key rotation.")
print("=============================================")

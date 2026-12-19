# ==========================================
# Day 151: Automated Post-Quantum Cryptography (PQC) Readiness Auditor
# Purpose: Audit cryptographic inventories for quantum-vulnerable asymmetric algorithms,
#           Harvest-Now-Decrypt-Later (HNDL) risk, and NIST PQC (ML-KEM / ML-DSA) migration readiness
# ==========================================

print("=== AUTOMATED POST-QUANTUM CRYPTOGRAPHY (PQC) READINESS AUDITOR ===")

# Algorithms broken by Shor's algorithm on a cryptographically relevant quantum computer
QUANTUM_VULNERABLE_KEM_SIG = {"RSA-2048", "RSA-4096", "ECDSA-P256", "ECDHE-P256", "DH-2048"}

# NIST-standardized PQC or Hybrid schemes
PQC_SAFE_SCHEMES = {"ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87", "X25519+ML-KEM-768", "AES-256-GCM"}

# Threshold in years where HNDL becomes a high-priority migration concern
HNDL_CRITICAL_YEARS = 10

# Simulated Cryptographic Bill of Materials (CBOM) across enterprise systems
cbom_inventory = [
    {
        "system": "long-term-medical-archive",
        "purpose": "Key Exchange",
        "algorithm": "RSA-2048",
        "symmetric_layer": "AES-256-GCM",
        "data_shelf_life_years": 25
    },
    {
        "system": "edge-api-gateway-tls",
        "purpose": "Key Exchange",
        "algorithm": "X25519+ML-KEM-768",
        "symmetric_layer": "AES-256-GCM",
        "data_shelf_life_years": 5
    },
    {
        "system": "firmware-code-signing",
        "purpose": "Digital Signature",
        "algorithm": "ECDSA-P256",
        "symmetric_layer": "SHA-256",
        "data_shelf_life_years": 15
    },
    {
        "system": "internal-session-tokens",
        "purpose": "Symmetric Encryption",
        "algorithm": "AES-128-GCM",
        "symmetric_layer": "AES-128-GCM",
        "data_shelf_life_years": 1
    },
    {
        "system": "nextgen-pki-root-ca",
        "purpose": "Digital Signature",
        "algorithm": "ML-DSA-65",
        "symmetric_layer": "SHA-384",
        "data_shelf_life_years": 20
    }
]

def audit_pqc_readiness(inventory):
    print("[*] Scanning Cryptographic Bill of Materials (CBOM) for PQC Readiness...\n")
    pqc_ready = 0
    hndl_risks = 0

    for item in inventory:
        sys_name = item["system"]
        purpose = item["purpose"]
        alg = item["algorithm"]
        sym = item["symmetric_layer"]
        shelf_life = item["data_shelf_life_years"]
        findings = []

        # 1. Check asymmetric quantum vulnerability + HNDL risk
        if alg in QUANTUM_VULNERABLE_KEM_SIG:
            if shelf_life >= HNDL_CRITICAL_YEARS:
                hndl_risks += 1
                findings.append(
                    f"Critical (HNDL Risk) - '{alg}' protects data for {shelf_life} yrs. "
                    f"Prioritize hybrid migration (e.g., X25519+ML-KEM-768 or ML-DSA-65)."
                )
            else:
                findings.append(
                    f"Medium - '{alg}' is quantum-vulnerable. Plan crypto-agile roadmap to NIST PQC."
                )

        # 2. Check symmetric cipher strength against Grover's algorithm
        if "AES-128" in sym.upper() or "AES-128" in alg.upper():
            findings.append(
                "Medium - AES-128 effective strength drops under Grover's algorithm. Upgrade to AES-256."
            )

        # 3. Verify PQC readiness
        is_ready = alg in PQC_SAFE_SCHEMES and "AES-128" not in sym.upper()
        if is_ready and not findings:
            pqc_ready += 1

        print(f"[-] System: {sys_name} ({purpose})")
        print(f"    ├─ Algorithm & Symmetric : {alg} | {sym}")
        print(f"    └─ Data Shelf-Life       : {shelf_life} year(s)")

        if findings:
            print(f"  🚨 [PQC MIGRATION ALERT]: {len(findings)} finding(s)")
            for f in findings:
                print(f"     └─ {f}")
            print()
        else:
            print("  ✅ [PQC READY]: Aligned with NIST post-quantum / quantum-resistant baseline.\n")

    readiness_pct = round((pqc_ready / len(inventory)) * 100, 1)
    return pqc_ready, hndl_risks, readiness_pct

# Execute the PQC Readiness Audit
ready_count, hndl_count, score_pct = audit_pqc_readiness(cbom_inventory)

print("--- POST-QUANTUM CRYPTOGRAPHY (PQC) AUDIT SUMMARY ---")
print(f"  🛡️ Systems Audited          : {len(cbom_inventory)}")
print(f"  ✅ PQC-Ready Systems        : {ready_count} ({score_pct}%)")
print(f"  ⚠️ Critical HNDL Exposures  : {hndl_count}")
print("  📌 Next Step                : Maintain a live CBOM and test hybrid X25519+ML-KEM-768.")
print("=====================================================")
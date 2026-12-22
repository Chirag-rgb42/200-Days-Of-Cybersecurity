# ==========================================
# Day 153: Automated Hardware Security Module (HSM) & Key Ceremony Security Auditor
# Purpose: Audit HSM partition settings, dual-control quorum thresholds, and key ceremony records
# ==========================================

from datetime import datetime, timezone

print("=== AUTOMATED HSM & KEY CEREMONY SECURITY AUDITOR ===")

CURRENT_AUDIT_TIME = datetime(2026, 12, 22, 16, 50, tzinfo=timezone.utc)
MIN_QUORUM_APPROVALS = 2
HIGH_IMPACT_ACTIONS = {"key_generate_root", "key_export_wrap", "key_destroy", "ca_sign_intermediate"}

# Simulated HSM partition & key-object configurations
hsm_key_objects = [
    {
        "key_label": "pki-root-ca-ecdsa-p384",
        "partition": "hsm-part-pki-prod-01",
        "fips_level": "FIPS-140-3-L3",
        "key_state": "Active",
        "extractable": False,
        "sensitive": True,
        "required_quorum": 3
    },
    {
        "key_label": "kms-master-kek-legacy",
        "partition": "hsm-part-app-shared-02",
        "fips_level": "FIPS-140-2-L2",
        "key_state": "Active",
        "extractable": True,            # Vulnerable: Extractable master key!
        "sensitive": True,
        "required_quorum": 1            # Weak: Single-person approval!
    }
]

# Simulated key ceremony log entries
key_ceremony_events = [
    {
        "ceremony_id": "CER-901",
        "action": "ca_sign_intermediate",
        "target_key": "pki-root-ca-ecdsa-p384",
        "approvers": ["custodian_a", "custodian_b", "custodian_c"],
        "required_quorum": 3,
        "dual_auth_verified": True,
        "timestamp": datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    },
    {
        "ceremony_id": "CER-902",
        "action": "key_export_wrap",
        "target_key": "kms-master-kek-legacy",
        "approvers": ["solo_admin"],
        "required_quorum": 2,
        "dual_auth_verified": False,
        "timestamp": datetime(2026, 12, 21, 14, 15, tzinfo=timezone.utc)
    }
]

def audit_hsm_keys(keys):
    print("[*] Auditing HSM key objects for non-extractability, sensitivity, and quorum policy...\n")
    flagged_keys = 0

    for key in keys:
        label = key["key_label"]
        findings = []

        if not key["sensitive"]:
            findings.append("Critical - Key Not Marked Sensitive: Key attributes may be exposed.")
        if key["extractable"]:
            findings.append("Critical - Extractable Key Enabled: Set extractable=False so raw key material cannot leave HSM.")
        if key["required_quorum"] < MIN_QUORUM_APPROVALS:
            findings.append(
                f"High - Insufficient Quorum ({key['required_quorum']} < {MIN_QUORUM_APPROVALS}): Enforce dual control / M-of-N approvals."
            )
        if "L1" in key["fips_level"] or "L2" in key["fips_level"]:
            findings.append(f"Medium - Legacy FIPS Tier ({key['fips_level']}): Prefer FIPS 140-3 Level 3 for high-value keys.")

        print(f"[-] HSM Key: {label} (Partition: {key['partition']} | {key['fips_level']})")
        if findings:
            flagged_keys += 1
            print(f"  🚨 [HSM KEY FINDING]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [HSM PROTECTED]: Non-extractable, sensitive, and guarded by {key['required_quorum']}-of-N quorum.\n")

    return flagged_keys

def audit_key_ceremonies(events):
    print("[*] Auditing key ceremony logs for dual control and quorum compliance...\n")
    flagged_events = 0

    for ev in events:
        cid = ev["ceremony_id"]
        action = ev["action"]
        unique_approvers = set(ev["approvers"])
        needed = ev["required_quorum"]
        findings = []

        if action in HIGH_IMPACT_ACTIONS:
            if not ev["dual_auth_verified"]:
                findings.append("Critical - Dual Authorization Not Verified: High-impact ceremony lacks verified co-signers.")
            if len(unique_approvers) < needed:
                findings.append(
                    f"Critical - Quorum Shortfall ({len(unique_approvers)} unique approver(s) < {needed} required)."
                )
            if len(ev["approvers"]) != len(unique_approvers):
                findings.append("High - Duplicate Approver Entry: Distinct custodians must approve independently.")

        print(f"[-] Ceremony: {cid} | Action: {action} | Target: {ev['target_key']}")
        if findings:
            flagged_events += 1
            print(f"  🚨 [CEREMONY ALERT]: {len(findings)} governance issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [CEREMONY VERIFIED]: Approved by {len(unique_approvers)}/{needed} distinct custodians.\n")

    return flagged_events

hsm_alerts = audit_hsm_keys(hsm_key_objects)
ceremony_alerts = audit_key_ceremonies(key_ceremony_events)

print("--- HSM & KEY CEREMONY AUDIT SUMMARY ---")
print(f"  ⚠️ HSM Keys Flagged        : {hsm_alerts}/{len(hsm_key_objects)}")
print(f"  ⚠️ Ceremony Events Flagged : {ceremony_alerts}/{len(key_ceremony_events)}")
print("  ✅ HSM Standard            : Non-extractable keys, FIPS 140-3 L3 target, and verified M-of-N ceremonies.")
print("========================================")

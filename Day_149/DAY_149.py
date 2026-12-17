# ==========================================
# Day 149: Automated KMS Key Rotation & Envelope Encryption Security Auditor
# Purpose: Audit KMS key rotation intervals, policy scope, deletion windows, and envelope encryption metadata
# ==========================================

print("=== AUTOMATED KMS KEY ROTATION & ENVELOPE ENCRYPTION AUDITOR ===")

MAX_ROTATION_DAYS = 365
MIN_PENDING_DELETION_DAYS = 30

# Simulated KMS key configurations and envelope-encrypted object headers
kms_keys_inventory = [
    {
        "key_id": "cmk-payments-prod-01",
        "key_state": "Enabled",
        "rotation_enabled": True,
        "rotation_period_days": 90,
        "pending_deletion_days": None,
        "wildcard_principal_allowed": False
    },
    {
        "key_id": "cmk-analytics-legacy-02",
        "key_state": "Enabled",
        "rotation_enabled": False,          # Vulnerable: Automatic rotation disabled!
        "rotation_period_days": None,
        "pending_deletion_days": None,
        "wildcard_principal_allowed": True  # Vulnerable: Broad wildcard principal on key policy!
    },
    {
        "key_id": "cmk-archive-deprecating-03",
        "key_state": "PendingDeletion",
        "rotation_enabled": False,
        "rotation_period_days": None,
        "pending_deletion_days": 7,         # Risky: Short 7-day deletion window (< 30 days)!
        "wildcard_principal_allowed": False
    }
]

envelope_payloads = [
    {
        "object_id": "txn-batch-8841",
        "kek_id": "cmk-payments-prod-01",
        "kek_version": "v14",
        "wrapped_dek_present": True,
        "data_alg": "AES-256-GCM"
    },
    {
        "object_id": "export-csv-1029",
        "kek_id": "cmk-analytics-legacy-02",
        "kek_version": "v1",
        "wrapped_dek_present": False,       # Missing wrapped DEK in envelope header!
        "data_alg": "AES-128-CBC"
    }
]

def audit_kms_keys(keys):
    print("[*] Auditing KMS keys for rotation policy, key access scope, and deletion windows...\n")
    flagged_keys = 0

    for key in keys:
        kid = key["key_id"]
        state = key["key_state"]
        rot_enabled = key["rotation_enabled"]
        rot_days = key["rotation_period_days"]
        del_days = key["pending_deletion_days"]
        findings = []

        if key["wildcard_principal_allowed"]:
            findings.append("Critical - Overbroad Key Policy: Restrict KMS key permissions to explicit IAM roles/services.")

        if state == "Enabled":
            if not rot_enabled or rot_days is None:
                findings.append(f"High - Key Rotation Disabled: Enable automatic rotation (<= {MAX_ROTATION_DAYS} days).")
            elif rot_days > MAX_ROTATION_DAYS:
                findings.append(f"Medium - Long Rotation Interval ({rot_days}d > {MAX_ROTATION_DAYS}d): Tighten rotation cadence.")

        if state == "PendingDeletion" and (del_days is None or del_days < MIN_PENDING_DELETION_DAYS):
            findings.append(
                f"High - Short Pending Deletion Window ({del_days}d < {MIN_PENDING_DELETION_DAYS}d): Increase waiting window to prevent accidental data loss."
            )

        print(f"[-] KMS Key: {kid} [State: {state}]")
        if findings:
            flagged_keys += 1
            print(f"  🚨 [KMS FINDING]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print(f"  ✅ [COMPLIANT]: Rotation every {rot_days}d and scoped IAM access verified.\n")

    return flagged_keys

def audit_envelope_headers(payloads, valid_key_ids):
    print("[*] Auditing envelope-encrypted object metadata...\n")
    flagged_objects = 0

    for obj in payloads:
        oid = obj["object_id"]
        kek = obj["kek_id"]
        findings = []

        if kek not in valid_key_ids:
            findings.append(f"High - Unknown KEK Reference ('{kek}'): Verify key inventory lineage.")
        if not obj["wrapped_dek_present"]:
            findings.append("Critical - Missing Wrapped DEK: Envelope metadata lacks an encrypted data key.")
        if "GCM" not in obj["data_alg"].upper():
            findings.append(f"Medium - Non-AEAD Data Cipher ('{obj['data_alg']}'): Prefer AES-256-GCM for data keys.")

        print(f"[-] Payload: {oid} (KEK: {kek} {obj['kek_version']})")
        if findings:
            flagged_objects += 1
            print(f"  🚨 [ENVELOPE FINDING]: {len(findings)} issue(s) detected!")
            for issue in findings:
                print(f"     └─ {issue}")
            print()
        else:
            print("  ✅ [ENVELOPE VALID]: Wrapped DEK present with AEAD data encryption.\n")

    return flagged_objects

known_ids = {k["key_id"] for k in kms_keys_inventory}
key_alerts = audit_kms_keys(kms_keys_inventory)
envelope_alerts = audit_envelope_headers(envelope_payloads, known_ids)

print("--- KMS & ENVELOPE ENCRYPTION AUDIT SUMMARY ---")
print(f"  ⚠️ KMS Keys Flagged          : {key_alerts}/{len(kms_keys_inventory)}")
print(f"  ⚠️ Envelope Payloads Flagged : {envelope_alerts}/{len(envelope_payloads)}")
print("  ✅ Cryptographic Baseline    : Envelope encryption + <=365d rotation + >=30d deletion safeguard.")
print("=================================================")

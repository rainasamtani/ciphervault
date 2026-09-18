from vault import (
    protect_file,
    save_vault,
    load_vault,
    recover_file
)

from key_rotation import rotate_keys


# ============================================================
# CREATE ORIGINAL FILE
# ============================================================

original_file = (
    b"This is a confidential company report."
)

filename = "company_report.txt"


# ============================================================
# CREATE INITIAL VAULT
# ============================================================

encrypted_data, shares, metadata = protect_file(
    original_file,
    filename
)

save_vault(
    encrypted_data,
    shares,
    metadata,
    "rotation_demo"
)

print("\nOriginal vault created.")

print(
    "Participants:"
)

for participant in shares:

    print(
        f"  {participant} ACTIVE"
    )


# ============================================================
# SIMULATE COMPROMISE
# ============================================================

print("\n🚨 SECURITY INCIDENT")

print(
    "participant_1 has been compromised."
)


# ============================================================
# ROTATE KEYS
# ============================================================

event = rotate_keys(
    vault_name="rotation_demo",

    compromised_participant=
        "participant_1",

    active_participants=[
        "participant_2",
        "participant_3"
    ]
)


print(
    "\n🔄 KEY ROTATION COMPLETE"
)

print(
    "Old key: REVOKED"
)

print(
    "New key: GENERATED"
)

print(
    "File: RE-ENCRYPTED"
)

print(
    "participant_1: REVOKED"
)

print(
    "participant_2: ACTIVE"
)

print(
    "participant_3: ACTIVE"
)


# ============================================================
# LOAD NEW VAULT
# ============================================================

new_encrypted_data, new_shares, new_metadata = (
    load_vault("rotation_demo")
)


# ============================================================
# TEST BOB + CAROL
# ============================================================

remaining_shares = {

    "participant_2":
        new_shares["participant_2"],

    "participant_3":
        new_shares["participant_3"]
}


recovered_file = recover_file(
    new_encrypted_data,
    remaining_shares,
    new_metadata
)


print(
    "\nBob + Carol:"
)

if recovered_file == original_file:

    print(
        "SUCCESS — remaining participants "
        "can still decrypt."
    )

else:

    print(
        "FAILED."
    )


# ============================================================
# TEST COMPROMISED PARTICIPANT
# ============================================================

print(
    "\nCompromised participant:"
)

try:

    compromised_share = {
        "participant_1":
            new_shares["participant_1"]
    }

    recover_file(
        new_encrypted_data,
        compromised_share,
        new_metadata
    )

    print(
        "FAILED — compromised participant "
        "should not have access."
    )

except ValueError:

    print(
        "SUCCESS — compromised participant "
        "cannot decrypt alone."
    )
from vault import (
    protect_file,
    save_vault,
    load_vault,
    recover_file
)


# ============================================================
# CREATE FILE
# ============================================================

original_file = (
    b"This is a confidential VaultShare document."
)

vault_id = "demo_vault"


# ============================================================
# PROTECT
# ============================================================

encrypted_data, metadata, share_files = protect_file(
    original_file,
    "confidential.txt",
    vault_id
)

save_vault(
    encrypted_data,
    metadata,
    vault_id
)

print("\n🔐 VAULT CREATED")

print(
    "AES-256 encryption: SUCCESS"
)

print(
    "SHA-512 generated: SUCCESS"
)

print(
    "3 participant shares generated: SUCCESS"
)


# ============================================================
# SHOW SHARES
# ============================================================

for participant, share in share_files.items():

    print(
        f"{participant}: "
        f"{len(share)} bytes"
    )


# ============================================================
# TEST TWO ACTUAL SHARE FILES
# ============================================================

two_shares = [
    share_files["participant_1"],
    share_files["participant_2"]
]


recovered = recover_file(
    encrypted_data,
    metadata,
    two_shares
)


print("\n🔓 2-OF-3 TEST")

if recovered == original_file:

    print(
        "SUCCESS — actual share files "
        "reconstructed the AES key."
    )

else:

    print("FAILED")


# ============================================================
# TEST ONE SHARE
# ============================================================

print("\n🔒 1-OF-3 TEST")

try:

    recover_file(
        encrypted_data,
        metadata,
        [
            share_files["participant_1"]
        ]
    )

    print(
        "FAILED — one share should not work."
    )

except ValueError as error:

    print(
        "SUCCESS — one share rejected."
    )

    print(
        f"Reason: {error}"
    )


# ============================================================
# TEST WRONG VAULT
# ============================================================

print("\n🚫 WRONG VAULT TEST")

wrong_share = share_files[
    "participant_3"
]

# Change the vault ID inside the share.
# This simulates someone trying to use a share
# belonging to another vault.

tampered_share = wrong_share.replace(
    b'"vault_id": "demo_vault"',
    b'"vault_id": "other_vault"'
)

try:

    recover_file(
        encrypted_data,
        metadata,
        [
            share_files["participant_1"],
            tampered_share
        ]
    )

    print(
        "FAILED — wrong vault share accepted."
    )

except ValueError as error:

    print(
        "SUCCESS — wrong vault share rejected."
    )

    print(
        f"Reason: {error}"
    )
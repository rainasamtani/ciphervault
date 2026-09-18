from vault import (
    protect_file,
    save_vault,
    load_vault,
    recover_file
)


# ============================================================
# TEST FILE
# ============================================================

original_data = (
    b"This is a confidential VaultShare document."
)


filename = "confidential.txt"


# ============================================================
# PROTECT
# ============================================================

encrypted_data, shares, metadata = protect_file(
    original_data,
    filename
)


print("\nFile encrypted successfully.")

print(
    f"Generated {len(shares)} participant shares."
)

print(
    f"Threshold: {metadata['threshold']} "
    f"of {metadata['total_participants']}"
)


# ============================================================
# SAVE
# ============================================================

save_vault(
    encrypted_data,
    shares,
    metadata,
    "demo_vault"
)


print(
    "\nVault saved successfully."
)


# ============================================================
# LOAD
# ============================================================

loaded_encrypted_data, loaded_shares, loaded_metadata = load_vault(
    "demo_vault"
)


# ============================================================
# TEST 2 SHARES
# ============================================================

two_shares = {
    "participant_1":
        loaded_shares["participant_1"],

    "participant_2":
        loaded_shares["participant_2"]
}


decrypted_data = recover_file(
    loaded_encrypted_data,
    two_shares,
    loaded_metadata
)


print(
    "\n2-of-3 decryption:"
)

if decrypted_data == original_data:

    print(
        "SUCCESS — original file recovered."
    )

else:

    print(
        "FAILED."
    )


# ============================================================
# TEST ONE SHARE
# ============================================================

one_share = {
    "participant_1":
        loaded_shares["participant_1"]
}


print(
    "\n1-share decryption:"
)

try:

    recover_file(
        loaded_encrypted_data,
        one_share,
        loaded_metadata
    )

    print(
        "FAILED — one share should not work."
    )

except ValueError:

    print(
        "SUCCESS — one participant cannot decrypt."
    )
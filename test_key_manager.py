from key_manager import (
    generate_aes_key,
    create_key_shares,
    reconstruct_aes_key,
    threshold_satisfied
)


# ============================================================
# GENERATE AES KEY
# ============================================================

original_key = generate_aes_key()

print("\nOriginal AES key:")
print(original_key.hex())


# ============================================================
# CREATE 3 PARTICIPANT SHARES
# ============================================================

shares = create_key_shares(
    original_key,
    total_participants=3,
    threshold=2
)


print("\nParticipants:")

for participant, share in shares.items():

    print(
        f"{participant}: "
        f"{share.hex()}"
    )


# ============================================================
# TEST 2-OF-3
# ============================================================

selected_shares = {
    "participant_1":
        shares["participant_1"],

    "participant_2":
        shares["participant_2"]
}


print("\nThreshold satisfied?")

print(
    threshold_satisfied(
        selected_shares,
        threshold=2
    )
)


# ============================================================
# RECONSTRUCT
# ============================================================

recovered_key = reconstruct_aes_key(
    selected_shares
)


print("\nKey reconstruction:")

if recovered_key == original_key:

    print(
        "SUCCESS — AES key reconstructed correctly."
    )

else:

    print(
        "FAILED — reconstructed key is different."
    )


# ============================================================
# TEST ONE SHARE
# ============================================================

one_share = {
    "participant_1":
        shares["participant_1"]
}


print("\nTesting only one participant:")

print(
    threshold_satisfied(
        one_share,
        threshold=2
    )
)

try:

    reconstruct_aes_key(
        one_share
    )

except ValueError as error:

    print(
        "SUCCESS — one participant cannot "
        "reconstruct the AES key."
    )
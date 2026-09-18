from secret_sharing import (
    split_secret,
    recover_secret
)

from Crypto.Random import get_random_bytes


# Generate a fake AES-256 key
original_key = get_random_bytes(32)

print("\nOriginal AES key:")
print(original_key.hex())


# Split into 3 shares
shares = split_secret(
    original_key,
    total_shares=3,
    threshold=2
)


print("\nGenerated shares:")

for i, share in enumerate(shares, start=1):

    print(
        f"Share {i}: "
        f"{share.hex()}"
    )


# ============================================================
# TEST 1: Share 1 + Share 2
# ============================================================

recovered = recover_secret(
    [shares[0], shares[1]]
)

print(
    "\nShare 1 + Share 2:"
)

print(
    "SUCCESS"
    if recovered == original_key
    else "FAILED"
)


# ============================================================
# TEST 2: Share 1 + Share 3
# ============================================================

recovered = recover_secret(
    [shares[0], shares[2]]
)

print(
    "Share 1 + Share 3:"
)

print(
    "SUCCESS"
    if recovered == original_key
    else "FAILED"
)


# ============================================================
# TEST 3: Share 2 + Share 3
# ============================================================

recovered = recover_secret(
    [shares[1], shares[2]]
)

print(
    "Share 2 + Share 3:"
)

print(
    "SUCCESS"
    if recovered == original_key
    else "FAILED"
)


# ============================================================
# TEST 4: Only ONE share
# ============================================================

try:

    recover_secret(
        [shares[0]]
    )

    print(
        "\nSingle share:"
    )

    print(
        "FAILED — one share should NOT be enough."
    )

except ValueError:

    print(
        "\nSingle share:"
    )

    print(
        "SUCCESS — one share cannot reconstruct the key."
    )
import secrets


# ============================================================
# GF(256) MATHEMATICS
# Used by Shamir's Secret Sharing
# ============================================================

def gf_multiply(a, b):
    result = 0

    while b:
        if b & 1:
            result ^= a

        b >>= 1
        a <<= 1

        if a & 0x100:
            a ^= 0x11B

    return result & 0xFF


def gf_inverse(a):
    if a == 0:
        raise ValueError("Cannot calculate inverse of zero.")

    result = 1
    base = a
    exponent = 254

    while exponent:

        if exponent & 1:
            result = gf_multiply(result, base)

        base = gf_multiply(base, base)
        exponent >>= 1

    return result


# ============================================================
# SPLIT SECRET
# ============================================================

def split_secret(secret, total_shares=3, threshold=2):

    if not isinstance(secret, bytes):
        raise TypeError("Secret must be bytes.")

    if threshold > total_shares:
        raise ValueError(
            "Threshold cannot be greater than total shares."
        )

    if threshold < 2:
        raise ValueError(
            "Threshold must be at least 2."
        )

    if total_shares > 255:
        raise ValueError(
            "Maximum number of shares is 255."
        )

    shares = [
        bytearray([share_number])
        for share_number in range(1, total_shares + 1)
    ]

    # For every byte of the secret, create a random
    # polynomial of degree (threshold - 1).

    for secret_byte in secret:

        coefficients = [
            secret_byte
        ]

        for _ in range(threshold - 1):

            coefficients.append(
                secrets.randbelow(256)
            )

        # Evaluate polynomial for every participant.

        for share_number, share in zip(
            range(1, total_shares + 1),
            shares
        ):

            value = 0

            # Polynomial:
            # a0 + a1*x + a2*x² ...

            for coefficient in reversed(coefficients):

                value = gf_multiply(
                    value,
                    share_number
                ) ^ coefficient

            share.append(value)

    return [bytes(share) for share in shares]


# ============================================================
# RECOVER SECRET
# ============================================================

def recover_secret(shares):

    if len(shares) < 2:

        raise ValueError(
            "At least two shares are required."
        )

    share_numbers = [
        share[0]
        for share in shares
    ]

    if len(set(share_numbers)) != len(share_numbers):

        raise ValueError(
            "Duplicate shares detected."
        )

    share_length = len(shares[0])

    for share in shares:

        if len(share) != share_length:

            raise ValueError(
                "All shares must have the same length."
            )

    recovered = bytearray()

    # Reconstruct each original byte using
    # Lagrange interpolation at x = 0.

    for byte_position in range(
        1,
        share_length
    ):

        value = 0

        for j, share_j in enumerate(shares):

            x_j = share_j[0]

            lagrange_coefficient = 1

            for m, share_m in enumerate(shares):

                if m == j:
                    continue

                x_m = share_m[0]

                numerator = x_m

                denominator = x_m ^ x_j

                lagrange_coefficient = gf_multiply(
                    lagrange_coefficient,
                    gf_multiply(
                        numerator,
                        gf_inverse(denominator)
                    )
                )

            value ^= gf_multiply(
                share_j[byte_position],
                lagrange_coefficient
            )

        recovered.append(value)

    return bytes(recovered)
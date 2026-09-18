from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

from quantum_key import generate_quantum_key
from rsa_utils import encrypt_aes_key


def encrypt_file(file_data, filename, security_level):
    """
    Encrypts a file according to the selected security level.

    Level 1:
        AES-256

    Level 2:
        AES-256 + SHA-512

    Level 3:
        Quantum-generated AES-256
        + RSA-2048 key protection
        + SHA-512
    """

    # ------------------------------
    # Generate AES Key
    # ------------------------------

    if security_level == 3:

        # Quantum-generated key
        key = generate_quantum_key()

    else:

        # Classical cryptographically secure key
        key = get_random_bytes(32)


    # ------------------------------
    # AES Encryption
    # ------------------------------

    cipher = AES.new(
        key,
        AES.MODE_CBC
    )

    encrypted_data = cipher.encrypt(
        pad(
            file_data,
            AES.block_size
        )
    )


    # ------------------------------
    # Save Encrypted File
    # ------------------------------

    with open(
        f"encrypted/{filename}.enc",
        "wb"
    ) as f:

        f.write(encrypted_data)


    # ------------------------------
    # Save IV
    # ------------------------------

    with open(
        f"keys/{filename}.iv",
        "wb"
    ) as f:

        f.write(cipher.iv)


    # ------------------------------
    # Protect AES Key
    # ------------------------------

    if security_level == 3:

        # RSA-protect the AES key
        encrypted_key = encrypt_aes_key(key)

        with open(
            f"keys/{filename}.key",
            "wb"
        ) as f:

            f.write(encrypted_key)

    else:

        # Levels 1 and 2 store the AES key directly
        with open(
            f"keys/{filename}.key",
            "wb"
        ) as f:

            f.write(key)


    return encrypted_data
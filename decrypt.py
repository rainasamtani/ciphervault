from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

from rsa_utils import decrypt_aes_key


def decrypt_file(filename, security_level):
    """
    Decrypts a file according to its security level.
    """

    # Read encrypted file
    with open(
        f"encrypted/{filename}.enc",
        "rb"
    ) as f:

        encrypted_data = f.read()


    # Read stored key
    with open(
        f"keys/{filename}.key",
        "rb"
    ) as f:

        stored_key = f.read()


    # --------------------------------------------------
    # LEVEL 1 AND LEVEL 2
    # --------------------------------------------------

    if security_level in [1, 2]:

        key = stored_key


    # --------------------------------------------------
    # LEVEL 3
    # --------------------------------------------------

    elif security_level == 3:

        # Recover AES key using RSA private key
        key = decrypt_aes_key(
            stored_key
        )


    else:

        raise ValueError(
            "Invalid security level."
        )


    # Read IV
    with open(
        f"keys/{filename}.iv",
        "rb"
    ) as f:

        iv = f.read()


    # Create AES cipher
    cipher = AES.new(
        key,
        AES.MODE_CBC,
        iv
    )


    # Decrypt
    decrypted_data = unpad(
        cipher.decrypt(encrypted_data),
        AES.block_size
    )


    # Save decrypted file
    with open(
        f"decrypted/{filename}",
        "wb"
    ) as f:

        f.write(decrypted_data)


    return decrypted_data
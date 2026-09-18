from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
import os


PUBLIC_KEY_FILE = "keys/rsa_public.pem"
PRIVATE_KEY_FILE = "keys/rsa_private.pem"


def generate_rsa_keys():
    """
    Generates an RSA public/private key pair
    if one does not already exist.
    """

    if os.path.exists(PUBLIC_KEY_FILE) and os.path.exists(PRIVATE_KEY_FILE):
        return

    key = RSA.generate(2048)

    private_key = key.export_key()
    public_key = key.publickey().export_key()

    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(private_key)

    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(public_key)


def encrypt_aes_key(aes_key):
    """
    Encrypts the AES key using the RSA public key.
    """

    generate_rsa_keys()

    with open(PUBLIC_KEY_FILE, "rb") as f:
        public_key = RSA.import_key(f.read())

    cipher = PKCS1_OAEP.new(
        public_key,
        hashAlgo=SHA256
    )

    return cipher.encrypt(aes_key)


def decrypt_aes_key(encrypted_key):
    """
    Decrypts the protected AES key using
    the RSA private key.
    """

    generate_rsa_keys()

    with open(PRIVATE_KEY_FILE, "rb") as f:
        private_key = RSA.import_key(f.read())

    cipher = PKCS1_OAEP.new(
        private_key,
        hashAlgo=SHA256
    )

    return cipher.decrypt(encrypted_key)
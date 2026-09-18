import hashlib


def calculate_sha512(file_data):
    """
    Creates a SHA-512 fingerprint of the file.
    """

    sha512_hash = hashlib.sha512()

    sha512_hash.update(file_data)

    return sha512_hash.hexdigest()


def save_hash(filename, file_hash):
    """
    Saves the SHA-512 hash for a file.
    """

    with open(f"keys/{filename}.hash", "w") as f:
        f.write(file_hash)


def load_hash(filename):
    """
    Loads the previously saved SHA-512 hash.
    """

    with open(f"keys/{filename}.hash", "r") as f:
        return f.read()


def verify_hash(file_data, original_hash):
    """
    Compares the current file hash with the original hash.
    """

    current_hash = calculate_sha512(file_data)

    return current_hash == original_hash
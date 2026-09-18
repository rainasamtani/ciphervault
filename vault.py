import os
import json
import hashlib
import base64

from Crypto.Cipher import AES

from key_manager import (
    generate_aes_key,
    create_key_shares,
    reconstruct_aes_key,
    get_key_generation_details
)


# ============================================================
# SHARE FILE CREATION
# ============================================================

def create_share_file(
    participant_id,
    participant_name,
    vault_id,
    key_version,
    share
):
    """
    Create a portable .vshare file.

    The participant receives this file.
    The usable share is NOT stored inside the vault.
    """

    payload = {
        "format": "CipherVault",
        "version": 1,
        "vault_id": vault_id,
        "key_version": key_version,
        "participant_id": participant_id,
        "participant_name": participant_name,
        "share": base64.b64encode(
            share
        ).decode("utf-8")
    }

    payload_bytes = json.dumps(
        payload,
        sort_keys=True
    ).encode("utf-8")

    checksum = hashlib.sha256(
        payload_bytes
    ).hexdigest()

    package = {
        "payload": payload,
        "checksum": checksum
    }

    return json.dumps(
        package,
        indent=4
    ).encode("utf-8")


# ============================================================
# READ SHARE FILE
# ============================================================

def read_share_file(
    share_file_data,
    expected_vault_id,
    expected_key_version
):
    """
    Validate and read a .vshare file.
    """

    try:

        package = json.loads(
            share_file_data.decode("utf-8")
        )

        payload = package["payload"]
        stored_checksum = package["checksum"]

    except Exception as error:

        raise ValueError(
            f"Invalid share file: {error}"
        )

    # Verify share-file integrity.

    payload_bytes = json.dumps(
        payload,
        sort_keys=True
    ).encode("utf-8")

    calculated_checksum = hashlib.sha256(
        payload_bytes
    ).hexdigest()

    if calculated_checksum != stored_checksum:

        raise ValueError(
            "Share file integrity check failed."
        )

    # Verify CipherVault format.

    if payload.get("format") != "CipherVault":

        raise ValueError(
            "This is not a valid CipherVault file."
        )

    # Verify vault.

    if payload.get("vault_id") != expected_vault_id:

        raise ValueError(
            "This share belongs to a different vault."
        )

    # Verify key version.

    if payload.get("key_version") != expected_key_version:

        raise ValueError(
            "This share belongs to an old key version."
        )

    try:

        share = base64.b64decode(
            payload["share"]
        )

    except Exception:

        raise ValueError(
            "Invalid share data."
        )

    return {
        "participant_id":
            payload["participant_id"],

        "participant_name":
            payload["participant_name"],

        "share":
            share
    }


# ============================================================
# PROTECT FILE
# ============================================================

def protect_file(
    file_data,
    filename,
    vault_id,
    key_version=1
):
    """
    Encrypt a file using AES-256-GCM.

    The AES key is generated using the
    Qiskit-assisted key-generation layer.

    The AES key is then divided into 3 shares.
    Any 2 shares are required for reconstruction.
    """

    # --------------------------------------------------------
    # Generate AES-256 key
    # --------------------------------------------------------

    aes_key = generate_aes_key()

    # --------------------------------------------------------
    # Get safe key-generation information
    # for display/storage.
    #
    # The actual AES key is NEVER stored here.
    # --------------------------------------------------------

    key_generation_details = (
        get_key_generation_details()
    )

    # --------------------------------------------------------
    # AES-GCM provides authenticated encryption.
    # --------------------------------------------------------

    cipher = AES.new(
        aes_key,
        AES.MODE_GCM
    )

    encrypted_data, auth_tag = (
        cipher.encrypt_and_digest(
            file_data
        )
    )

    # --------------------------------------------------------
    # Create 2-of-3 shares.
    # --------------------------------------------------------

    raw_shares = create_key_shares(
        aes_key,
        total_participants=3,
        threshold=2
    )

    participants = {
        "participant_1": "Manager",
        "participant_2": "Auditor",
        "participant_3": "Director"
    }

    share_files = {}

    for participant_id, share in raw_shares.items():

        share_files[participant_id] = (
            create_share_file(
                participant_id=participant_id,
                participant_name=participants[
                    participant_id
                ],
                vault_id=vault_id,
                key_version=key_version,
                share=share
            )
        )

    # --------------------------------------------------------
    # SHA-512 fingerprint of original file.
    # --------------------------------------------------------

    file_hash = hashlib.sha512(
        file_data
    ).hexdigest()

    # --------------------------------------------------------
    # Vault metadata.
    # --------------------------------------------------------

    metadata = {
        "vault_id": vault_id,
        "filename": filename,
        "key_version": key_version,

        "threshold": 2,
        "total_participants": 3,

        "participants": participants,

        "nonce": cipher.nonce.hex(),
        "auth_tag": auth_tag.hex(),

        "sha512": file_hash,

        "revoked_participants": [],

        # Safe cryptographic information.
        # The actual AES key is NOT stored.
        "key_generation": key_generation_details
    }

    return (
        encrypted_data,
        metadata,
        share_files
    )


# ============================================================
# SAVE VAULT
# ============================================================

def save_vault(
    encrypted_data,
    metadata,
    vault_name
):
    """
    Store encrypted file and metadata.

    Participant .vshare files are NOT stored here.
    """

    vault_dir = os.path.join(
        "vaults",
        vault_name
    )

    os.makedirs(
        vault_dir,
        exist_ok=True
    )

    encrypted_path = os.path.join(
        vault_dir,
        "encrypted_file.enc"
    )

    with open(
        encrypted_path,
        "wb"
    ) as file:

        file.write(
            encrypted_data
        )

    metadata_path = os.path.join(
        vault_dir,
        "metadata.json"
    )

    with open(
        metadata_path,
        "w"
    ) as file:

        json.dump(
            metadata,
            file,
            indent=4
        )

    return vault_dir


# ============================================================
# LOAD VAULT
# ============================================================

def load_vault(
    vault_name
):
    """
    Load encrypted file and metadata.
    """

    vault_dir = os.path.join(
        "vaults",
        vault_name
    )

    encrypted_path = os.path.join(
        vault_dir,
        "encrypted_file.enc"
    )

    metadata_path = os.path.join(
        vault_dir,
        "metadata.json"
    )

    with open(
        encrypted_path,
        "rb"
    ) as file:

        encrypted_data = file.read()

    with open(
        metadata_path,
        "r"
    ) as file:

        metadata = json.load(
            file
        )

    return (
        encrypted_data,
        metadata
    )


# ============================================================
# DECRYPT USING ACTUAL SHARE FILES
# ============================================================

def recover_file(
    encrypted_data,
    metadata,
    share_files
):
    """
    Recover the AES key using actual .vshare
    files and decrypt the file.
    """

    threshold = metadata["threshold"]

    if len(share_files) < threshold:

        raise ValueError(
            f"At least {threshold} valid shares "
            "are required."
        )

    validated_shares = []

    participant_ids = set()

    revoked_participants = set(
        metadata.get(
            "revoked_participants",
            []
        )
    )

    for share_file in share_files:

        share_info = read_share_file(
            share_file,
            expected_vault_id=metadata[
                "vault_id"
            ],
            expected_key_version=metadata[
                "key_version"
            ]
        )

        participant_id = (
            share_info["participant_id"]
        )

        # ----------------------------------------------------
        # Reject revoked participants.
        # ----------------------------------------------------

        if participant_id in revoked_participants:

            raise ValueError(
                "This participant has been revoked."
            )

        # ----------------------------------------------------
        # Reject duplicate shares.
        # ----------------------------------------------------

        if participant_id in participant_ids:

            raise ValueError(
                "Duplicate participant share detected."
            )

        participant_ids.add(
            participant_id
        )

        validated_shares.append(
            share_info["share"]
        )

    if len(validated_shares) < threshold:

        raise ValueError(
            "Threshold requirement not satisfied."
        )

    # --------------------------------------------------------
    # Reconstruct AES key.
    # --------------------------------------------------------

    share_dictionary = {
        f"share_{i}": share
        for i, share in enumerate(
            validated_shares
        )
    }

    aes_key = reconstruct_aes_key(
        share_dictionary
    )

    # --------------------------------------------------------
    # Recover AES-GCM parameters.
    # --------------------------------------------------------

    nonce = bytes.fromhex(
        metadata["nonce"]
    )

    auth_tag = bytes.fromhex(
        metadata["auth_tag"]
    )

    cipher = AES.new(
        aes_key,
        AES.MODE_GCM,
        nonce=nonce
    )

    # --------------------------------------------------------
    # Decrypt and authenticate.
    # --------------------------------------------------------

    try:

        decrypted_data = (
            cipher.decrypt_and_verify(
                encrypted_data,
                auth_tag
            )
        )

    except ValueError:

        raise ValueError(
            "Decryption failed: invalid key "
            "or modified encrypted file."
        )

    # --------------------------------------------------------
    # SHA-512 integrity verification.
    # --------------------------------------------------------

    actual_hash = hashlib.sha512(
        decrypted_data
    ).hexdigest()

    if actual_hash != metadata["sha512"]:

        raise ValueError(
            "SHA-512 integrity verification failed."
        )

    return decrypted_data
import json
import os

from vault import (
    load_vault,
    recover_file,
    protect_file,
    save_vault
)


# ============================================================
# GET PARTICIPANT FROM SHARE
# ============================================================

def get_share_participant(
    share_file
):
    """
    Read only the participant identity
    from a .vshare file.
    """

    try:

        package = json.loads(
            share_file.decode("utf-8")
        )

        return package[
            "payload"
        ][
            "participant_id"
        ]

    except Exception:

        raise ValueError(
            "Invalid .vshare file."
        )


# ============================================================
# ROTATE KEYS
# ============================================================

def rotate_keys(
    vault_name,
    compromised_participant,
    active_share_files
):
    """
    Perform genuine cryptographic key rotation.

    Flow:

        Active shares
             ↓
        Recover old AES key
             ↓
        Recover original file
             ↓
        Generate NEW AES key
             ↓
        Re-encrypt file
             ↓
        Generate NEW shares
             ↓
        Revoke compromised participant
    """

    # ========================================================
    # LOAD CURRENT VAULT
    # ========================================================

    encrypted_data, metadata = load_vault(
        vault_name
    )

    current_version = metadata[
        "key_version"
    ]

    new_version = current_version + 1

    participants = metadata[
        "participants"
    ]

    # ========================================================
    # CHECK COMPROMISED PARTICIPANT
    # ========================================================

    if compromised_participant not in participants:

        raise ValueError(
            "Unknown participant."
        )

    # ========================================================
    # CHECK ACTIVE SHARE FILES
    # ========================================================

    if len(active_share_files) < 2:

        raise ValueError(
            "Two active participant shares "
            "are required."
        )

    participant_ids = []

    for share_file in active_share_files:

        participant_id = get_share_participant(
            share_file
        )

        # Compromised participant cannot participate.

        if participant_id == compromised_participant:

            raise ValueError(
                "The compromised participant's "
                "share cannot be used."
            )

        # Prevent duplicate shares.

        if participant_id in participant_ids:

            raise ValueError(
                "Duplicate participant share detected."
            )

        # Make sure participant exists.

        if participant_id not in participants:

            raise ValueError(
                "Unknown participant share."
            )

        # Make sure they aren't already revoked.

        if participant_id in metadata.get(
            "revoked_participants",
            []
        ):

            raise ValueError(
                "A revoked participant's share "
                "cannot be used."
            )

        participant_ids.append(
            participant_id
        )

    # ========================================================
    # RECOVER ORIGINAL FILE
    # ========================================================

    original_file = recover_file(
        encrypted_data,
        metadata,
        active_share_files
    )

    # ========================================================
    # GENERATE NEW CRYPTOGRAPHIC MATERIAL
    # ========================================================

    (
        new_encrypted_data,
        new_metadata,
        new_share_files
    ) = protect_file(
        original_file,
        metadata["filename"],
        metadata["vault_id"],
        key_version=new_version
    )

    # ========================================================
    # PRESERVE SECURITY HISTORY
    # ========================================================

    old_revoked = metadata.get(
        "revoked_participants",
        []
    )

    new_revoked = list(
        dict.fromkeys(
            old_revoked
            + [compromised_participant]
        )
    )

    new_metadata[
        "previous_key_version"
    ] = current_version

    new_metadata[
        "previous_key_status"
    ] = "REVOKED"

    new_metadata[
        "compromised_participant"
    ] = compromised_participant

    new_metadata[
        "revoked_participants"
    ] = new_revoked

    new_metadata[
        "key_rotation"
    ] = True

    # ========================================================
    # SAVE NEW VAULT
    # ========================================================

    save_vault(
        new_encrypted_data,
        new_metadata,
        vault_name
    )

    # ========================================================
    # REMOVE COMPROMISED PARTICIPANT'S NEW SHARE
    # ========================================================

    if compromised_participant in new_share_files:

        del new_share_files[
            compromised_participant
        ]

    # ========================================================
    # SECURITY EVENT
    # ========================================================

    event = {

        "event":
            "KEY_ROTATION",

        "vault_id":
            vault_name,

        "compromised_participant":
            compromised_participant,

        "old_key_version":
            current_version,

        "new_key_version":
            new_version,

        "old_key_status":
            "REVOKED",

        "file_re_encrypted":
            True,

        "new_key_generated":
            True,

        "new_shares_generated":
            True,

        "remaining_participants":
            participant_ids
    }

    event_path = os.path.join(
        "vaults",
        vault_name,
        "security_event.json"
    )

    with open(
        event_path,
        "w"
    ) as file:

        json.dump(
            event,
            file,
            indent=4
        )

    return (
        event,
        new_share_files
    )
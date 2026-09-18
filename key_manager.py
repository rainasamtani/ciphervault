import hashlib
import os

from qiskit import QuantumCircuit
from qiskit.primitives import StatevectorSampler

from secret_sharing import (
    split_secret,
    recover_secret
)


# ============================================================
# QISKIT LOCAL RANDOMNESS
# ============================================================

LAST_KEY_GENERATION_DETAILS = {
    "method": "Qiskit local simulation",
    "qubits": 8,
    "quantum_bits": 256,
    "backend": "Local StatevectorSampler",
    "aes_key_size": 256
}


def generate_quantum_bits():
    """
    Generate 256 bits using Qiskit's local simulator.

    We use an 8-qubit circuit and 32 shots.

    8 qubits × 32 measurements = 256 bits.
    """

    circuit = QuantumCircuit(8)

    # Put every qubit into superposition.
    circuit.h(range(8))

    # Measure all qubits.
    circuit.measure_all()

    sampler = StatevectorSampler()

    result = sampler.run(
        [circuit],
        shots=32
    ).result()

    counts = (
        result[0]
        .data
        .meas
        .get_counts()
    )

    # Convert the 32 measured 8-bit results
    # into one 256-bit string.
    quantum_bit_string = ""

    for bit_string, count in counts.items():

        quantum_bit_string += (
            bit_string * count
        )

    # Safety check.
    if len(quantum_bit_string) != 256:

        raise RuntimeError(
            "Qiskit did not produce exactly "
            "256 bits."
        )

    return quantum_bit_string


# ============================================================
# AES-256 KEY GENERATION
# ============================================================

def generate_aes_key():
    """
    Generate a 256-bit AES key.

    Qiskit's local quantum simulation provides
    256 bits of quantum measurement material.

    Cryptographically secure OS randomness is
    mixed with the Qiskit output before deriving
    the final AES key.
    """

    quantum_bits = generate_quantum_bits()

    # Convert Qiskit output into bytes.
    quantum_bytes = int(
        quantum_bits,
        2
    ).to_bytes(
        32,
        byteorder="big"
    )

    # Add cryptographically secure OS randomness.
    os_random = os.urandom(32)

    # Derive the final 256-bit AES key.
    aes_key = hashlib.sha256(
        quantum_bytes + os_random
    ).digest()

    return aes_key


# ============================================================
# KEY GENERATION DETAILS
# ============================================================

def get_key_generation_details():
    """
    Return safe information for the UI.

    The actual AES key is NEVER returned.
    """

    return {
        "method":
            "Qiskit local simulation",

        "qubits":
            8,

        "shots":
            32,

        "quantum_bits":
            256,

        "backend":
            "Local StatevectorSampler",

        "aes_key_size":
            256,

        "external_backend":
            False
    }


# ============================================================
# CREATE KEY SHARES
# ============================================================

def create_key_shares(
    aes_key,
    total_participants=3,
    threshold=2
):
    """
    Split the AES key into participant shares.

    Default:
        3 total shares
        2 required for reconstruction.
    """

    shares = split_secret(
        aes_key,
        total_shares=total_participants,
        threshold=threshold
    )

    return {
        f"participant_{i}": share
        for i, share in enumerate(
            shares,
            start=1
        )
    }


# ============================================================
# RECONSTRUCT AES KEY
# ============================================================

def reconstruct_aes_key(
    participant_shares
):
    """
    Reconstruct the AES key from
    participant shares.
    """

    if len(participant_shares) < 2:

        raise ValueError(
            "At least 2 shares are required."
        )

    return recover_secret(
        list(
            participant_shares.values()
        )
    )
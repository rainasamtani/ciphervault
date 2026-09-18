def generate_quantum_key():
    """
    Generates a 256-bit AES key using
    simulated quantum measurements.
    """

    # Import Qiskit only when this function is called.
    # This prevents Qiskit from loading when Streamlit starts.
    from qiskit import QuantumCircuit
    from qiskit.primitives import StatevectorSampler

    # Create a one-qubit quantum circuit
    circuit = QuantumCircuit(1)

    # Put the qubit into superposition
    circuit.h(0)

    # Measure the qubit
    circuit.measure_all()

    # Run the quantum circuit
    sampler = StatevectorSampler()

    result = sampler.run(
        [circuit],
        shots=256
    ).result()

    # Get the 256 measurement results
    bitstrings = result[0].data.meas.get_bitstrings()

    # Convert the 256 quantum bits into one string
    random_bits = "".join(bitstrings)

    # Convert 256 bits into 32 bytes
    key = int(
        random_bits,
        2
    ).to_bytes(
        32,
        byteorder="big"
    )

    return key
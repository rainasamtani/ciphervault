# CipherVault – Secure File Encryption System

CipherVault is a Python-based cybersecurity application designed to protect sensitive files through advanced cryptographic techniques, quantum-assisted key generation, and secure key management.

Developed as part of the Network and Information Security course at VIT Chennai, the project explores modern approaches to data confidentiality, integrity, and secure information sharing.

## Key Features

- AES-256-GCM authenticated file encryption and decryption
- Quantum-assisted cryptographic key generation
- RSA-based asymmetric cryptography
- Secure key management and rotation
- Secret sharing and reconstruction
- File integrity verification using cryptographic hashing
- File sensitivity analysis
- Secure vault management
- VaultShare interface for secure information sharing

## Tech Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| AES-256-GCM | Authenticated encryption |
| RSA | Asymmetric cryptography |
| Quantum Computing | Key generation |
| Cryptographic Hashing | Data integrity |
| Secret Sharing | Distributed secret management |
| Git & GitHub | Version control |

## Project Structure

    ciphervault/
    ├── app.py
    ├── app_vaultshare.py
    ├── encrypt.py
    ├── decrypt.py
    ├── quantum_key.py
    ├── key_manager.py
    ├── key_rotation.py
    ├── hash_utils.py
    ├── rsa_utils.py
    ├── requirements.txt
    └── README.md

## Installation

Clone the repository:

    git clone https://github.com/rainasamtani/ciphervault.git

Navigate to the project directory:

    cd ciphervault

Install the required dependencies:

    pip install -r requirements.txt

## Security Objectives

- Protect sensitive information from unauthorized access.
- Ensure data confidentiality and integrity.
- Enable secure generation and management of cryptographic keys.
- Explore quantum-assisted approaches to conventional cryptography.

## Applications

- Secure document storage
- Confidential information sharing
- Personal and enterprise data protection
- Cybersecurity and cryptography research

## Future Enhancements

- Multi-factor authentication
- Role-based access control
- Cloud storage integration
- Real-time security monitoring
- Post-quantum cryptographic integration

## Project Information

- **Developer:** Raina Samtani (Project Contributor)
- **Institution:** VIT Chennai
- **Programme:** Integrated M.Tech in Software Engineering
- **Domain:** Cybersecurity and Cryptography
- **Course:** Network and Information Security
- **Project Type:** Collaborative Academic Project


## Disclaimer

This project is intended for academic and educational purposes and has not been independently audited for production use.

import streamlit as st

from encrypt import encrypt_file
from decrypt import decrypt_file

from hash_utils import (
    calculate_sha512,
    save_hash,
    load_hash,
    verify_hash
)

from security_engine import (
    get_security_description,
    save_security_level,
    load_security_level
)

from sensitivity_analyzer import analyze_file


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="CipherVault",
    page_icon="🔐",
    layout="centered"
)


# ==================================================
# TITLE
# ==================================================

st.title("🔐 CipherVault")

st.subheader(
    "Quantum-Assisted Adaptive File Encryption"
)

st.write(
    "CipherVault analyzes your file and recommends "
    "an appropriate level of cryptographic protection."
)

st.divider()


# ==================================================
# FILE UPLOAD
# ==================================================

uploaded_file = st.file_uploader(
    "📂 Choose a file",
    type=None
)


# ==================================================
# AUTOMATIC SENSITIVITY ANALYSIS
# ==================================================

recommended_sensitivity = None
recommended_level = None
analysis_reasons = []

if uploaded_file is not None:

    file_data_for_analysis = uploaded_file.getvalue()

    recommended_sensitivity, sensitivity_score, analysis_reasons = analyze_file(
        uploaded_file.name,
        file_data_for_analysis
    )

    # Convert sensitivity into security level
    if recommended_sensitivity == "Low":
        recommended_level = 1

    elif recommended_sensitivity == "Medium":
        recommended_level = 2

    else:
        recommended_level = 3

    security = get_security_description(
        recommended_level
    )

    st.divider()

    st.write("### 🔍 Automatic Sensitivity Assessment")

    if recommended_sensitivity == "Low":

        st.success(
            "🟢 LOW SENSITIVITY"
        )

    elif recommended_sensitivity == "Medium":

        st.warning(
            "🟡 MEDIUM SENSITIVITY"
        )

    else:

        st.error(
            "🔴 HIGH SENSITIVITY"
        )

    st.write(
        f"**Sensitivity Score:** {sensitivity_score}"
    )

    st.write(
        f"**Recommended Security:** "
        f"LEVEL {recommended_level}"
    )

    st.write(
        f"**Protection:** {security['algorithm']}"
    )

    if analysis_reasons:

        st.write("**Why?**")

        for reason in analysis_reasons:

            st.write(
                f"• {reason}"
            )

    else:

        st.write(
            "• No sensitive indicators detected."
        )


# ==================================================
# USER OVERRIDE
# ==================================================

if uploaded_file is not None:

    st.divider()

    st.write(
        "### ⚙️ Security Level"
    )

    use_recommended = st.radio(
        "How would you like to proceed?",
        [
            "Use CipherVault recommendation",
            "Choose security level manually"
        ],
        horizontal=True
    )


    if use_recommended == "Use CipherVault recommendation":

        selected_level = recommended_level

        st.info(
            f"Using recommended Security Level "
            f"{selected_level}."
        )

    else:

        selected_level = st.selectbox(
            "Select security level",
            [
                1,
                2,
                3
            ],
            format_func=lambda x: {
                1: "Level 1 — Standard (AES-256)",
                2: "Level 2 — Enhanced (AES-256 + SHA-512)",
                3: "Level 3 — Maximum (Quantum + AES-256 + RSA-2048 + SHA-512)"
            }[x]
        )


# ==================================================
# BUTTONS
# ==================================================

col1, col2 = st.columns(2)

with col1:

    encrypt = st.button(
        "🔒 Encrypt",
        use_container_width=True
    )

with col2:

    decrypt = st.button(
        "🔓 Decrypt",
        use_container_width=True
    )


st.divider()


# ==================================================
# FILE INFORMATION
# ==================================================

if uploaded_file is not None:

    st.write("### 📄 File Information")

    st.write(
        f"**File Name:** {uploaded_file.name}"
    )

    st.write(
        f"**File Size:** {uploaded_file.size} bytes"
    )

    st.write(
        f"**File Type:** {uploaded_file.type}"
    )


# ==================================================
# ENCRYPTION
# ==================================================

if encrypt:

    if uploaded_file is None:

        st.warning(
            "Please upload a file first."
        )

    else:

        file_data = uploaded_file.getvalue()

        # ------------------------------------------
        # SAVE SELECTED SECURITY LEVEL
        # ------------------------------------------

        save_security_level(
            uploaded_file.name,
            selected_level
        )

        security = get_security_description(
            selected_level
        )


        # ------------------------------------------
        # SHA-512
        # ------------------------------------------

        if security["sha512"]:

            file_hash = calculate_sha512(
                file_data
            )

            save_hash(
                uploaded_file.name,
                file_hash
            )


        # ------------------------------------------
        # ENCRYPT
        # ------------------------------------------

        encrypted_data = encrypt_file(
            file_data,
            uploaded_file.name,
            selected_level
        )


        st.success(
            "✅ File encrypted successfully!"
        )

        st.write(
            "### 🔐 Encryption Details"
        )

        st.write(
            f"**Security Level:** {selected_level}"
        )

        st.write(
            f"**Security Mode:** {security['name']}"
        )

        st.write(
            f"**Protection:** {security['algorithm']}"
        )

        st.write(
            f"**Encrypted Size:** "
            f"{len(encrypted_data)} bytes"
        )


        if security["quantum"]:

            st.success(
                "⚛️ Quantum-generated AES key used."
            )

        else:

            st.info(
                "🔑 Classical cryptographically "
                "secure AES key generated."
            )


        if security["rsa"]:

            st.success(
                "🔐 AES key protected using RSA-2048."
            )


        if security["sha512"]:

            st.success(
                "🛡️ SHA-512 integrity fingerprint generated."
            )


        st.download_button(
            label="📥 Download Encrypted File",
            data=encrypted_data,
            file_name=uploaded_file.name + ".enc"
        )


# ==================================================
# DECRYPTION
# ==================================================

if decrypt:

    if uploaded_file is None:

        st.warning(
            "Please upload a file first."
        )

    else:

        try:

            # --------------------------------------
            # Load ORIGINAL security level
            # --------------------------------------

            stored_level = load_security_level(
                uploaded_file.name
            )


            security = get_security_description(
                stored_level
            )


            # --------------------------------------
            # Decrypt
            # --------------------------------------

            decrypted_data = decrypt_file(
                uploaded_file.name,
                stored_level
            )


            st.success(
                "✅ File decrypted successfully!"
            )


            st.write(
                f"**Security Level Used:** "
                f"{stored_level}"
            )


            # --------------------------------------
            # SHA-512
            # --------------------------------------

            if security["sha512"]:

                try:

                    original_hash = load_hash(
                        uploaded_file.name
                    )

                    integrity_verified = verify_hash(
                        decrypted_data,
                        original_hash
                    )


                    st.write(
                        "### 🛡️ Integrity Verification"
                    )


                    if integrity_verified:

                        st.success(
                            "✅ Integrity verified — "
                            "the file has not been modified."
                        )

                    else:

                        st.error(
                            "🚨 Tampering detected — "
                            "file integrity has changed."
                        )


                except FileNotFoundError:

                    st.warning(
                        "SHA-512 fingerprint was not found."
                    )


            # --------------------------------------
            # DOWNLOAD
            # --------------------------------------

            st.download_button(
                label="📥 Download Decrypted File",
                data=decrypted_data,
                file_name=uploaded_file.name
            )


        except FileNotFoundError:

            st.error(
                "❌ Encryption information was not found "
                "for this file. Please encrypt it first."
            )


        except ValueError:

            st.error(
                "❌ Decryption failed. "
                "The encryption key or encrypted data "
                "may be invalid."
            )


        except Exception as e:

            st.error(
                f"❌ Something went wrong: {str(e)}"
            )
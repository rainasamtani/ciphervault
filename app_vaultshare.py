import os
import hashlib
from datetime import datetime

import streamlit as st

from vault import (
    protect_file,
    save_vault,
    load_vault,
    recover_file,
)


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(
    page_title="CipherVault",
    page_icon="C",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ============================================================
# SESSION STATE
# ============================================================

if "page" not in st.session_state:
    st.session_state.page = "Dashboard"

if "dark_mode" not in st.session_state:
    st.session_state.dark_mode = True

if "created_vault" not in st.session_state:
    st.session_state.created_vault = None

if "share_files" not in st.session_state:
    st.session_state.share_files = {}


# ============================================================
# THEME
# ============================================================

if st.session_state.dark_mode:

    BG = "#0d1018"
    SIDEBAR = "#11151f"
    CARD = "#151a24"
    CARD_ALT = "#1b202c"
    BORDER = "#292f3d"
    TEXT = "#f7f4f7"
    MUTED = "#9b9aa5"
    PINK = "#f23896"
    PINK_DARK = "#b91f6e"
    SUCCESS = "#32d583"
    WARNING = "#f5b83d"

else:

    BG = "#fff8fc"
    SIDEBAR = "#ffffff"
    CARD = "#ffffff"
    CARD_ALT = "#fff0f7"
    BORDER = "#ead6e3"
    TEXT = "#28232a"
    MUTED = "#746b73"
    PINK = "#e83e8c"
    PINK_DARK = "#c72d74"
    SUCCESS = "#24945c"
    WARNING = "#c78100"


# ============================================================
# CSS
# ============================================================

st.markdown(
    f"""
    <style>

    .stApp {{
        background: {BG};
    }}

    .block-container {{
        max-width: 1250px;
        padding-top: 2rem;
        padding-bottom: 4rem;
    }}

    [data-testid="stSidebar"] {{
        background: {SIDEBAR};
        border-right: 1px solid {BORDER};
    }}

    [data-testid="stSidebar"] * {{
        color: {TEXT};
    }}

    h1, h2, h3, h4 {{
        color: {TEXT} !important;
    }}

    p {{
        color: {TEXT};
    }}

    [data-testid="stMetric"] {{
        background: {CARD};
        border: 1px solid {BORDER};
        border-radius: 14px;
        padding: 16px;
    }}

    [data-testid="stMetricLabel"] {{
        color: {MUTED} !important;
    }}

    [data-testid="stMetricValue"] {{
        color: {TEXT} !important;
    }}

    .stButton > button {{
        border-radius: 9px;
        border: 1px solid {PINK};
        background: {PINK};
        color: white;
        font-weight: 650;
        min-height: 42px;
    }}

    .stButton > button:hover {{
        background: {PINK_DARK};
        border-color: {PINK_DARK};
        color: white;
    }}

    .stDownloadButton > button {{
        border-radius: 9px;
        border: 1px solid {PINK};
        background: transparent;
        color: {PINK};
        font-weight: 650;
    }}

    .stDownloadButton > button:hover {{
        background: {CARD_ALT};
        color: {PINK};
    }}

    [data-testid="stFileUploader"] {{
        background: {CARD};
        border: 1px solid {BORDER};
        border-radius: 12px;
    }}

    [data-testid="stExpander"] {{
        background: {CARD};
        border: 1px solid {BORDER};
        border-radius: 12px;
    }}

    .stSelectbox > div > div,
    .stTextInput > div > div {{
        background: {CARD};
    }}

    .stProgress > div > div > div > div {{
        background: {PINK};
    }}

    hr {{
        border-color: {BORDER};
    }}

    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# HELPERS
# ============================================================

def get_vaults():

    if not os.path.exists("vaults"):
        return []

    return sorted(
        [
            name
            for name in os.listdir("vaults")
            if os.path.isdir(
                os.path.join("vaults", name)
            )
        ],
        reverse=True,
    )


def get_metadata(vault_name):

    try:

        _, metadata = load_vault(
            vault_name
        )

        return metadata

    except Exception:

        return None


def format_size(size):

    if size < 1024:
        return f"{size} B"

    if size < 1024 * 1024:
        return f"{size / 1024:.2f} KB"

    return f"{size / (1024 * 1024):.2f} MB"


def assess_security(
    filename,
    extension,
    file_size,
    file_data,
):
    """
    Transparent rule-based security-risk scoring.

    This is intentionally explainable.
    It is NOT machine learning.
    """

    score = 0
    factors = []

    # --------------------------------------------------------
    # FILE TYPE
    # --------------------------------------------------------

    sensitive_types = {
        ".pdf": 20,
        ".doc": 20,
        ".docx": 20,
        ".xls": 22,
        ".xlsx": 22,
        ".csv": 18,
        ".txt": 12,
        ".rtf": 15,
    }

    type_score = sensitive_types.get(
        extension,
        5,
    )

    score += type_score

    factors.append(
        (
            "Document / data file",
            type_score,
        )
    )

    # --------------------------------------------------------
    # FILENAME
    # --------------------------------------------------------

    sensitive_words = [
        "confidential",
        "private",
        "secret",
        "financial",
        "finance",
        "salary",
        "bank",
        "password",
        "credential",
        "medical",
        "patient",
        "exam",
        "marks",
        "report",
        "contract",
        "legal",
    ]

    lower_name = filename.lower()

    matched_words = [
        word
        for word in sensitive_words
        if word in lower_name
    ]

    if matched_words:

        name_score = min(
            30,
            10 * len(matched_words),
        )

        score += name_score

        factors.append(
            (
                "Sensitive filename indicators",
                name_score,
            )
        )

    # --------------------------------------------------------
    # FILE SIZE
    # --------------------------------------------------------

    if file_size > 50 * 1024 * 1024:

        size_score = 15

    elif file_size > 10 * 1024 * 1024:

        size_score = 10

    elif file_size > 1 * 1024 * 1024:

        size_score = 5

    else:

        size_score = 2

    score += size_score

    factors.append(
        (
            "File size",
            size_score,
        )
    )

    # --------------------------------------------------------
    # CONTENT
    # --------------------------------------------------------

    try:

        preview = file_data[:50000]

        text = preview.decode(
            "utf-8",
            errors="ignore",
        ).lower()

        content_words = [
            "confidential",
            "password",
            "account number",
            "bank",
            "salary",
            "personal information",
            "private",
            "ssn",
            "aadhaar",
        ]

        matched_content = [
            word
            for word in content_words
            if word in text
        ]

        if matched_content:

            content_score = min(
                30,
                10 * len(matched_content),
            )

            score += content_score

            factors.append(
                (
                    "Sensitive content indicators",
                    content_score,
                )
            )

    except Exception:

        pass

    score = min(
        score,
        100,
    )

    # --------------------------------------------------------
    # LEVEL
    # --------------------------------------------------------

    if score >= 60:

        level = "HIGH"

        explanation = (
            "Multiple sensitivity indicators were "
            "detected. Strong multi-party protection "
            "is recommended."
        )

    elif score >= 35:

        level = "ENHANCED"

        explanation = (
            "The file contains characteristics that "
            "benefit from controlled cryptographic access."
        )

    else:

        level = "STANDARD"

        explanation = (
            "Few sensitivity indicators were detected. "
            "Authenticated encryption is still recommended."
        )

    return (
        score,
        level,
        explanation,
        factors,
    )


def navigate(page):

    st.session_state.page = page
    st.rerun()


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown(
        "# CipherVault"
    )

    st.caption(
        "Distributed cryptographic file protection"
    )

    st.divider()

    st.caption(
        "WORKSPACE"
    )

    if st.button(
        "Dashboard",
        use_container_width=True,
    ):

        navigate("Dashboard")

    if st.button(
        "Protect File",
        use_container_width=True,
    ):

        navigate("Protect File")

    if st.button(
        "Decrypt File",
        use_container_width=True,
    ):

        navigate("Decrypt File")

    if st.button(
        "Security Center",
        use_container_width=True,
    ):

        navigate("Security Center")

    st.divider()

    st.caption(
        "THEME"
    )

    dark = st.toggle(
        "Dark mode",
        value=st.session_state.dark_mode,
    )

    if dark != st.session_state.dark_mode:

        st.session_state.dark_mode = dark
        st.rerun()

    st.divider()

    st.caption(
        "CIPHERVAULT STACK"
    )

    st.write(
        "Qiskit local simulation"
    )

    st.write(
        "AES-256-GCM"
    )

    st.write(
        "2-of-3 threshold sharing"
    )

    st.write(
        "SHA-256 / SHA-512 integrity"
    )

    st.write(
        "Cryptographic key rotation"
    )


# ============================================================
# DASHBOARD
# ============================================================

if st.session_state.page == "Dashboard":

    st.title(
        "Secure. Distributed. Recoverable."
    )

    st.caption(
        "Protect files using Qiskit-assisted key generation, "
        "authenticated encryption and distributed key ownership."
    )

    st.write("")

    # --------------------------------------------------------
    # TOP METRICS
    # --------------------------------------------------------

    vaults = get_vaults()

    c1, c2, c3, c4 = st.columns(4)

    with c1:

        st.metric(
            "Total Vaults",
            len(vaults),
        )

    with c2:

        st.metric(
            "Access Threshold",
            "2 of 3",
        )

    with c3:

        st.metric(
            "AES Key Size",
            "256-bit",
        )

    with c4:

        st.metric(
            "Integrity",
            "SHA-512",
        )

    st.write("")

    # --------------------------------------------------------
    # MAIN DASHBOARD
    # --------------------------------------------------------

    left, right = st.columns(
        [1.4, 1]
    )

    with left:

        st.subheader(
            "Recent Vaults"
        )

        st.caption(
            "Recently protected files"
        )

        if not vaults:

            st.info(
                "No protected files yet."
            )

        else:

            for vault in vaults[:5]:

                metadata = get_metadata(
                    vault
                )

                if metadata is None:
                    continue

                with st.container(
                    border=True
                ):

                    c1, c2 = st.columns(
                        [4, 1]
                    )

                    with c1:

                        st.write(
                            f"**{metadata['filename']}**"
                        )

                        st.caption(
                            f"Key version "
                            f"{metadata.get('key_version', 1)}"
                            f"  ·  "
                            f"{metadata.get('encryption', 'AES-256-GCM')}"
                        )

                    with c2:

                        if st.button(
                            "Open",
                            key=f"open_{vault}",
                        ):

                            navigate(
                                "Decrypt File"
                            )

    with right:

        st.subheader(
            "Security Status"
        )

        st.caption(
            "Current system configuration"
        )

        with st.container(
            border=True
        ):

            st.metric(
                "Protection",
                "ACTIVE",
            )

            st.write("")

            st.success(
                "Qiskit local key generation enabled"
            )

            st.success(
                "AES-256-GCM encryption enabled"
            )

            st.success(
                "2-of-3 recovery enabled"
            )

            st.success(
                "SHA-512 integrity enabled"
            )

            st.write("")

            if st.button(
                "Open Security Center",
                use_container_width=True,
            ):

                navigate(
                    "Security Center"
                )

    st.write("")

    # --------------------------------------------------------
    # BOTTOM CTA
    # --------------------------------------------------------

    with st.container(
        border=True
    ):

        st.subheader(
            "Multi-party security"
        )

        st.write(
            "Your file is encrypted using AES-256-GCM. "
            "The AES-256 key is distributed across three "
            "participants using threshold secret sharing."
        )

        st.write(
            "**Any 2 of the 3 participant shares "
            "are required to recover access.**"
        )

        if st.button(
            "Protect a File",
            use_container_width=True,
        ):

            navigate(
                "Protect File"
            )


# ============================================================
# PROTECT FILE
# ============================================================

elif st.session_state.page == "Protect File":

    st.title(
        "Protect a File"
    )

    st.caption(
        "Assess the file first, then create its secure vault."
    )

    st.divider()

    # --------------------------------------------------------
    # STEP 1
    # --------------------------------------------------------

    st.subheader(
        "1. Select file"
    )

    uploaded_file = st.file_uploader(
        "Choose a file to protect",
        type=None,
    )

    if uploaded_file:

        file_data = uploaded_file.getvalue()

        file_name = uploaded_file.name

        file_size = uploaded_file.size

        if "." in file_name:

            extension = (
                "."
                + file_name.rsplit(
                    ".",
                    1
                )[1].lower()
            )

        else:

            extension = ""

        # ----------------------------------------------------
        # HASH
        # ----------------------------------------------------

        original_hash = hashlib.sha512(
            file_data
        ).hexdigest()

        # ----------------------------------------------------
        # ASSESSMENT
        # ----------------------------------------------------

        (
            score,
            security_level,
            security_reason,
            factors,
        ) = assess_security(
            file_name,
            extension,
            file_size,
            file_data,
        )

        st.divider()

        st.subheader(
            "2. Security assessment"
        )

        # ----------------------------------------------------
        # FILE INFORMATION
        # ----------------------------------------------------

        c1, c2, c3 = st.columns(3)

        with c1:

            st.caption(
                "FILE"
            )

            st.write(
                file_name
            )

            st.caption(
                "TYPE"
            )

            st.write(
                extension.upper()
                if extension
                else "Unknown"
            )

        with c2:

            st.caption(
                "SIZE"
            )

            st.write(
                format_size(file_size)
            )

            st.caption(
                "SHA-512"
            )

            st.code(
                original_hash[:40] + "...",
                language=None,
            )

        with c3:

            st.caption(
                "RECOMMENDED LEVEL"
            )

            st.metric(
                "Security score",
                f"{score}/100",
            )

            if security_level == "HIGH":

                st.error(
                    "HIGH SECURITY"
                )

            elif security_level == "ENHANCED":

                st.warning(
                    "ENHANCED SECURITY"
                )

            else:

                st.info(
                    "STANDARD SECURITY"
                )

        st.progress(
            score / 100
        )

        st.write(
            security_reason
        )

        # ----------------------------------------------------
        # FACTORS
        # ----------------------------------------------------

        with st.expander(
            "Why was this security level recommended?"
        ):

            st.write(
                "The recommendation is based on "
                "transparent file characteristics."
            )

            for factor, points in factors:

                st.write(
                    f"**{factor}**  +{points} points"
                )

        st.success(
            f"Recommended protection: "
            f"{security_level}"
        )

        st.divider()

        # ----------------------------------------------------
        # CRYPTOGRAPHIC PIPELINE
        # ----------------------------------------------------

        st.subheader(
            "3. Cryptographic protection"
        )

        st.write(
            "When you create the vault, these operations "
            "are performed automatically:"
        )

        c1, c2 = st.columns(2)

        with c1:

            with st.container(
                border=True
            ):

                st.markdown(
                    "#### Qiskit local simulation"
                )

                st.caption(
                    "An 8-qubit Qiskit circuit is simulated "
                    "locally. Its measurement output contributes "
                    "256 bits of key-generation material."
                )

            st.write("")

            with st.container(
                border=True
            ):

                st.markdown(
                    "#### AES-256-GCM"
                )

                st.caption(
                    "AES-256-GCM encrypts the actual file "
                    "and provides authenticated encryption."
                )

            st.write("")

            with st.container(
                border=True
            ):

                st.markdown(
                    "#### SHA-512"
                )

                st.caption(
                    "A fingerprint of the original file "
                    "is stored for integrity verification."
                )

        with c2:

            with st.container(
                border=True
            ):

                st.markdown(
                    "#### 2-of-3 threshold"
                )

                st.caption(
                    "The AES-256 encryption key is divided "
                    "into three participant shares. Any two "
                    "shares are required for recovery."
                )

            st.write("")

            with st.container(
                border=True
            ):

                st.markdown(
                    "#### Share integrity"
                )

                st.caption(
                    "Each .vshare package includes a SHA-256 "
                    "checksum to detect modification."
                )

            st.write("")

            with st.container(
                border=True
            ):

                st.markdown(
                    "#### Key rotation"
                )

                st.caption(
                    "A compromised participant can be revoked "
                    "and a new AES key generated. The file is "
                    "then re-encrypted with the new key."
                )

        st.divider()

        # ----------------------------------------------------
        # CREATE VAULT
        # ----------------------------------------------------

        st.subheader(
            "4. Create secure vault"
        )

        if st.button(
            "Create Secure Vault",
            type="primary",
            use_container_width=True,
        ):

            try:

                timestamp = datetime.now().strftime(
                    "%Y%m%d_%H%M%S"
                )

                base_name = os.path.splitext(
                    file_name
                )[0]

                vault_id = (
                    base_name
                    + "_"
                    + timestamp
                )

                (
                    encrypted_data,
                    metadata,
                    share_files,
                ) = protect_file(
                    file_data,
                    file_name,
                    vault_id,
                )

                metadata[
                    "security_level"
                ] = security_level

                metadata[
                    "security_score"
                ] = score

                metadata[
                    "security_reason"
                ] = security_reason

                metadata[
                    "file_size"
                ] = file_size

                metadata[
                    "file_extension"
                ] = extension

                save_vault(
                    encrypted_data,
                    metadata,
                    vault_id,
                )

                st.session_state.created_vault = (
                    vault_id
                )

                st.session_state.share_files = (
                    share_files
                )

                st.success(
                    "Vault created successfully."
                )

                # ------------------------------------------------
                # CRYPTOGRAPHIC DETAILS
                # ------------------------------------------------

                with st.expander(
                    "View cryptographic details",
                    expanded=True,
                ):

                    crypto = metadata.get(
                        "key_generation",
                        {}
                    )

                    st.subheader(
                        "Key generation"
                    )

                    c1, c2, c3 = st.columns(3)

                    with c1:

                        st.caption(
                            "METHOD"
                        )

                        st.write(
                            crypto.get(
                                "method",
                                "Qiskit local simulation"
                            )
                        )

                    with c2:

                        st.caption(
                            "QUANTUM CIRCUIT"
                        )

                        st.write(
                            f"{crypto.get('qubits', 8)} qubits"
                        )

                    with c3:

                        st.caption(
                            "QUANTUM BITS"
                        )

                        st.write(
                            f"{crypto.get('quantum_bits', 256)} bits"
                        )

                    st.divider()

                    st.subheader(
                        "Simulation details"
                    )

                    c1, c2, c3 = st.columns(3)

                    with c1:

                        st.caption(
                            "SHOTS"
                        )

                        st.write(
                            crypto.get(
                                "shots",
                                32
                            )
                        )

                    with c2:

                        st.caption(
                            "LOCAL BACKEND"
                        )

                        st.write(
                            crypto.get(
                                "backend",
                                "StatevectorSampler"
                            )
                        )

                    with c3:

                        st.caption(
                            "EXTERNAL BACKEND"
                        )

                        if crypto.get(
                            "external_backend",
                            False
                        ):

                            st.error(
                                "Enabled"
                            )

                        else:

                            st.success(
                                "Not used"
                            )

                    st.divider()

                    st.subheader(
                        "File encryption"
                    )

                    c1, c2, c3 = st.columns(3)

                    with c1:

                        st.caption(
                            "ALGORITHM"
                        )

                        st.write(
                            "AES-256-GCM"
                        )

                    with c2:

                        st.caption(
                            "AES KEY SIZE"
                        )

                        st.write(
                            "256-bit"
                        )

                    with c3:

                        st.caption(
                            "AUTHENTICATION"
                        )

                        st.write(
                            "GCM authentication tag"
                        )

                    st.divider()

                    st.subheader(
                        "Distributed key protection"
                    )

                    c1, c2, c3 = st.columns(3)

                    with c1:

                        st.caption(
                            "THRESHOLD"
                        )

                        st.write(
                            "2 of 3"
                        )

                    with c2:

                        st.caption(
                            "PARTICIPANTS"
                        )

                        st.write(
                            "Manager · Auditor · Director"
                        )

                    with c3:

                        st.caption(
                            "SHARE FORMAT"
                        )

                        st.write(
                            ".vshare"
                        )

                    st.divider()

                    st.subheader(
                        "Integrity protection"
                    )

                    c1, c2 = st.columns(2)

                    with c1:

                        st.caption(
                            "FILE INTEGRITY"
                        )

                        st.write(
                            "SHA-512"
                        )

                    with c2:

                        st.caption(
                            "SHARE INTEGRITY"
                        )

                        st.write(
                            "SHA-256"
                        )

                    st.info(
                        "Qiskit is running entirely locally. "
                        "No IBM Quantum account, cloud backend, "
                        "external quantum service or quantum "
                        "hardware is being used."
                    )

            except Exception as error:

                st.error(
                    f"Vault creation failed: {error}"
                )

    # ========================================================
    # SHARE DISTRIBUTION
    # ========================================================

    if st.session_state.created_vault:

        st.divider()

        st.subheader(
            "Participant shares"
        )

        st.write(
            "The complete AES-256 encryption key is never "
            "given directly to one participant. Instead, "
            "it is divided into three shares. Any two "
            "participant shares are required for recovery."
        )

        participants = {
            "participant_1": "Manager",
            "participant_2": "Auditor",
            "participant_3": "Director",
        }

        for participant_id, name in (
            participants.items()
        ):

            share_data = (
                st.session_state.share_files.get(
                    participant_id
                )
            )

            if share_data is None:
                continue

            with st.container(
                border=True
            ):

                c1, c2 = st.columns(
                    [4, 1]
                )

                with c1:

                    st.write(
                        f"**{name}**"
                    )

                    st.caption(
                        "One share of the distributed "
                        "AES-256 key"
                    )

                with c2:

                    st.download_button(
                        "Download",
                        data=share_data,
                        file_name=(
                            f"{name.lower()}.vshare"
                        ),
                        mime="application/json",
                        key=(
                            f"share_"
                            f"{participant_id}"
                        ),
                    )


# ============================================================
# DECRYPT FILE
# ============================================================

elif st.session_state.page == "Decrypt File":

    st.title(
        "Decrypt a File"
    )

    st.caption(
        "Two valid participant shares are required "
        "to recover access."
    )

    vaults = get_vaults()

    if not vaults:

        st.info(
            "No protected vaults are available."
        )

    else:

        selected_vault = st.selectbox(
            "Select protected vault",
            vaults,
        )

        metadata = get_metadata(
            selected_vault
        )

        if metadata:

            with st.container(
                border=True
            ):

                st.subheader(
                    metadata["filename"]
                )

                c1, c2, c3, c4 = st.columns(4)

                with c1:

                    st.caption(
                        "KEY VERSION"
                    )

                    st.write(
                        metadata["key_version"]
                    )

                with c2:

                    st.caption(
                        "THRESHOLD"
                    )

                    st.write(
                        "2 of 3"
                    )

                with c3:

                    st.caption(
                        "FILE ENCRYPTION"
                    )

                    st.write(
                        "AES-256-GCM"
                    )

                with c4:

                    st.caption(
                        "KEY GENERATION"
                    )

                    st.write(
                        "Qiskit simulation"
                    )

        st.divider()

        st.subheader(
            "Participant shares"
        )

        share_1 = st.file_uploader(
            "Participant share 1",
            type=["vshare"],
            key="decrypt_share_1",
        )

        share_2 = st.file_uploader(
            "Participant share 2",
            type=["vshare"],
            key="decrypt_share_2",
        )

        uploaded_shares = []

        if share_1:

            uploaded_shares.append(
                share_1.read()
            )

        if share_2:

            uploaded_shares.append(
                share_2.read()
            )

        st.write(
            f"Shares supplied: "
            f"**{len(uploaded_shares)} / 2 required**"
        )

        if len(uploaded_shares) < 2:

            st.warning(
                "Access remains locked until two "
                "valid participant shares are supplied."
            )

        else:

            st.success(
                "Threshold requirement satisfied."
            )

            if st.button(
                "Reconstruct Key and Decrypt",
                type="primary",
                use_container_width=True,
            ):

                try:

                    encrypted_data, metadata = (
                        load_vault(
                            selected_vault
                        )
                    )

                    decrypted_data = recover_file(
                        encrypted_data,
                        metadata,
                        uploaded_shares,
                    )

                    st.success(
                        "File successfully decrypted."
                    )

                    c1, c2, c3 = st.columns(3)

                    with c1:

                        st.metric(
                            "Threshold",
                            "Verified",
                        )

                    with c2:

                        st.metric(
                            "Key Generation",
                            "Verified",
                        )

                    with c3:

                        st.metric(
                            "AES-GCM",
                            "Verified",
                        )

                    st.download_button(
                        "Download Decrypted File",
                        data=decrypted_data,
                        file_name=metadata[
                            "filename"
                        ],
                        mime="application/octet-stream",
                        use_container_width=True,
                    )

                except Exception as error:

                    st.error(
                        f"Access denied: {error}"
                    )


# ============================================================
# SECURITY CENTER
# ============================================================

elif st.session_state.page == "Security Center":

    st.title(
        "Security Center"
    )

    st.caption(
        "Revoke compromised participant shares "
        "and rotate cryptographic material."
    )

    vaults = get_vaults()

    if not vaults:

        st.info(
            "No protected vaults are available."
        )

    else:

        selected_vault = st.selectbox(
            "Select protected vault",
            vaults,
        )

        metadata = get_metadata(
            selected_vault
        )

        if metadata is None:

            st.error(
                "Unable to load vault metadata."
            )

            st.stop()

        with st.container(
            border=True
        ):

            st.subheader(
                metadata["filename"]
            )

            c1, c2, c3 = st.columns(3)

            with c1:

                st.caption(
                    "CURRENT KEY"
                )

                st.write(
                    f"Version {metadata['key_version']}"
                )

            with c2:

                st.caption(
                    "RECOVERY"
                )

                st.write(
                    "2 of 3 shares"
                )

            with c3:

                st.caption(
                    "PROTECTION"
                )

                st.write(
                    "Qiskit + AES-256-GCM"
                )

        st.divider()

        st.subheader(
            "Participant status"
        )

        participants = metadata[
            "participants"
        ]

        revoked = metadata.get(
            "revoked_participants",
            [],
        )

        for participant_id, name in (
            participants.items()
        ):

            if participant_id in revoked:

                st.error(
                    f"{name} — REVOKED"
                )

            else:

                st.success(
                    f"{name} — ACTIVE"
                )

        st.divider()

        st.subheader(
            "Compromise recovery"
        )

        active_participants = [
            participant_id
            for participant_id in participants
            if participant_id not in revoked
        ]

        if not active_participants:

            st.error(
                "No active participants remain."
            )

        else:

            compromised = st.selectbox(
                "Participant whose share is compromised",
                active_participants,
                format_func=lambda x:
                    participants[x],
            )

            st.warning(
                f"{participants[compromised]}'s "
                "current share will be revoked."
            )

            st.write(
                "Provide two shares from the remaining "
                "active participants."
            )

            share_1 = st.file_uploader(
                "Active participant share 1",
                type=["vshare"],
                key="rotation_share_1",
            )

            share_2 = st.file_uploader(
                "Active participant share 2",
                type=["vshare"],
                key="rotation_share_2",
            )

            rotation_shares = []

            if share_1:

                rotation_shares.append(
                    share_1.read()
                )

            if share_2:

                rotation_shares.append(
                    share_2.read()
                )

            st.write(
                f"Shares supplied: "
                f"**{len(rotation_shares)} / 2 required**"
            )

            if len(rotation_shares) < 2:

                st.warning(
                    "Two active shares are required "
                    "before rotation can begin."
                )

            else:

                st.success(
                    "Two active shares supplied."
                )

                if st.button(
                    "Revoke and Rotate Keys",
                    type="primary",
                    use_container_width=True,
                ):

                    try:

                        from key_rotation import (
                            rotate_keys
                        )

                        (
                            event,
                            new_share_files,
                        ) = rotate_keys(
                            vault_name=selected_vault,
                            compromised_participant=compromised,
                            active_share_files=rotation_shares,
                        )

                        st.success(
                            "Key rotation completed."
                        )

                        st.subheader(
                            "Rotation result"
                        )

                        c1, c2 = st.columns(2)

                        with c1:

                            st.metric(
                                "Previous version",
                                event[
                                    "old_key_version"
                                ],
                            )

                        with c2:

                            st.metric(
                                "New version",
                                event[
                                    "new_key_version"
                                ],
                            )

                        st.success(
                            "New AES-256 key generated"
                        )

                        st.success(
                            "File re-encrypted"
                        )

                        st.success(
                            "New participant shares generated"
                        )

                        st.error(
                            f"{participants[compromised]} "
                            "has been revoked"
                        )

                        st.info(
                            "The new key was generated through "
                            "the Qiskit-assisted local key-generation "
                            "process."
                        )

                        st.divider()

                        st.subheader(
                            "New participant shares"
                        )

                        for (
                            participant_id,
                            share_data,
                        ) in new_share_files.items():

                            name = participants[
                                participant_id
                            ]

                            st.download_button(
                                label=(
                                    f"Download {name}'s "
                                    f"new share"
                                ),
                                data=share_data,
                                file_name=(
                                    f"{name.lower()}_"
                                    f"v{event['new_key_version']}"
                                    f".vshare"
                                ),
                                mime="application/json",
                                key=(
                                    f"new_"
                                    f"{participant_id}"
                                ),
                            )

                    except Exception as error:

                        st.error(
                            f"Key rotation failed: {error}"
                        )
import re
import os


SENSITIVE_KEYWORDS = [
    "salary",
    "bank",
    "banking",
    "account",
    "password",
    "confidential",
    "private",
    "financial",
    "income",
    "aadhaar",
    "pan",
    "passport",
    "medical",
    "insurance",
    "credit",
    "debit",
    "transaction"
]


SENSITIVE_EXTENSIONS = [
    ".xlsx",
    ".xls",
    ".csv",
    ".docx",
    ".pdf"
]


def analyze_file(filename, file_data):

    score = 0
    reasons = []

    filename_lower = filename.lower()
    extension = os.path.splitext(filename_lower)[1]


    # -----------------------------------------
    # 1. File type
    # -----------------------------------------

    if extension in SENSITIVE_EXTENSIONS:

        score += 1
        reasons.append(
            "Document/data file type"
        )


    # -----------------------------------------
    # 2. Filename analysis
    # -----------------------------------------

    matched_keywords = []

    for keyword in SENSITIVE_KEYWORDS:

        if keyword in filename_lower:

            matched_keywords.append(keyword)


    if matched_keywords:

        score += 3

        reasons.append(
            "Sensitive keyword in filename: "
            + ", ".join(matched_keywords)
        )


    # -----------------------------------------
    # 3. Content analysis
    # -----------------------------------------

    # Only inspect files that are likely to
    # contain readable text.

    if extension in [
        ".txt",
        ".csv",
        ".json",
        ".xml"
    ]:

        try:

            text = file_data.decode(
                "utf-8",
                errors="ignore"
            ).lower()

            content_matches = []

            for keyword in SENSITIVE_KEYWORDS:

                if keyword in text:

                    content_matches.append(
                        keyword
                    )


            if content_matches:

                score += 3

                reasons.append(
                    "Sensitive content detected: "
                    + ", ".join(
                        content_matches[:5]
                    )
                )

        except Exception:

            pass


    # -----------------------------------------
    # 4. Pattern detection
    # -----------------------------------------

    try:

        text = file_data.decode(
            "utf-8",
            errors="ignore"
        )

        # Email address
        email_pattern = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"

        # Indian-style 10 digit phone number
        phone_pattern = r"\b[6-9]\d{9}\b"

        emails = re.findall(
            email_pattern,
            text
        )

        phones = re.findall(
            phone_pattern,
            text
        )


        if emails:

            score += 1

            reasons.append(
                "Email address detected"
            )


        if phones:

            score += 1

            reasons.append(
                "Phone number detected"
            )


    except Exception:

        pass


    # -----------------------------------------
    # Determine sensitivity
    # -----------------------------------------

    if score <= 1:

        sensitivity = "Low"

    elif score <= 4:

        sensitivity = "Medium"

    else:

        sensitivity = "High"


    return sensitivity, score, reasons
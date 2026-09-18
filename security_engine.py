import os


def analyze_security(file_name, file_size, sensitivity):

    score = 0

    if sensitivity == "Low":
        score += 0

    elif sensitivity == "Medium":
        score += 2

    elif sensitivity == "High":
        score += 4


    sensitive_extensions = [
        ".pdf",
        ".docx",
        ".xlsx",
        ".csv"
    ]

    file_name_lower = file_name.lower()

    for extension in sensitive_extensions:

        if file_name_lower.endswith(extension):

            score += 1
            break


    if file_size > 10 * 1024 * 1024:

        score += 1


    if score <= 2:

        level = 1

    elif score <= 4:

        level = 2

    else:

        level = 3


    return level, score


def get_security_description(level):

    if level == 1:

        return {
            "name": "Standard Security",
            "algorithm": "AES-256",
            "quantum": False,
            "rsa": False,
            "sha512": False
        }


    elif level == 2:

        return {
            "name": "Enhanced Security",
            "algorithm": "AES-256 + SHA-512",
            "quantum": False,
            "rsa": False,
            "sha512": True
        }


    else:

        return {
            "name": "Maximum Security",
            "algorithm": (
                "Quantum AES-256 + "
                "RSA-2048 + SHA-512"
            ),
            "quantum": True,
            "rsa": True,
            "sha512": True
        }


def save_security_level(filename, level):

    with open(
        f"keys/{filename}.level",
        "w"
    ) as f:

        f.write(str(level))


def load_security_level(filename):

    with open(
        f"keys/{filename}.level",
        "r"
    ) as f:

        return int(f.read())
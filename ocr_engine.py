import os
import re
import tempfile
from functools import lru_cache


# =========================================================
# SCAMSHIELD.X - OCR ENGINE
# =========================================================


# =========================================================
# LOAD OCR READER ONCE
# =========================================================

@lru_cache(maxsize=1)
def _get_ocr_reader():
    """
    Create the EasyOCR reader only once.

    This is important for performance because creating
    the EasyOCR model every time a screenshot is analyzed
    is very slow.
    """

    try:
        import easyocr

    except ImportError as error:

        raise ImportError(
            "EasyOCR is not installed. "
            "Run: pip install easyocr"
        ) from error

    return easyocr.Reader(
        ["en"],
        gpu=False
    )


# =========================================================
# REPAIR OCR URLS
# =========================================================

def _repair_ocr_urls(text):
    """
    Repair common URL formatting problems caused by OCR.

    Examples:

        http://192 168 1 100/login
        ->
        http://192.168.1.100/login

        http://192.168 1 100/login
        ->
        http://192.168.1.100/login

        http://192 . 168 . 1 . 100 /login
        ->
        http://192.168.1.100/login

        http:// 192.168.1.100/login
        ->
        http://192.168.1.100/login
    """

    if not text:
        return ""

    # =====================================================
    # 1. REMOVE MARKDOWN URL FORMATTING
    # =====================================================

    text = re.sub(
        r"\[([^\]]+)\]\((https?://[^)]+)\)",
        r"\2",
        text
    )

    # =====================================================
    # 2. REMOVE SPACES AFTER HTTP / HTTPS
    # =====================================================

    text = re.sub(
        r"(https?://)\s+",
        r"\1",
        text,
        flags=re.IGNORECASE
    )

    # =====================================================
    # 3. REPAIR SPACED IPv4 ADDRESSES
    #
    # Examples:
    #
    # http://192 168 1 100/login
    # http://192.168 1 100/login
    # http://192 . 168 . 1 . 100/login
    #
    # All become:
    #
    # http://192.168.1.100/login
    # =====================================================

    ip_pattern = re.compile(
        r"""
        (?P<scheme>https?://)

        \s*

        (?P<a>\d{1,3})

        \s*(?:\.)?\s*
        (?P<b>\d{1,3})

        \s*(?:\.)?\s*
        (?P<c>\d{1,3})

        \s*(?:\.)?\s*
        (?P<d>\d{1,3})

        \s*

        (?P<path>
            /[^\s<>"']*
        )?
        """,
        re.IGNORECASE | re.VERBOSE
    )

    def repair_ip(match):

        scheme = match.group("scheme")

        a = match.group("a")
        b = match.group("b")
        c = match.group("c")
        d = match.group("d")

        path = match.group("path") or ""

        # Validate IPv4 octets.
        try:

            octets = [
                int(a),
                int(b),
                int(c),
                int(d)
            ]

            if any(
                octet > 255
                for octet in octets
            ):

                return match.group(0)

        except Exception:

            return match.group(0)

        return (
            f"{scheme}"
            f"{a}.{b}.{c}.{d}"
            f"{path}"
        )

    text = ip_pattern.sub(
        repair_ip,
        text
    )

    # =====================================================
    # 4. REPAIR SPACES AROUND DOTS IN NORMAL URLS
    #
    # Example:
    #
    # https://example . com/login
    #
    # becomes:
    #
    # https://example.com/login
    # =====================================================

    text = re.sub(
        r"(https?://[^\s/]+)\s*\.\s*([^\s/]+)",
        r"\1.\2",
        text,
        flags=re.IGNORECASE
    )

    # Repeat once because OCR can create multiple spaces/dots.
    text = re.sub(
        r"(https?://[^\s/]+)\s*\.\s*([^\s/]+)",
        r"\1.\2",
        text,
        flags=re.IGNORECASE
    )

    # =====================================================
    # 5. REMOVE SPACE BEFORE URL PATH
    #
    # Example:
    #
    # http://192.168.1.100 /login
    #
    # becomes:
    #
    # http://192.168.1.100/login
    # =====================================================

    text = re.sub(
        r"(https?://[^\s]+)\s+(/[^\s]+)",
        r"\1\2",
        text,
        flags=re.IGNORECASE
    )

    # =====================================================
    # 6. REMOVE SPACES AFTER SCHEME AGAIN
    #
    # This catches cases created by previous replacements.
    # =====================================================

    text = re.sub(
        r"(https?://)\s+",
        r"\1",
        text,
        flags=re.IGNORECASE
    )

    # =====================================================
    # 7. CLEAN EXCESS SPACES
    # =====================================================

    text = re.sub(
        r"[ \t]+",
        " ",
        text
    )

    return text.strip()


# =========================================================
# MAIN OCR FUNCTION
# =========================================================

def extract_text(image_source):
    """
    Extract text from an image using EasyOCR.

    image_source can be:

        - image file path
        - Streamlit UploadedFile
    """

    # =====================================================
    # GET CACHED OCR READER
    # =====================================================

    reader = _get_ocr_reader()

    temp_path = None

    try:

        # =================================================
        # CASE 1: FILE PATH
        # =================================================

        if isinstance(
            image_source,
            str
        ):

            image_path = image_source

            if not os.path.exists(
                image_path
            ):

                raise FileNotFoundError(
                    f"Image file not found: {image_path}"
                )

        # =================================================
        # CASE 2: STREAMLIT UPLOADED FILE
        # =================================================

        else:

            suffix = ".png"

            if hasattr(
                image_source,
                "name"
            ):

                extension = os.path.splitext(
                    image_source.name
                )[1]

                if extension:

                    suffix = extension

            with tempfile.NamedTemporaryFile(
                delete=False,
                suffix=suffix
            ) as temp_file:

                temp_file.write(
                    image_source.getbuffer()
                )

                temp_path = temp_file.name

            image_path = temp_path

        # =================================================
        # RUN OCR
        # =================================================

        results = reader.readtext(
            image_path,
            detail=1,
            paragraph=False
        )

        # =================================================
        # EXTRACT DETECTED TEXT
        # =================================================

        extracted_lines = []

        for result in results:

            if not isinstance(
                result,
                (list, tuple)
            ):

                continue

            if len(result) < 2:

                continue

            detected_text = result[1]

            if detected_text:

                extracted_lines.append(
                    str(detected_text)
                )

        # =================================================
        # COMBINE OCR TEXT
        # =================================================

        extracted_text = " ".join(
            extracted_lines
        )

        # =================================================
        # REPAIR OCR URL ERRORS
        # =================================================

        extracted_text = _repair_ocr_urls(
            extracted_text
        )

        return extracted_text.strip()

    finally:

        # =================================================
        # DELETE TEMPORARY FILE
        # =================================================

        if (
            temp_path
            and os.path.exists(
                temp_path
            )
        ):

            try:

                os.remove(
                    temp_path
                )

            except Exception:

                pass


# =========================================================
# COMPATIBILITY FUNCTION
# =========================================================

def extract_text_from_image(image_source):
    """
    Compatibility wrapper for app.py.

    app.py can continue using:

        extract_text_from_image(uploaded_file)
    """

    return extract_text(
        image_source
    )


# =========================================================
# OCR URL REPAIR TEST
# =========================================================

def _test_url_repair():

    test_cases = [

        (
            "URGENT! http://192 168 1 100/login "
            "Provide your OTP."
        ),

        (
            "URGENT! http://192.168 1 100/login "
            "Provide your OTP."
        ),

        (
            "URGENT! http://192 . 168 . 1 . 100/login "
            "Provide your OTP."
        ),

        (
            "URGENT! http:// 192.168.1.100/login "
            "Provide your OTP."
        ),

        (
            "Visit https://example . com/login"
        ),

        (
            "Visit https://example.com /login"
        ),

        (
            "[https://example.com/login]"
            "(https://example.com/login)"
        )
    ]

    print(
        "=========================================="
    )

    print(
        "       SCAMSHIELD.X OCR URL TEST"
    )

    print(
        "=========================================="
    )

    for test_text in test_cases:

        print(
            "\nINPUT:"
        )

        print(
            test_text
        )

        repaired = _repair_ocr_urls(
            test_text
        )

        print(
            "REPAIRED:"
        )

        print(
            repaired
        )


# =========================================================
# TEST
# =========================================================

if __name__ == "__main__":

    print(
        "=========================================="
    )

    print(
        "       SCAMSHIELD.X OCR ENGINE"
    )

    print(
        "=========================================="
    )

    print(
        "\nOCR engine loaded successfully."
    )

    print(
        "EasyOCR reader will be cached after "
        "the first analysis."
    )

    print(
        "\nUse:"
    )

    print(
        "extract_text(image_path)"
    )

    print(
        "or:"
    )

    print(
        "extract_text_from_image(uploaded_file)"
    )

    # Run URL repair tests.
    _test_url_repair()
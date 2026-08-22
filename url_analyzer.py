import re
from urllib.parse import urlparse


# =========================================================
# SCAMSHIELD.X - URL ANALYZER
# =========================================================


# =========================================================
# CLEAN URL
# =========================================================

def clean_ocr_url(url):
    """
    Clean a URL extracted from normal text, Markdown,
    or OCR.
    """

    if not url:
        return ""

    url = str(url).strip()

    # -----------------------------------------------------
    # Markdown URL
    # Example:
    # [https://example.com/login](https://example.com/login)
    # -----------------------------------------------------

    markdown_match = re.search(
        r"\]\(\s*(https?://[^)\s]+)\s*\)",
        url,
        flags=re.IGNORECASE
    )

    if markdown_match:
        url = markdown_match.group(1)

    # -----------------------------------------------------
    # Remove Markdown brackets
    # -----------------------------------------------------

    url = url.replace("[", "")
    url = url.replace("]", "")

    # -----------------------------------------------------
    # Remove common punctuation
    # -----------------------------------------------------

    url = url.strip(
        ".,!?;:'\"()<>"
    )

    # -----------------------------------------------------
    # Fix spaces around protocol
    # -----------------------------------------------------

    url = re.sub(
        r"^(https?)\s*:\s*/\s*/\s*",
        r"\1://",
        url,
        flags=re.IGNORECASE
    )

    # -----------------------------------------------------
    # Remove whitespace
    # -----------------------------------------------------

    url = re.sub(
        r"\s+",
        "",
        url
    )

    return url


# =========================================================
# EXTRACT URLS
# =========================================================

def extract_urls(message):
    """
    Extract URLs from:

    1. Normal HTTP/HTTPS URLs
    2. Markdown URLs
    3. OCR-corrupted IP URLs

    Examples:

        https://example.com/login

        [https://example.com/login](https://example.com/login)

        http://192.168.1.100/login

        http://192.168 1.100/login

        http://192 168 1 100/login
    """

    if not message:
        return []

    text = str(message)

    found_urls = []

    # =====================================================
    # 1. MARKDOWN URLs
    # =====================================================

    markdown_pattern = (
        r"\[[^\]]*\]"
        r"\(\s*"
        r"(https?://[^)\s]+)"
        r"\s*\)"
    )

    markdown_urls = re.findall(
        markdown_pattern,
        text,
        flags=re.IGNORECASE
    )

    found_urls.extend(
        markdown_urls
    )

    # =====================================================
    # 2. OCR-CORRUPTED IP URLs
    # =====================================================
    #
    # This is intentionally processed BEFORE normal URLs.
    #
    # Handles:
    #
    # http://192.168 1.100/login
    # http://192 168 1 100/login
    # http://192.168.1.100/login
    #
    # =====================================================

    ocr_ip_pattern = (
        r"(https?://)"
        r"\s*"
        r"("
        r"\d{1,3}"
        r"(?:"
        r"\s*[\.\s]\s*"
        r"\d{1,3}"
        r"){3}"
        r")"
        r"\s*"
        r"("
        r"/[A-Za-z0-9._~:/?#@!$&'*+,;=%-]*"
        r")?"
    )

    for match in re.finditer(
        ocr_ip_pattern,
        text,
        flags=re.IGNORECASE
    ):

        scheme = match.group(1)

        numbers_text = match.group(2)

        path = match.group(3) or ""

        numbers = re.findall(
            r"\d{1,3}",
            numbers_text
        )

        if len(numbers) != 4:
            continue

        # -----------------------------------------------
        # Validate IP octets
        # -----------------------------------------------

        valid_ip = all(
            0 <= int(number) <= 255
            for number in numbers
        )

        if not valid_ip:
            continue

        ip_address = ".".join(
            numbers
        )

        path = re.sub(
            r"\s+",
            "",
            path
        )

        reconstructed_url = (
            scheme
            + ip_address
            + path
        )

        found_urls.append(
            reconstructed_url
        )

    # =====================================================
    # 3. NORMAL HTTP / HTTPS URLs
    # =====================================================

    normal_pattern = (
        r"https?://"
        r"[^\s<>\[\]()]+"
    )

    normal_urls = re.findall(
        normal_pattern,
        text,
        flags=re.IGNORECASE
    )

    found_urls.extend(
        normal_urls
    )

    # =====================================================
    # 4. CLEAN URLs
    # =====================================================

    cleaned_urls = []

    for url in found_urls:

        url = clean_ocr_url(
            url
        )

        if not url:
            continue

        if url not in cleaned_urls:

            cleaned_urls.append(
                url
            )

    # =====================================================
    # 5. REMOVE INVALID PARTIAL OCR URLs
    # =====================================================
    #
    # Example:
    #
    # OCR text:
    #
    # http://192 168 1 100/login
    #
    # Normal URL detection may incorrectly find:
    #
    # http://192
    #
    # while OCR reconstruction correctly finds:
    #
    # http://192.168.1.100/login
    #
    # We remove incomplete numeric hosts such as
    # http://192.
    #
    # =====================================================

    valid_urls = []

    for url in cleaned_urls:

        try:

            check_url = url

            if not check_url.lower().startswith(
                ("http://", "https://")
            ):

                check_url = (
                    "http://"
                    + check_url
                )

            parsed = urlparse(
                check_url
            )

            domain = (
                parsed.netloc
                .lower()
                .strip("[]")
            )

        except Exception:

            continue

        # -------------------------------------------------
        # Remove incomplete numeric URL fragments
        #
        # http://192
        # http://192.168
        # http://192.168.1
        #
        # Keep only complete IPv4 addresses.
        # -------------------------------------------------

        if re.fullmatch(
            r"\d+(?:\.\d+){0,2}",
            domain
        ):

            if not re.fullmatch(
                r"\d{1,3}(?:\.\d{1,3}){3}",
                domain
            ):

                continue

        valid_urls.append(
            url
        )

    # =====================================================
    # 6. REMOVE PARTIAL DUPLICATES
    # =====================================================
    #
    # Keep the longest URL if one URL is a shorter
    # fragment of another detected URL.
    #
    # =====================================================

    valid_urls.sort(
        key=len,
        reverse=True
    )

    final_urls = []

    for url in valid_urls:

        is_partial = False

        for existing_url in final_urls:

            if (
                existing_url.startswith(url)
                and existing_url != url
            ):

                is_partial = True

                break

        if not is_partial:

            final_urls.append(
                url
            )

    # =====================================================
    # 7. RETURN FINAL URLs
    # =====================================================

    return final_urls


# =========================================================
# ANALYZE ONE URL
# =========================================================

def analyze_url(url):
    """
    Analyze one URL using heuristic indicators.
    """

    score = 0

    indicators = []

    # =====================================================
    # CLEAN URL
    # =====================================================

    url = clean_ocr_url(
        url
    )

    if not url:

        return {
            "url": "",
            "score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [
                "Empty URL"
            ]
        }

    # =====================================================
    # ADD SCHEME IF MISSING
    # =====================================================

    check_url = url

    if not check_url.lower().startswith(
        ("http://", "https://")
    ):

        check_url = (
            "http://"
            + check_url
        )

    # =====================================================
    # PARSE URL
    # =====================================================

    try:

        parsed = urlparse(
            check_url
        )

        domain = (
            parsed.netloc
            .lower()
            .strip("[]")
        )

        path = (
            parsed.path
            .lower()
        )

    except Exception:

        return {
            "url": url,
            "score": 50,
            "risk_level": "UNKNOWN",
            "indicators": [
                "Invalid URL format"
            ]
        }

    # =====================================================
    # 1. HTTP INSTEAD OF HTTPS
    # =====================================================

    if check_url.lower().startswith(
        "http://"
    ):

        score += 15

        indicators.append(
            "No HTTPS encryption"
        )

    # =====================================================
    # 2. IP ADDRESS INSTEAD OF DOMAIN
    # =====================================================

    ip_pattern = (
        r"^\d{1,3}"
        r"(?:\.\d{1,3}){3}$"
    )

    if re.fullmatch(
        ip_pattern,
        domain
    ):

        score += 25

        indicators.append(
            "Uses IP address instead of domain"
        )

    # =====================================================
    # 3. SUSPICIOUS KEYWORDS
    # =====================================================

    suspicious_keywords = [
        "verify",
        "verification",
        "login",
        "signin",
        "sign-in",
        "secure",
        "account",
        "update",
        "confirm",
        "password",
        "otp",
        "bank",
        "wallet",
        "payment",
        "refund"
    ]

    found_keywords = []

    for keyword in suspicious_keywords:

        if (
            keyword in domain
            or keyword in path
        ):

            found_keywords.append(
                keyword
            )

    if found_keywords:

        keyword_score = min(
            len(found_keywords) * 10,
            30
        )

        score += keyword_score

        indicators.append(
            "Credential/account-related keywords: "
            + ", ".join(found_keywords)
        )

    # =====================================================
    # 4. URL SHORTENER
    # =====================================================

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "is.gd",
        "cutt.ly",
        "shorturl.at"
    ]

    if any(
        domain == shortener
        or domain.endswith(
            "." + shortener
        )
        for shortener in shorteners
    ):

        score += 20

        indicators.append(
            "URL shortener detected"
        )

    # =====================================================
    # 5. COMPLEX SUBDOMAIN
    # =====================================================

    domain_parts = domain.split(".")

    if (
        len(domain_parts) >= 4
        and not re.fullmatch(
            ip_pattern,
            domain
        )
    ):

        score += 15

        indicators.append(
            "Unusually complex subdomain structure"
        )

    # =====================================================
    # 6. SUSPICIOUS @ CHARACTER
    # =====================================================

    if "@" in check_url:

        score += 25

        indicators.append(
            "Suspicious @ character in URL"
        )

    # =====================================================
    # 7. VERY LONG URL
    # =====================================================

    if len(check_url) > 120:

        score += 10

        indicators.append(
            "Unusually long URL"
        )

    # =====================================================
    # LIMIT SCORE
    # =====================================================

    score = min(
        score,
        100
    )

    # =====================================================
    # RISK LEVEL
    # =====================================================

    if score >= 70:

        risk_level = "HIGH"

    elif score >= 40:

        risk_level = "MEDIUM"

    elif score > 0:

        risk_level = "LOW"

    else:

        risk_level = "SAFE"

    # =====================================================
    # RETURN RESULT
    # =====================================================

    return {
        "url": url,
        "score": score,
        "risk_level": risk_level,
        "indicators": indicators
    }


# =========================================================
# ANALYZE ALL URLs IN MESSAGE
# =========================================================

def analyze_message_urls(message):
    """
    Extract and analyze every URL in a message.
    """

    urls = extract_urls(
        message
    )

    results = []

    for url in urls:

        result = analyze_url(
            url
        )

        results.append(
            result
        )

    return results


# =========================================================
# TEST
# =========================================================

if __name__ == "__main__":

    test_messages = [

        """
        Please login at
        [https://example.com/login](https://example.com/login)
        """,

        """
        URGENT!
        http://192.168.1.100/login
        Provide your OTP.
        """,

        """
        URGENT!
        http://192.168 1.100/login
        Provide your OTP.
        """,

        """
        URGENT!
        http://192 168 1 100/login
        Provide your OTP.
        """
    ]

    for test_message in test_messages:

        print(
            "\n=========================================="
        )

        print(
            "       SCAMSHIELD.X URL ANALYSIS"
        )

        print(
            "=========================================="
        )

        print(
            "\nInput:"
        )

        print(
            test_message.strip()
        )

        results = analyze_message_urls(
            test_message
        )

        if not results:

            print(
                "\nNo URLs detected."
            )

        for result in results:

            print(
                f"\nURL: {result['url']}"
            )

            print(
                f"URL Risk Score: "
                f"{result['score']}/100"
            )

            print(
                f"Risk Level: "
                f"{result['risk_level']}"
            )

            print(
                "\nIndicators:"
            )

            if result["indicators"]:

                for indicator in result["indicators"]:

                    print(
                        f"- {indicator}"
                    )

            else:

                print(
                    "- No suspicious indicators detected"
                )
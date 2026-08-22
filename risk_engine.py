import re


# ==========================================
# SCAMSHIELD X - RED FLAG ENGINE
# ==========================================

RED_FLAG_PATTERNS = {

    "urgency": {
        "patterns": [
            r"\burgent\b",
            r"\bimmediately\b",
            r"\bact now\b",
            r"\bverify now\b",
            r"\btoday\b",
            r"\bwithin \d+ (minutes?|hours?)\b",
            r"\blast chance\b"
        ],
        "score": 15
    },

    "threat": {
        "patterns": [
            r"\baccount will be blocked\b",
            r"\baccount will be suspended\b",
            r"\baccount will be closed\b",
            r"\blegal action\b",
            r"\bpolice\b",
            r"\barrest\b",
            r"\bpenalty\b"
        ],
        "score": 20
    },

    "credential_request": {
        "patterns": [
            r"\botp\b",
            r"\bone time password\b",
            r"\bpassword\b",
            r"\bpin\b",
            r"\bcvv\b",
            r"\bcard details\b",
            r"\blogin details\b"
        ],
        "score": 25
    },

    "payment_request": {
        "patterns": [
            r"\bpay\b",
            r"\bpayment\b",
            r"\bprocessing fee\b",
            r"\bregistration fee\b",
            r"\btransfer money\b",
            r"\bsend money\b",
            r"\bpay ₹?\d+"
        ],
        "score": 20
    },

    "reward_claim": {
        "patterns": [
            r"\byou have won\b",
            r"\bcongratulations\b",
            r"\bprize\b",
            r"\blottery\b",
            r"\breward\b",
            r"\bcash prize\b"
        ],
        "score": 15
    },

    "suspicious_link": {
        "patterns": [
            r"https?://",
            r"\bclick here\b",
            r"\bclick this link\b",
            r"\bverify.*link\b"
        ],
        "score": 15
    },

    "personal_information": {
        "patterns": [
            r"\bdate of birth\b",
            r"\bpan\b",
            r"\baadhaar\b",
            r"\bsocial security\b",
            r"\bbank account number\b",
            r"\bpersonal information\b"
        ],
        "score": 15
    }
}


def analyze_red_flags(text):

    text = text.lower()

    detected = []
    total_score = 0

    for flag_name, rule in RED_FLAG_PATTERNS.items():

        matched = False

        for pattern in rule["patterns"]:

            if re.search(pattern, text):

                matched = True
                break

        if matched:

            detected.append({
                "type": flag_name,
                "score": rule["score"]
            })

            total_score += rule["score"]

    # Maximum red-flag contribution
    total_score = min(total_score, 100)

    return total_score, detected


def get_risk_level(score):

    if score < 30:
        return "LOW"

    elif score < 60:
        return "SUSPICIOUS"

    elif score < 80:
        return "HIGH"

    else:
        return "CRITICAL"


if __name__ == "__main__":

    test_message = """
    URGENT: Your bank account will be blocked today.
    Verify your account immediately by clicking this link
    and provide your OTP.
    """

    score, flags = analyze_red_flags(test_message)

    level = get_risk_level(score)

    print("\n==============================")
    print("SCAMSHIELD X RISK ENGINE")
    print("==============================")

    print(f"\nRisk Score: {score}/100")
    print(f"Risk Level: {level}")

    print("\nDetected Indicators:")

    for flag in flags:
        print(
            f"- {flag['type']} (+{flag['score']})"
        )
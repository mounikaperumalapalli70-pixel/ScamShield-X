import joblib

from risk_engine import analyze_red_flags, get_risk_level
from url_analyzer import analyze_message_urls


# ==========================================
# SCAMSHIELD.X - HYBRID ENGINE
# ==========================================

MODEL_PATH = "models/scam_model_real.pkl"


# ==========================================
# LOAD TRAINED ML MODEL
# ==========================================

model = joblib.load(MODEL_PATH)


# ==========================================
# ANALYZE MESSAGE
# ==========================================

def analyze_message(message):

    # --------------------------------------
    # 1. ML ANALYSIS
    # --------------------------------------

    prediction = model.predict([message])[0]

    probabilities = model.predict_proba([message])[0]

    classes = model.classes_

    probability_map = dict(
        zip(classes, probabilities)
    )

    scam_probability = probability_map.get(
        "scam",
        0
    )

    ml_score = scam_probability * 100

    # --------------------------------------
    # 2. RED-FLAG ANALYSIS
    # --------------------------------------

    red_flag_score, detected_flags = analyze_red_flags(
        message
    )

    # --------------------------------------
    # 3. URL ANALYSIS
    # --------------------------------------

    url_results = analyze_message_urls(
        message
    )

    # Calculate overall URL risk

    if url_results:

        url_scores = [
            result["score"]
            for result in url_results
        ]

        url_risk_score = max(url_scores)

    else:

        url_risk_score = 0

    # --------------------------------------
    # 4. HYBRID RISK SCORE
    # --------------------------------------
    #
    # ML = 50%
    # Behavioral Red Flags = 30%
    # URL Intelligence = 20%
    #

    hybrid_score = (
        (ml_score * 0.50)
        +
        (red_flag_score * 0.30)
        +
        (url_risk_score * 0.20)
    )

    hybrid_score = min(
        round(hybrid_score),
        100
    )

    # --------------------------------------
    # 5. RISK LEVEL
    # --------------------------------------

    risk_level = get_risk_level(
        hybrid_score
    )

    # --------------------------------------
    # 6. RETURN RESULT
    # --------------------------------------

    return {

        "prediction": prediction,

        "ml_score": round(
            ml_score,
            2
        ),

        "red_flag_score": red_flag_score,

        "url_risk_score": url_risk_score,

        "url_results": url_results,

        "hybrid_score": hybrid_score,

        "risk_level": risk_level,

        "detected_flags": detected_flags
    }


# ==========================================
# TEST
# ==========================================

if __name__ == "__main__":

    test_message = """
    URGENT: Your bank account will be blocked today.
    Verify your account immediately by clicking this link
    http://192.168.1.100/login
    and provide your OTP.
    """

    result = analyze_message(
        test_message
    )

    print("\n==========================================")
    print("       SCAMSHIELD.X HYBRID ANALYSIS")
    print("==========================================")

    print(
        f"\nML Scam Score: "
        f"{result['ml_score']:.2f}/100"
    )

    print(
        f"Red Flag Score: "
        f"{result['red_flag_score']}/100"
    )

    print(
        f"URL Risk Score: "
        f"{result['url_risk_score']}/100"
    )

    print(
        f"\n🔥 HYBRID RISK SCORE: "
        f"{result['hybrid_score']}/100"
    )

    print(
        f"Risk Level: "
        f"{result['risk_level']}"
    )

    print("\nDetected Indicators:")

    for flag in result["detected_flags"]:

        print(
            f"- {flag['type']} "
            f"(+{flag['score']})"
        )

    # --------------------------------------
    # URL DETAILS
    # --------------------------------------

    if result["url_results"]:

        print("\nURL Intelligence:")

        for url_result in result["url_results"]:

            print(
                f"\nURL: "
                f"{url_result['url']}"
            )

            print(
                f"URL Score: "
                f"{url_result['score']}/100"
            )

            print(
                f"URL Risk: "
                f"{url_result['risk_level']}"
            )

            for indicator in url_result["indicators"]:

                print(
                    f"- {indicator}"
                )
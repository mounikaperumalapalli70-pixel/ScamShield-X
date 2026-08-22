import re
import html
from pathlib import Path

import streamlit as st

from hybrid_engine import analyze_message
from ocr_engine import extract_text_from_image
from url_analyzer import analyze_message_urls, analyze_url


# =========================================================
# PAGE CONFIG
# =========================================================

st.set_page_config(
    page_title="ScamShield X",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# =========================================================
# LOAD CSS
# =========================================================

def load_css():

    css_path = (
        Path(__file__).parent
        / "ui"
        / "style.css"
    )

    if not css_path.exists():

        st.error(
            "Could not find ui/style.css"
        )

        return

    css = css_path.read_text(
        encoding="utf-8"
    )

    st.html(
        f"<style>{css}</style>"
    )


load_css()


# =========================================================
# HELPERS
# =========================================================

def safe(value):

    return html.escape(
        str(value)
    )


def render_html(content):

    st.html(content)


def normalize_score(value):

    try:

        return max(
            0.0,
            min(
                100.0,
                float(value)
            )
        )

    except Exception:

        return 0.0


def risk_color(level):

    level = str(
        level
    ).upper()

    if level == "CRITICAL":

        return "#ff5265"

    if level == "HIGH":

        return "#ff8b5c"

    if level in [
        "MEDIUM",
        "SUSPICIOUS"
    ]:

        return "#ffd166"

    return "#55e6c1"


def format_flag_name(name):

    return (
        str(name)
        .replace(
            "_",
            " "
        )
        .title()
    )


# =========================================================
# OCR URL NORMALIZATION
# =========================================================

def normalize_ocr_url_text(text):
    """
    Normalize common OCR mistakes ONLY for URL analysis.

    IMPORTANT:
    The original OCR text is NOT modified before
    machine-learning / behavioral analysis.

    Example:

        http://192 168 1 100/login

    becomes for URL analysis:

        http://192.168.1.100/login
    """

    if not text:

        return text

    normalized = str(text)

    # -----------------------------------------------------
    # Remove markdown URL formatting
    # -----------------------------------------------------

    normalized = re.sub(
        r"\[([^\]]+)\]\((https?://[^)]+)\)",
        r"\2",
        normalized,
        flags=re.IGNORECASE
    )

    # -----------------------------------------------------
    # Repair:
    #
    # http://192 168 1 100/login
    # -----------------------------------------------------

    normalized = re.sub(
        r"""
        (https?://)
        \s*
        (\d{1,3})
        \s*[\.\s]
        (\d{1,3})
        \s*[\.\s]
        (\d{1,3})
        \s*[\.\s]
        (\d{1,3})
        ([^\s<>'"]*)
        """,
        lambda match:
        (
            match.group(1)
            + match.group(2)
            + "."
            + match.group(3)
            + "."
            + match.group(4)
            + "."
            + match.group(5)
            + match.group(6)
        ),
        normalized,
        flags=re.IGNORECASE |
        re.VERBOSE
    )

    # -----------------------------------------------------
    # Repair spaces immediately after http://
    # -----------------------------------------------------

    normalized = re.sub(
        r"(https?://)\s+",
        r"\1",
        normalized,
        flags=re.IGNORECASE
    )

    # -----------------------------------------------------
    # Repair:
    #
    # http://192.168.1.100 /login
    # -----------------------------------------------------

    normalized = re.sub(
        r"(https?://[^\s]+)\s+(/[^\s]+)",
        r"\1\2",
        normalized,
        flags=re.IGNORECASE
    )

    return normalized


# =========================================================
# FALLBACK URL EXTRACTION
# =========================================================

def fallback_extract_urls(text):
    """
    Backup URL extraction.

    This is used only if url_analyzer.py
    does not return anything.
    """

    if not text:

        return []

    urls = []

    # -----------------------------------------------------
    # Standard URLs
    # -----------------------------------------------------

    standard_pattern = (
        r"https?://[^\s<>'\"]+"
        r"|www\.[^\s<>'\"]+"
    )

    found = re.findall(
        standard_pattern,
        text,
        flags=re.IGNORECASE
    )

    for url in found:

        url = url.strip(
            ".,;:!?)]}>\"'"
        )

        if url:

            urls.append(
                url
            )

    # -----------------------------------------------------
    # OCR spaced IPv4 URL
    #
    # http://192 168 1 100/login
    # -----------------------------------------------------

    spaced_ip_pattern = re.compile(
        r"""
        https?://
        \s*
        \d{1,3}
        \s*[\.\s]
        \d{1,3}
        \s*[\.\s]
        \d{1,3}
        \s*[\.\s]
        \d{1,3}
        [^\s<>'"]*
        """,
        flags=re.IGNORECASE |
        re.VERBOSE
    )

    spaced_found = re.findall(
        spaced_ip_pattern,
        text
    )

    for url in spaced_found:

        url = re.sub(
            r"\s+",
            " ",
            url
        )

        repaired = normalize_ocr_url_text(
            url
        )

        repaired = repaired.strip(
            ".,;:!?)]}>\"'"
        )

        if repaired:

            urls.append(
                repaired
            )

    # -----------------------------------------------------
    # Remove duplicates
    # -----------------------------------------------------

    unique = []

    for url in urls:

        if url not in unique:

            unique.append(
                url
            )

    return unique


# =========================================================
# URL ANALYSIS
# =========================================================

def perform_url_analysis(text):
    """
    Analyze URLs found inside message/OCR text.

    IMPORTANT:

    The original text is preserved for ML analysis.

    URL normalization happens only inside this function
    for URL intelligence.
    """

    if not text:

        return [], 0.0

    # -----------------------------------------------------
    # Normalize OCR URL formatting
    # -----------------------------------------------------

    analysis_text = normalize_ocr_url_text(
        text
    )

    results = []

    # -----------------------------------------------------
    # METHOD 1:
    # Existing url_analyzer.py
    # -----------------------------------------------------

    try:

        results = analyze_message_urls(
            analysis_text
        )

    except Exception as error:

        results = []

    if not isinstance(
        results,
        list
    ):

        results = []

    # -----------------------------------------------------
    # METHOD 2:
    # Fallback extraction
    # -----------------------------------------------------

    if not results:

        fallback_urls = fallback_extract_urls(
            analysis_text
        )

        for url in fallback_urls:

            try:

                analyzed = analyze_url(
                    url
                )

                if isinstance(
                    analyzed,
                    dict
                ):

                    results.append(
                        analyzed
                    )

            except Exception:

                pass

    # -----------------------------------------------------
    # Calculate maximum URL risk
    # -----------------------------------------------------

    url_score = 0.0

    for item in results:

        if not isinstance(
            item,
            dict
        ):

            continue

        score = normalize_score(
            item.get(
                "score",
                0
            )
        )

        if score > url_score:

            url_score = score

    return (
        results,
        url_score
    )


# =========================================================
# SHIELD AI EXPLANATION
# =========================================================

def generate_ai_explanation(
    result,
    url_results=None,
    url_score=0
):

    if not isinstance(
        result,
        dict
    ):

        result = {}

    score = normalize_score(
        result.get(
            "hybrid_score",
            result.get(
                "overall_score",
                0
            )
        )
    )

    risk = result.get(
        "risk_level",
        "UNKNOWN"
    )

    category = result.get(
        "scam_category",
        "SUSPICIOUS COMMUNICATION"
    )

    flags = result.get(
        "detected_flags",
        []
    )

    signals = []

    for flag in flags:

        if isinstance(
            flag,
            dict
        ):

            name = format_flag_name(
                flag.get(
                    "type",
                    ""
                )
            )

            if name:

                signals.append(
                    name
                )

    if url_results:

        signals.append(
            f"URL Intelligence "
            f"({round(url_score)}/100)"
        )

    if signals:

        signal_text = ", ".join(
            signals
        )

    else:

        signal_text = (
            "no major behavioral indicators"
        )

    if score >= 80:

        advice = (
            "Do not click suspicious links, "
            "send money, or share credentials. "
            "Verify the request independently."
        )

    elif score >= 60:

        advice = (
            "Treat this interaction as high risk "
            "and verify the sender before responding."
        )

    elif score >= 30:

        advice = (
            "Remain cautious and verify the "
            "communication before taking action."
        )

    else:

        advice = (
            "No major scam pattern was detected, "
            "but unexpected requests should still "
            "be independently verified."
        )

    return (
        f"ScamShield X classified this interaction "
        f"as {risk} risk with a hybrid score of "
        f"{round(score)}/100. "
        f"The detected pattern is "
        f"{str(category).lower()}. "
        f"Detected signals include "
        f"{signal_text}. "
        f"{advice}"
    )


# =========================================================
# DISPLAY URL INTELLIGENCE
# =========================================================

def show_url_analysis(
    url_results,
    url_score
):

    render_html(
        """
        <div class="glass-card">

            <div class="card-title">
                🔗 URL Intelligence
            </div>

            <div class="card-description">
                Structural signals detected in URLs
                associated with the interaction.
            </div>

        </div>
        """
    )

    if not url_results:

        render_html(
            """
            <div class="glass-card">

                <div style="
                    color:#69b7ff;
                    font-size:15px;
                    font-weight:600;
                ">
                    🔗 No URL was detected in this analysis.
                </div>

            </div>
            """
        )

        return

    for item in url_results:

        if not isinstance(
            item,
            dict
        ):

            continue

        url = safe(
            item.get(
                "url",
                ""
            )
        )

        score = normalize_score(
            item.get(
                "score",
                0
            )
        )

        level = safe(
            item.get(
                "risk_level",
                "UNKNOWN"
            )
        )

        indicators = item.get(
            "indicators",
            []
        )

        url_color = risk_color(
            level
        )

        render_html(
            f"""
            <div class="glass-card">

                <div style="
                    font-size:18px;
                    font-weight:600;
                    word-break:break-all;
                ">
                    🔗 {url}
                </div>

                <div style="
                    margin-top:18px;
                    color:#8fa1b8;
                    font-size:12px;
                    letter-spacing:1px;
                ">
                    URL RISK SCORE
                </div>

                <div style="
                    font-size:38px;
                    font-weight:700;
                    margin-top:5px;
                    color:{url_color};
                ">
                    {round(score)}/100
                </div>

                <div style="
                    color:{url_color};
                    font-weight:700;
                    margin-top:5px;
                ">
                    {level}
                </div>

            </div>
            """
        )

        if indicators:

            for indicator in indicators:

                render_html(
                    f"""
                    <div class="indicator-row">

                        <div class="indicator-left">

                            <span class="indicator-icon">
                                ⚠
                            </span>

                            <span>
                                {safe(indicator)}
                            </span>

                        </div>

                    </div>
                    """
                )

        else:

            st.success(
                "✓ No suspicious URL indicators."
            )


# =========================================================
# DISPLAY COMPLETE RESULT
# =========================================================

def display_result(
    result,
    url_results=None,
    url_score=0
):

    if not isinstance(
        result,
        dict
    ):

        result = {}

    if url_results is None:

        url_results = result.get(
            "url_results",
            []
        )

    url_score = normalize_score(
        url_score
    )

    # -----------------------------------------------------
    # RISK LEVEL
    # -----------------------------------------------------

    risk_level = str(
        result.get(
            "risk_level",
            "UNKNOWN"
        )
    ).upper()

    # -----------------------------------------------------
    # CATEGORY
    # -----------------------------------------------------

    scam_category = result.get(
        "scam_category",
        "SUSPICIOUS COMMUNICATION"
    )

    # -----------------------------------------------------
    # ML
    # -----------------------------------------------------

    ml_score = normalize_score(
        result.get(
            "ml_score",
            result.get(
                "scam_score",
                result.get(
                    "ml_risk_score",
                    0
                )
            )
        )
    )

    # -----------------------------------------------------
    # BEHAVIOR
    # -----------------------------------------------------

    behavior_score = normalize_score(
        result.get(
            "red_flag_score",
            result.get(
                "behavioral_risk_score",
                result.get(
                    "behavior_score",
                    0
                )
            )
        )
    )

    # -----------------------------------------------------
    # OVERALL
    # -----------------------------------------------------

    overall_score = normalize_score(
        result.get(
            "hybrid_score",
            result.get(
                "overall_score",
                result.get(
                    "threat_score",
                    0
                )
            )
        )
    )

    # -----------------------------------------------------
    # If hybrid engine does not provide overall score
    # -----------------------------------------------------

    if overall_score == 0:

        overall_score = (
            ml_score * 0.50
            +
            behavior_score * 0.30
            +
            url_score * 0.20
        )

    # -----------------------------------------------------
    # FLAGS
    # -----------------------------------------------------

    detected_flags = result.get(
        "detected_flags",
        []
    )

    # -----------------------------------------------------
    # SCAM DNA
    # -----------------------------------------------------

    scam_dna = result.get(
        "scam_dna",
        {}
    )

    # -----------------------------------------------------
    # ATTACK STEPS
    # -----------------------------------------------------

    attack_steps = result.get(
        "attack_steps",
        []
    )

    # -----------------------------------------------------
    # COLOR
    # -----------------------------------------------------

    color = risk_color(
        risk_level
    )

    # =====================================================
    # THREAT ASSESSMENT
    # =====================================================

    render_html(
        f"""
        <div class="risk-card">

            <div style="
                color:#9ca6b8;
                font-size:13px;
                letter-spacing:2px;
                font-weight:600;
            ">
                THREAT ASSESSMENT
            </div>

            <div class="risk-score"
                 style="color:{color};">
                {round(overall_score)}
            </div>

            <div class="risk-label"
                 style="color:{color};">
                {safe(risk_level)} RISK
            </div>

            <div style="
                margin-top:20px;
                color:#d6dce6;
                font-size:18px;
                font-weight:600;
            ">
                {safe(scam_category)}
            </div>

        </div>
        """
    )

    # =====================================================
    # WHY THIS RISK
    # =====================================================

    render_html(
        f"""
        <div class="glass-card">

            <div class="card-title">
                🎯 Why is this {safe(risk_level.lower())} risk?
            </div>

            <div class="card-description">
                ScamShield X identified the following
                signals that contributed to the overall
                threat score.
            </div>

        </div>
        """
    )

    # =====================================================
    # CONTRIBUTION CARDS
    # =====================================================

    render_html(
        f"""
        <div class="reason-card">

            <div class="reason-header">

                <div class="reason-title">
                    🤖 Machine Learning Detection
                </div>

                <div class="reason-score">
                    {round(ml_score)}/100
                </div>

            </div>

            <div class="reason-track">

                <div class="reason-fill ml-reason-fill"
                     style="width:{ml_score}%;">

                </div>

            </div>

            <div class="reason-text">
                The machine-learning model estimates a
                {round(ml_score)}% scam probability based
                on learned scam and legitimate message
                patterns.
            </div>

        </div>
        """
    )

    render_html(
        f"""
        <div class="reason-card">

            <div class="reason-header">

                <div class="reason-title">
                    🚩 Behavioral Risk
                </div>

                <div class="reason-score">
                    {round(behavior_score)}/100
                </div>

            </div>

            <div class="reason-track">

                <div class="reason-fill behavior-reason-fill"
                     style="width:{behavior_score}%;">

                </div>

            </div>

            <div class="reason-text">
                Behavioral analysis detected
                {len(detected_flags)}
                suspicious indicator(s) in the
                interaction.
            </div>

        </div>
        """
    )

    render_html(
        f"""
        <div class="reason-card">

            <div class="reason-header">

                <div class="reason-title">
                    🔗 URL Intelligence
                </div>

                <div class="reason-score">
                    {round(url_score)}/100
                </div>

            </div>

            <div class="reason-track">

                <div class="reason-fill url-reason-fill"
                     style="width:{url_score}%;">

                </div>

            </div>

            <div class="reason-text">
                URL analysis contributed a risk score
                of {round(url_score)}/100 based on
                structural characteristics detected
                in the URL.
            </div>

        </div>
        """
    )

    # =====================================================
    # DETECTED INDICATORS
    # =====================================================

    render_html(
        """
        <div class="glass-card">

            <div class="card-title">
                🚩 Detected Attack Signals
            </div>

            <div class="card-description">
                Behavioral signals contributing to
                the current assessment.
            </div>

        </div>
        """
    )

    if detected_flags:

        for flag in detected_flags:

            if not isinstance(
                flag,
                dict
            ):

                continue

            flag_name = format_flag_name(
                flag.get(
                    "type",
                    "Unknown"
                )
            )

            flag_score = flag.get(
                "score",
                0
            )

            render_html(
                f"""
                <div class="indicator-row">

                    <div class="indicator-left">

                        <span class="indicator-icon">
                            ⚠
                        </span>

                        <span>
                            {safe(flag_name)}
                        </span>

                    </div>

                    <div class="indicator-score">
                        +{safe(flag_score)}
                    </div>

                </div>
                """
            )

    else:

        render_html(
            """
            <div class="glass-card">

                <div style="
                    color:#55e6c1;
                    font-weight:600;
                ">
                    ✓ No major behavioral red flags
                    detected.
                </div>

            </div>
            """
        )

    # =====================================================
    # SCAM DNA
    # =====================================================

    if isinstance(
        scam_dna,
        dict
    ) and scam_dna:

        render_html(
            """
            <div class="glass-card">

                <div class="card-title">
                    🧬 Scam DNA
                </div>

                <div class="card-description">
                    Behavioral fingerprint detected
                    in this interaction.
                </div>

            </div>
            """
        )

        for name, value in scam_dna.items():

            value = normalize_score(
                value
            )

            render_html(
                f"""
                <div class="dna-row">

                    <div class="dna-name">
                        {safe(name)}
                    </div>

                    <div class="dna-track">

                        <div class="dna-fill"
                             style="width:{value}%;">

                        </div>

                    </div>

                    <div class="dna-value">
                        {round(value)}%
                    </div>

                </div>
                """
            )

    # =====================================================
    # ATTACK TIMELINE
    # =====================================================

    if isinstance(
        attack_steps,
        list
    ) and attack_steps:

        render_html(
            """
            <div class="glass-card">

                <div class="card-title">
                    ⏳ Attack Timeline
                </div>

                <div class="card-description">
                    Reconstructed sequence of behavioral
                    tactics detected in the interaction.
                </div>

                <div class="timeline">
            """
        )

        for index, step in enumerate(
            attack_steps,
            start=1
        ):

            if not isinstance(
                step,
                dict
            ):

                continue

            title = safe(
                step.get(
                    "title",
                    "Unknown"
                )
            )

            description = safe(
                step.get(
                    "description",
                    ""
                )
            )

            severity = safe(
                step.get(
                    "severity",
                    "MEDIUM"
                )
            )

            render_html(
                f"""
                <div class="timeline-item">

                    <div class="timeline-dot">
                    </div>

                    <div class="timeline-title">
                        {index:02d} · {title}
                    </div>

                    <div style="
                        color:#ff8d99;
                        font-size:11px;
                        letter-spacing:1px;
                        margin-top:5px;
                        font-weight:600;
                    ">
                        {severity}
                    </div>

                    <div class="timeline-description">
                        {description}
                    </div>

                </div>
                """
            )

        render_html(
            """
                </div>

            </div>
            """
        )

    # =====================================================
    # THREAT INTELLIGENCE BREAKDOWN
    # =====================================================

    render_html(
        """
        <div class="glass-card">

            <div class="card-title">
                📊 Threat Intelligence Breakdown
            </div>

            <div class="card-description">
                Three independent signals contribute
                to the hybrid risk assessment.
            </div>

        </div>
        """
    )

    col1, col2, col3 = st.columns(
        3
    )

    with col1:

        st.metric(
            "🤖 ML SCAM SCORE",
            f"{ml_score:.2f}/100"
        )

    with col2:

        st.metric(
            "🚩 BEHAVIORAL RISK",
            f"{round(behavior_score)}/100"
        )

    with col3:

        st.metric(
            "🔗 URL RISK",
            f"{round(url_score)}/100"
        )

    # =====================================================
    # URL INTELLIGENCE
    # =====================================================

    show_url_analysis(
        url_results,
        url_score
    )

    # =====================================================
    # SAFETY RECOMMENDATION
    # =====================================================

    if (
        overall_score >= 70
        or url_score >= 70
        or behavior_score >= 70
    ):

        render_html(
            """
            <div class="pause-card">

                <div class="pause-title">
                    🛑 PAUSE BEFORE YOU PAY
                </div>

                <div class="pause-text">

                    <p>
                        ScamShield detected a high-risk
                        interaction. Do not let urgency
                        force your next decision.
                    </p>

                    <p>
                        ❌ Don't click suspicious links
                        <br>
                        ❌ Don't share OTPs or passwords
                        <br>
                        ❌ Don't transfer money
                        <br>
                        ❌ Don't provide banking credentials
                    </p>

                    <p>
                        <strong>
                            ✓ Verify independently
                        </strong>
                        <br>
                        Use the organization's official
                        website, official application,
                        or another trusted channel.
                    </p>

                </div>

            </div>
            """
        )

    elif overall_score >= 40:

        render_html(
            """
            <div class="pause-card">

                <div class="pause-title">
                    ⚠️ PAUSE & VERIFY
                </div>

                <div class="pause-text">

                    This interaction contains suspicious
                    signals. Verify the sender and request
                    independently before taking action.

                </div>

            </div>
            """
        )

    else:

        render_html(
            """
            <div class="glass-card">

                <div class="card-title">
                    🛡️ LOW THREAT
                </div>

                <div class="card-description">
                    No major scam indicators were detected.
                    Continue to remain cautious with
                    unexpected requests.
                </div>

            </div>
            """
        )

    # =====================================================
    # SHIELDAI
    # =====================================================

    explanation = generate_ai_explanation(
        result,
        url_results,
        url_score
    )

    render_html(
        f"""
        <div class="glass-card ai-card">

            <div class="ai-title">
                🤖 ShieldAI — Security Analyst
            </div>

            <div class="ai-status">
                ● ANALYSIS COMPLETE
            </div>

            <div style="
                margin-top:20px;
                color:#d7dce5;
                line-height:1.8;
                font-size:15px;
            ">
                {safe(explanation)}
            </div>

        </div>
        """
    )

    # =====================================================
    # INVESTIGATION SUMMARY
    # =====================================================

    render_html(
        f"""
        <div class="glass-card">

            <div class="card-title">
                🧠 Investigation Summary
            </div>

            <div class="card-description">

                ScamShield X classified this interaction
                as <strong>{safe(risk_level)}</strong> risk
                with a hybrid score of
                <strong>{round(overall_score)}/100</strong>.

                <br><br>

                Attack category:
                <strong>{safe(scam_category)}</strong>

                <br><br>

                The assessment combines machine-learning
                prediction, behavioral red-flag detection,
                and URL intelligence.

            </div>

        </div>
        """
    )


# =========================================================
# NAVBAR
# =========================================================

render_html(
    """
    <div class="navbar">

        <div class="logo">
            🛡️ ScamShield<span>.X</span>
        </div>

        <div class="status">

            <span class="status-dot"></span>

            PROTECTION ENGINE ACTIVE

        </div>

    </div>
    """
)


# =========================================================
# HERO
# =========================================================

render_html(
    """
    <div class="hero">

        <div class="hero-badge">
            AI-POWERED DIGITAL SAFETY INTELLIGENCE
        </div>

        <div class="hero-title">
            ScamShield X
        </div>

        <div class="hero-subtitle">
            Understand the attack before it becomes a loss.
            Analyze suspicious messages, screenshots and URLs
            using machine learning, behavioral intelligence
            and threat signals.
        </div>

    </div>
    """
)


# =========================================================
# DETECTION MODE
# =========================================================

mode = st.radio(
    "Detection Mode",
    [
        "💬 Message",
        "📸 Screenshot",
        "🌐 URL",
    ],
    horizontal=True,
    label_visibility="collapsed",
)


# =========================================================
# MESSAGE SCANNER
# =========================================================

if mode == "💬 Message":

    render_html(
        """
        <div class="glass-card">

            <div class="card-title">
                🔍 Message Threat Scanner
            </div>

            <div class="card-description">
                Paste an SMS, WhatsApp message, email,
                job offer, bank notification or any
                suspicious communication.
            </div>

        </div>
        """
    )

    message = st.text_area(
        "Message",
        height=220,
        placeholder=(
            "Paste the suspicious message here..."
        ),
        label_visibility="collapsed",
    )

    if st.button(
        "🔍  ANALYZE THREAT",
        type="primary",
        use_container_width=True,
    ):

        if not message.strip():

            st.warning(
                "Please enter a message first."
            )

        else:

            with st.spinner(
                "ShieldAI is analyzing the interaction..."
            ):

                try:

                    # -------------------------------------------------
                    # HYBRID ANALYSIS
                    # -------------------------------------------------

                    result = analyze_message(
                        message.strip()
                    )

                    # -------------------------------------------------
                    # URL ANALYSIS
                    # -------------------------------------------------

                    url_results, url_score = (
                        perform_url_analysis(
                            message
                        )
                    )

                    # -------------------------------------------------
                    # SAVE URL DATA
                    # -------------------------------------------------

                    if isinstance(
                        result,
                        dict
                    ):

                        result[
                            "url_results"
                        ] = url_results

                        result[
                            "url_risk_score"
                        ] = url_score

                    # -------------------------------------------------
                    # DISPLAY
                    # -------------------------------------------------

                    display_result(
                        result,
                        url_results,
                        url_score
                    )

                except Exception as error:

                    st.error(
                        f"Analysis failed: {error}"
                    )


# =========================================================
# SCREENSHOT SCANNER
# =========================================================

elif mode == "📸 Screenshot":

    render_html(
        """
        <div class="glass-card">

            <div class="card-title">
                📸 Screenshot Threat Scanner
            </div>

            <div class="card-description">
                Upload a screenshot of an SMS, email,
                WhatsApp message, notification or
                suspicious communication.
            </div>

        </div>
        """
    )

    uploaded_file = st.file_uploader(
        "Upload screenshot",
        type=[
            "png",
            "jpg",
            "jpeg",
            "webp",
        ],
        label_visibility="collapsed",
    )

    if uploaded_file:

        st.image(
            uploaded_file,
            caption="Evidence Preview",
            use_container_width=True,
        )

        if st.button(
            "📸  ANALYZE SCREENSHOT",
            type="primary",
            use_container_width=True,
        ):

            # =================================================
            # OCR
            # =================================================

            with st.spinner(
                "Extracting evidence with OCR..."
            ):

                try:

                    extracted_text = (
                        extract_text_from_image(
                            uploaded_file
                        )
                    )

                except Exception as error:

                    st.error(
                        f"OCR Error: {error}"
                    )

                    extracted_text = ""

            # =================================================
            # OCR RESULT
            # =================================================

            if extracted_text.strip():

                render_html(
                    """
                    <div class="glass-card">

                        <div class="card-title">
                            📝 Extracted Evidence
                        </div>

                        <div class="card-description">
                            Text detected from the uploaded
                            screenshot.
                        </div>

                    </div>
                    """
                )

                st.text_area(
                    "OCR Result",
                    value=extracted_text,
                    height=180,
                    label_visibility="collapsed",
                )

                # =================================================
                # IMPORTANT
                #
                # ORIGINAL OCR TEXT IS KEPT.
                #
                # We do NOT replace URLs with
                # "suspicious link".
                #
                # ML / behavioral analysis receives the
                # original OCR text.
                #
                # URL intelligence is performed separately.
                # =================================================

                with st.spinner(
                    "Analyzing screenshot threat intelligence..."
                ):

                    try:

                        # -------------------------------------------------
                        # HYBRID ANALYSIS
                        # -------------------------------------------------

                        result = analyze_message(
                            extracted_text.strip()
                        )

                        # -------------------------------------------------
                        # URL ANALYSIS
                        #
                        # This is the critical fix.
                        # -------------------------------------------------

                        url_results, url_score = (
                            perform_url_analysis(
                                extracted_text
                            )
                        )

                        # -------------------------------------------------
                        # SAVE URL RESULTS
                        # -------------------------------------------------

                        if isinstance(
                            result,
                            dict
                        ):

                            result[
                                "url_results"
                            ] = url_results

                            result[
                                "url_risk_score"
                            ] = url_score

                        # -------------------------------------------------
                        # DISPLAY COMPLETE RESULT
                        # -------------------------------------------------

                        display_result(
                            result,
                            url_results,
                            url_score
                        )

                    except Exception as error:

                        st.error(
                            f"Analysis failed: {error}"
                        )

            else:

                st.error(
                    "No readable text could be extracted "
                    "from this screenshot."
                )


# =========================================================
# URL SCANNER
# =========================================================

else:

    render_html(
        """
        <div class="glass-card">

            <div class="card-title">
                🌐 URL Threat Scanner
            </div>

            <div class="card-description">
                Enter a suspicious URL and let ScamShield
                inspect its structural risk indicators.
            </div>

        </div>
        """
    )

    url_input = st.text_input(
        "URL",
        placeholder="https://example.com/login",
        label_visibility="collapsed",
    )

    if st.button(
        "🌐  ANALYZE URL",
        type="primary",
        use_container_width=True,
    ):

        if not url_input.strip():

            st.warning(
                "Please enter a URL first."
            )

        else:

            with st.spinner(
                "Analyzing URL intelligence..."
            ):

                try:

                    # -------------------------------------------------
                    # URL ANALYSIS
                    # -------------------------------------------------

                    url_results, url_score = (
                        perform_url_analysis(
                            url_input.strip()
                        )
                    )

                    # -------------------------------------------------
                    # Run hybrid analysis as well
                    # -------------------------------------------------

                    result = analyze_message(
                        url_input.strip()
                    )

                    if isinstance(
                        result,
                        dict
                    ):

                        result[
                            "url_results"
                        ] = url_results

                        result[
                            "url_risk_score"
                        ] = url_score

                    # -------------------------------------------------
                    # DISPLAY
                    # -------------------------------------------------

                    display_result(
                        result,
                        url_results,
                        url_score
                    )

                except Exception as error:

                    st.error(
                        f"URL analysis failed: {error}"
                    )


# =========================================================
# FOOTER
# =========================================================

render_html(
    """
    <div style="
        text-align:center;
        margin-top:70px;
        padding:30px;
        color:#657083;
        font-size:12px;
    ">

        <div style="
            font-family:'Space Grotesk', sans-serif;
            font-size:18px;
            margin-bottom:8px;
        ">
            🛡️ ScamShield X
        </div>

        AI-powered digital safety intelligence

    </div>
    """
)
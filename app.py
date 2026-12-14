from pathlib import Path
import hashlib
import hmac
import re
import secrets
import sqlite3

import joblib
import pandas as pd
import streamlit as st

from classification import (
    PHISHING_PROBABILITY_THRESHOLD,
    classify_phishing_probability,
)
from history import create_history_table, save_scan, get_history
from security_analysis import (
    analyze_email_behavior,
    create_recommendations,
    extract_urls,
    has_high_risk_indicators,
    inspect_url,
    scan_attachment,
)


# ---------------- CONFIGURATION ----------------

ROOT = Path(__file__).resolve().parent
MODEL = ROOT / "models" / "email_detector.joblib"
DB_PATH = ROOT / "users.db"

st.set_page_config(
    page_title="1. Intelligent Phishing Email Detection and Prevention System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# ---------------- DATABASE ----------------

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
        """
    )
    return conn


create_history_table()


# ---------------- PASSWORD SECURITY ----------------

def hash_password(password, salt_hex=None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 310000
    )
    return salt.hex(), hashed.hex()


def verify_password(password, salt, stored_hash):
    _, candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)


def register_user(email, password):
    salt, hashed = hash_password(password)
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO users (email, salt, password_hash) VALUES (?, ?, ?)",
                (email.lower().strip(), salt, hashed),
            )
        return True, "Registration successful! You can now sign in."
    except sqlite3.IntegrityError:
        return False, "Email already registered."


def authenticate_user(email, password):
    with get_connection() as conn:
        user = conn.execute(
            "SELECT salt, password_hash FROM users WHERE email = ?",
            (email.lower().strip(),),
        ).fetchone()
    if user:
        return verify_password(password, user[0], user[1])
    return False


# ---------------- CAPTCHA ----------------

def generate_captcha():
    a = secrets.randbelow(8) + 2
    b = secrets.randbelow(8) + 2
    return {"question": f"{a} + {b}", "answer": str(a + b)}


for captcha_key in ("login_captcha", "register_captcha"):
    if captcha_key not in st.session_state:
        st.session_state[captcha_key] = generate_captcha()


# ---------------- LOGIN / REGISTER ----------------

def show_authentication():
    left_col, right_col = st.columns(
        [1.15, 0.85], gap="large", vertical_alignment="center"
    )

    with left_col:
        st.title("SecureMail AI", icon=":material/shield_lock:")
        st.subheader("Stay ahead of email threats")
        st.write(
            "Protect your inbox with AI-powered phishing detection and "
            "account-level security insights."
        )
        for label, icon in (
            ("AI-powered phishing detection", ":material/psychology:"),
            ("Secure password protection", ":material/password:"),
            ("Email security analytics", ":material/analytics:"),
        ):
            with st.container(border=True):
                st.markdown(f"{icon} **{label}**")

    with right_col:
        st.subheader("Welcome back")
        st.caption("Sign in to your security dashboard")

        login_tab, register_tab = st.tabs(["Sign In", "Create Account"])

        with login_tab:
            with st.form("login_form"):
                email = st.text_input("Email Address", placeholder="you@example.com")
                password = st.text_input(
                    "Password", type="password", placeholder="Enter your password"
                )
                st.markdown(
                    f"**CAPTCHA:** {st.session_state['login_captcha']['question']} = ?"
                )
                answer = st.text_input("CAPTCHA answer")
                submitted = st.form_submit_button(
                    "Sign in", type="primary", width="stretch", icon=":material/login:"
                )

            if submitted:
                if not email.strip() or not password:
                    st.warning("Enter email and password.")
                elif answer.strip() != st.session_state["login_captcha"]["answer"]:
                    st.error("Incorrect CAPTCHA.")
                    st.session_state["login_captcha"] = generate_captcha()
                    st.rerun()
                elif authenticate_user(email, password):
                    st.session_state["authenticated"] = True
                    st.session_state["user_email"] = email.lower().strip()
                    st.success("Login successful!")
                    st.rerun()
                else:
                    st.error("Invalid email or password.")
                    st.session_state["login_captcha"] = generate_captcha()
                    st.rerun()

            if st.button(
                "Refresh CAPTCHA",
                key="refresh_login_captcha",
                width="stretch",
                icon=":material/refresh:",
            ):
                st.session_state["login_captcha"] = generate_captcha()
                st.rerun()

        with register_tab:
            with st.form("register_form"):
                new_email = st.text_input(
                    "Email Address", key="register_email", placeholder="you@example.com"
                )
                new_password = st.text_input(
                    "Create Password", type="password", placeholder="At least 8 characters"
                )
                confirm_password = st.text_input("Confirm Password", type="password")
                st.markdown(
                    f"**CAPTCHA:** {st.session_state['register_captcha']['question']} = ?"
                )
                captcha_answer = st.text_input("CAPTCHA answer", key="register_answer")
                submitted = st.form_submit_button(
                    "Create account",
                    type="primary",
                    width="stretch",
                    icon=":material/person_add:",
                )

            if submitted:
                if (
                    not new_email
                    or "@" not in new_email
                    or "." not in new_email.rsplit("@", 1)[-1]
                ):
                    st.warning("Enter a valid email address.")
                elif len(new_password) < 8:
                    st.warning("Password must contain at least 8 characters.")
                elif new_password != confirm_password:
                    st.warning("Passwords do not match.")
                elif captcha_answer.strip() != st.session_state["register_captcha"]["answer"]:
                    st.error("Incorrect CAPTCHA.")
                    st.session_state["register_captcha"] = generate_captcha()
                    st.rerun()
                else:
                    success, message = register_user(new_email, new_password)
                    if success:
                        st.success(message)
                        st.session_state["register_captcha"] = generate_captcha()
                    else:
                        st.error(message)

            if st.button(
                "Refresh CAPTCHA",
                key="refresh_register_captcha",
                width="stretch",
                icon=":material/refresh:",
            ):
                st.session_state["register_captcha"] = generate_captcha()
                st.rerun()

        st.caption("Your account is protected with salted password hashing.")


# ---------------- LOAD AI MODEL ----------------

@st.cache_resource
def load_model():
    if not MODEL.exists():
        raise FileNotFoundError("Model missing. Run python train_model.py first.")
    return joblib.load(MODEL)


# ---------------- PHISHING DETECTION ----------------

SUSPICIOUS_TERMS = [
    "urgent", "verify", "password", "otp", "suspended", "blocked", "claim",
    "prize", "gift card", "click here", "bank details", "credit card", "kyc",
    "immediately", "final warning", "confirm your identity",
]


def inspect_email(text):
    low = text.lower()
    found = sorted({term for term in SUSPICIOUS_TERMS if term in low})
    urls = extract_urls(text)

    score = min(len(found) * 8, 48)
    score += min(len(urls) * 12, 24)

    if re.search(r"https?://(?:\d{1,3}\.){3}\d{1,3}", text, re.I):
        score += 20
    if re.search(r"\b(password|otp|credit card|bank details)\b", low):
        score += 15
    if re.search(r"\b(urgent|immediately|final warning)\b", low):
        score += 10

    return min(score, 100), found, urls


def get_model_evidence(model, text, limit=8):
    vectorizer = model.named_steps["tfidf"]
    classifier = model.named_steps["classifier"]
    features = vectorizer.get_feature_names_out()
    input_vector = vectorizer.transform([text])
    coefficients = classifier.coef_

    phishing_index = list(model.classes_).index("phishing")
    if coefficients.shape[0] == 1:
        positive = coefficients[0] if phishing_index == 1 else -coefficients[0]
    else:
        positive = coefficients[phishing_index]

    contributions = input_vector.multiply(positive).toarray().ravel()
    present = input_vector.toarray().ravel() > 0
    ranked = [
        (str(features[index]), float(contributions[index]))
        for index in range(len(features))
        if present[index] and contributions[index] != 0
    ]
    ranked.sort(key=lambda item: abs(item[1]), reverse=True)
    phishing_terms = [item for item in ranked if item[1] > 0][:limit]
    legitimate_terms = [item for item in ranked if item[1] < 0][:limit]
    return phishing_terms, legitimate_terms


def show_analysis_result(analysis):
    pred = analysis["prediction"]
    score = analysis["threat_score"]
    phishing_prob = analysis["phishing_probability"]
    urls = analysis["url_findings"]
    behavior_findings = analysis["behavior_findings"]
    recommendations = analysis["recommendations"]
    risk = analysis["is_high_risk"]

    st.subheader("AI analysis result")
    if risk:
        st.error("⚠️ Potential phishing email")
    else:
        st.success("✅ Likely legitimate email")

    metric_a, metric_b, metric_c = st.columns(3)
    metric_a.metric("Threat Score", f"{score}/100")
    metric_b.metric("ML Phishing Score", f"{phishing_prob:.0%}")
    metric_c.metric("Links Detected", len(urls))
    st.progress(score / 100)
    st.caption("Threat score is an educational estimate, not a calibrated probability.")
    st.caption(
        f"The classifier uses a {PHISHING_PROBABILITY_THRESHOLD:.0%} phishing "
        "threshold; strong language, URL, or attachment indicators can still raise the risk."
    )

    behavior_col, recommendation_col = st.columns(2)
    with behavior_col:
        with st.container(border=True):
            st.markdown("**Email behavior signals**")
            st.caption(
                "Local language-pattern analysis; indicators are not proof of intent."
            )
            if behavior_findings:
                for category, matches in behavior_findings.items():
                    st.markdown(f"**{category}:** {', '.join(matches)}")
            else:
                st.write("No configured behavior indicators were detected.")

    with recommendation_col:
        with st.container(border=True):
            st.markdown("**AI security recommendations**")
            for recommendation in recommendations:
                st.markdown(f"- {recommendation}")

    attachment_findings = analysis["attachment_findings"]
    if attachment_findings:
        with st.expander("Attachment security scan", expanded=True):
            for finding in attachment_findings:
                st.markdown(
                    f"**{finding['filename']}** — "
                    f"`{finding['extension'] or 'no extension'}` — "
                    f"**{finding['risk_level']}**"
                )
                st.caption(
                    f"{finding['size_bytes']:,} bytes"
                    + ("; text content was included in the email analysis"
                       if finding["text_scannable"] else "")
                )
                if finding["indicators"]:
                    for indicator in finding["indicators"]:
                        st.markdown(f"- {indicator}")
                if finding["nested_files"]:
                    st.markdown("**Archive entries (first 20):**")
                    for nested_name in finding["nested_files"]:
                        st.markdown(f"- `{nested_name}`")

    with st.expander("Why did the system produce this result?", expanded=True):
        st.write("**Model decision:**", pred.title())
        found = analysis["risk_terms"]
        st.write("**Risk Terms:**", ", ".join(found) if found else "None found")
        st.write("**URLs detected:**")
        if urls:
            for finding in urls:
                st.markdown(f"**{finding['status']}** — `{finding['url']}`")
                if finding["indicators"]:
                    for indicator in finding["indicators"]:
                        st.markdown(f"- {indicator}")
                else:
                    st.caption(
                        "No obvious URL-pattern warning; this is not a safety guarantee."
                    )
        else:
            st.write("No URLs detected.")
        st.write("The model uses TF-IDF text features and Logistic Regression.")
        st.write("**Strongest signals toward phishing:**")
        phishing_terms = analysis["phishing_terms"]
        if phishing_terms:
            for term, contribution in phishing_terms:
                st.write(f"- `{term}` ({contribution:+.3f})")
        else:
            st.write("No strong phishing term found.")
        st.write("**Strongest signals toward legitimate:**")
        legitimate_terms = analysis["legitimate_terms"]
        if legitimate_terms:
            for term, contribution in legitimate_terms:
                st.write(f"- `{term}` ({contribution:+.3f})")
        else:
            st.write("No strong legitimate term found.")

    if risk:
        st.warning(
            "Do not click links or share passwords/OTPs. "
            "Verify requests independently."
        )
    else:
        st.info("A legitimate-looking result does not guarantee safety.")


def clear_email_analyzer():
    st.session_state["email_analyzer_generation"] = (
        st.session_state.get("email_analyzer_generation", 0) + 1
    )
    st.session_state.pop("latest_analysis", None)
    st.session_state["security_chat_messages"] = []


# ---------------- APPLICATION PAGES ----------------

def show_email_analyzer():
    st.subheader("Email threat analysis")
    st.caption(
        "Local AI model: TF-IDF + Logistic Regression. "
        "No external AI API or API key is required."
    )
    st.warning(
        "Educational prototype only. Do not paste passwords, OTPs, or confidential information.",
        icon=":material/lock:",
    )

    try:
        model = load_model()
    except Exception as error:
        st.error(str(error))
        st.code("python train_model.py")
        st.stop()

    input_generation = st.session_state.setdefault("email_analyzer_generation", 0)
    message = st.text_area(
        "Email Subject and Body",
        height=220,
        placeholder="Paste email text here...",
        key=f"email_message_input_{input_generation}",
    )
    attachments = st.file_uploader(
        "Email attachments",
        type=[
            "eml", "txt", "csv", "html", "htm", "json", "xml", "log", "md",
            "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm",
            "ppt", "pptx", "pptm", "zip", "rar", "7z", "exe", "scr",
        ],
        accept_multiple_files=True,
        max_upload_size=5,
        help="Files are checked locally. Supported text files can be analyzed; PDF and Office content may require manual review.",
        key=f"email_attachment_upload_{input_generation}",
    )

    with st.container(horizontal=True, vertical_alignment="center"):
        analyze_clicked = st.button(
            "Analyze",
            type="primary",
            icon=":material/search:",
            width="stretch",
            key="analyze_email",
        )
        st.button(
            "Clear",
            on_click=clear_email_analyzer,
            key="clear_email_analyzer",
        )

    if analyze_clicked:
        attachment_findings = [
            scan_attachment(
                uploaded.name,
                uploaded.getvalue(),
                getattr(uploaded, "type", ""),
            )
            for uploaded in (attachments or [])
        ]
        attachment_text = "\n\n".join(
            finding["extracted_text"]
            for finding in attachment_findings
            if finding["text_scannable"]
        )
        scan_text = "\n\n".join(
            item for item in (message.strip(), attachment_text.strip()) if item
        )
        if len(scan_text) < 15:
            st.warning("Enter a longer email message.")
        else:
            try:
                probs = model.predict_proba([scan_text])[0]
                classes = [str(label).lower() for label in model.classes_]
                phishing_index = classes.index("phishing") if "phishing" in classes else None
                phishing_prob = float(probs[phishing_index]) if phishing_index is not None else 0.0
                pred = classify_phishing_probability(phishing_prob)
            except Exception as error:
                st.error(f"Could not analyse this email: {error}")
                st.stop()

            rule_score, found, urls = inspect_email(scan_text)
            phishing_terms, legitimate_terms = get_model_evidence(model, scan_text)
            behavior_findings = analyze_email_behavior(scan_text)
            url_findings = [inspect_url(url) for url in urls]
            score = round(phishing_prob * 70 + rule_score * 0.30)
            risky_attachment = any(
                finding["risk_level"] in {"High caution", "Review carefully"}
                for finding in attachment_findings
            )
            risk = (
                pred == "phishing"
                or score >= 55
                or has_high_risk_indicators(behavior_findings, url_findings)
                or risky_attachment
            )
            recommendations = create_recommendations(
                risk, behavior_findings, url_findings
            )
            if risky_attachment:
                recommendations.append(
                    "Do not open or extract suspicious attachments; verify the sender and file through a trusted channel."
                )
                recommendations = list(dict.fromkeys(recommendations))

            st.session_state["latest_analysis"] = {
                "prediction": pred,
                "threat_score": score,
                "phishing_probability": phishing_prob,
                "phishing_terms": phishing_terms,
                "legitimate_terms": legitimate_terms,
                "risk_terms": found,
                "behavior_findings": behavior_findings,
                "url_findings": url_findings,
                "recommendations": recommendations,
                "is_high_risk": risk,
                "email_text": scan_text,
                "attachment_findings": attachment_findings,
            }
            st.session_state["security_chat_messages"] = []

            # Save using the currently logged-in account email.
            save_scan(st.session_state.get("user_email", "Unknown"), pred, score)

    analysis = st.session_state.get("latest_analysis")
    if analysis:
        show_analysis_result(analysis)


def show_security_dashboard():
    user_email = st.session_state.get("user_email", "")
    history_records = get_history(user_email)
    history_df = pd.DataFrame(
        history_records,
        columns=["Scan ID", "Prediction", "Threat Score", "Scanned At"],
    )

    if history_df.empty:
        st.info("Analyse some emails to populate your security dashboard.")
    else:
        history_df["Prediction"] = history_df["Prediction"].str.title()
        history_df["Scanned At"] = pd.to_datetime(
            history_df["Scanned At"], errors="coerce"
        )
        history_df = history_df.dropna(subset=["Scanned At"])

        if history_df.empty:
            st.warning("Your scan history contains no valid timestamps to display.")
        else:
            first_date = history_df["Scanned At"].min().date()
            last_date = history_df["Scanned At"].max().date()

            with st.sidebar:
                st.subheader("Dashboard filters")
                selected_dates = st.date_input(
                    "Scan date range",
                    value=(first_date, last_date),
                    min_value=first_date,
                    max_value=last_date,
                    key="dashboard_date_range",
                )
                prediction_filter = st.selectbox(
                    "Email classification",
                    ["All", "Phishing", "Legitimate"],
                    key="dashboard_prediction_filter",
                )
                score_range = st.slider(
                    "Threat score range",
                    min_value=0,
                    max_value=100,
                    value=(0, 100),
                    key="dashboard_score_range",
                )

            if isinstance(selected_dates, tuple):
                start_date = selected_dates[0] or first_date
                end_date = selected_dates[1] or last_date
            elif selected_dates:
                start_date = end_date = selected_dates
            else:
                start_date, end_date = first_date, last_date

            filtered_df = history_df[
                history_df["Scanned At"].dt.date.between(start_date, end_date)
                & history_df["Threat Score"].between(score_range[0], score_range[1])
            ].copy()
            if prediction_filter != "All":
                filtered_df = filtered_df[
                    filtered_df["Prediction"] == prediction_filter
                ]

            overview_tab, history_tab = st.tabs(["Overview", "Scan history"])
            with overview_tab:
                if filtered_df.empty:
                    st.info("No scans match these filters. Adjust the filters to see results.")
                else:
                    phishing_count = int(
                        filtered_df["Prediction"].eq("Phishing").sum()
                    )
                    legitimate_count = int(
                        filtered_df["Prediction"].eq("Legitimate").sum()
                    )
                    total_scans = len(filtered_df)
                    high_risk_count = int(
                        (
                            filtered_df["Prediction"].eq("Phishing")
                            | filtered_df["Threat Score"].ge(55)
                        ).sum()
                    )
                    phishing_percentage = phishing_count / total_scans * 100
                    average_score = filtered_df["Threat Score"].mean()

                    metric1, metric2, metric3, metric4, metric5 = st.columns(5)
                    metric1.metric("Emails scanned", total_scans)
                    metric2.metric("Phishing detected", phishing_count)
                    metric3.metric("Legitimate emails", legitimate_count)
                    metric4.metric("High-risk scans", high_risk_count)
                    metric5.metric("Average threat score", f"{average_score:.1f}/100")
                    st.caption(
                        f"Phishing rate: {phishing_percentage:.1f}% · "
                        f"Showing {start_date} to {end_date}"
                    )

                    chart_col, distribution_col = st.columns(2)
                    with chart_col:
                        st.subheader("Daily scan trend")
                        daily_counts = (
                            filtered_df.assign(
                                **{"Scan date": filtered_df["Scanned At"].dt.date}
                            )
                            .groupby(["Scan date", "Prediction"])
                            .size()
                            .unstack(fill_value=0)
                            .reindex(columns=["Phishing", "Legitimate"], fill_value=0)
                            .sort_index()
                        )
                        calendar_dates = pd.date_range(
                            start_date, end_date, freq="D"
                        ).date
                        daily_counts = daily_counts.reindex(
                            calendar_dates, fill_value=0
                        )
                        st.line_chart(
                            daily_counts,
                            alt="Daily phishing and legitimate scan counts",
                        )

                    with distribution_col:
                        st.subheader("Average threat score by classification")
                        average_scores = (
                            filtered_df.groupby("Prediction")["Threat Score"]
                            .mean()
                            .reindex(["Phishing", "Legitimate"])
                            .dropna()
                            .rename("Average score")
                            .to_frame()
                        )
                        st.bar_chart(
                            average_scores,
                            alt="Average threat score for each email classification",
                        )

            with history_tab:
                st.subheader("Email scan history")
                st.caption(f"{len(filtered_df)} matching scan(s)")
                display_df = filtered_df.rename(
                    columns={
                        "Prediction": "Classification",
                        "Threat Score": "Threat score",
                        "Scanned At": "Scanned at",
                    }
                )
                st.dataframe(
                    display_df,
                    hide_index=True,
                    alt="Email scans matching the selected dashboard filters",
                )
                st.download_button(
                    "Download filtered history",
                    data=display_df.to_csv(index=False).encode("utf-8"),
                    file_name="email_scan_history.csv",
                    mime="text/csv",
                    width="stretch",
                )

    st.caption(
        "Demo model trained on a small sample dataset. Not suitable for real-world security decisions."
    )


# ---------------- APPLICATION ENTRY ----------------

if st.session_state.get("authenticated", False):
    page = st.navigation(
        [
            st.Page(
                show_email_analyzer,
                title="Analyze email",
                icon=":material/mail:",
                help="Scan an email for phishing signals and review the model's risk assessment.",
            ),
            st.Page(
                show_security_dashboard,
                title="Security dashboard",
                icon=":material/dashboard:",
                help="Review account-specific email trends, filter scan history, and export results.",
            ),
            st.Page(
                "app_pages/security_assistant.py",
                title="Security assistant",
                icon=":material/support_agent:",
                help="Ask about email threats, recommendations, and visible link patterns.",
            ),
        ],
        position="top",
    )
    st.title(page.title, icon=page.icon)
    with st.sidebar:
        st.markdown("**SecureMail AI**")
        st.caption(f"Signed in as {st.session_state.get('user_email', '')}")
        if st.button("Log out", key="logout", width="stretch"):
            st.session_state["authenticated"] = False
            st.session_state.pop("user_email", None)
            st.session_state.pop("latest_analysis", None)
            st.session_state.pop("security_chat_messages", None)
            st.rerun()
    page.run()
else:
    st.navigation(
        [
            st.Page(
                show_authentication,
                title="Sign in",
                icon=":material/login:",
                visibility="hidden",
            )
        ],
        position="hidden",
    ).run()

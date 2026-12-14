import ipaddress
import email
from email import policy
from html.parser import HTMLParser
import re
import zipfile
from io import BytesIO
from urllib.parse import urlsplit


BEHAVIOR_PATTERNS = {
    "Urgency": (
        r"\b(?:urgent(?:ly)?|immediately|act now|as soon as possible|"
        r"within \d+ hours?|final notice|expires today)\b",
    ),
    "Threats": (
        r"\b(?:account (?:will be )?(?:suspended|closed|locked|terminated)|"
        r"legal action|access (?:will be )?revoked|face (?:a )?penalt(?:y|ies))\b",
    ),
    "Emotional manipulation": (
        r"\b(?:congratulations|you(?:'|’)ve won|claim your (?:prize|reward)|"
        r"family emergency|do not tell anyone|keep this confidential)\b",
    ),
    "Impersonation cues": (
        r"\b(?:your bank|it support|help desk|payroll department|"
        r"security team|on behalf of (?:the )?(?:ceo|director|manager))\b",
    ),
    "Sensitive information or payment requests": (
        r"\b(?:passwords?|one[- ]time passwords?|otp|verification codes?|"
        r"bank details|credit cards?|social security numbers?|"
        r"wire transfers?|gift cards?|login credentials)\b",
    ),
}

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
TRAILING_URL_PUNCTUATION = ".,;:!?)]}"
SHORTENER_HOSTS = {
    "bit.ly",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "t.co",
    "tinyurl.com",
}

DANGEROUS_ATTACHMENT_EXTENSIONS = {
    ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".msi", ".msix",
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".cpl", ".lnk",
}
MACRO_DOCUMENT_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".iso"}
TEXT_ATTACHMENT_EXTENSIONS = {
    ".txt", ".eml", ".csv", ".html", ".htm", ".json", ".xml",
    ".log", ".md", ".rtf",
}


class _HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        if data.strip():
            self.parts.append(data.strip())

    def text(self):
        return "\n".join(self.parts)


def extract_attachment_text(filename, data):
    extension = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in TEXT_ATTACHMENT_EXTENSIONS:
        return ""

    if extension == ".eml":
        try:
            message = email.message_from_bytes(data, policy=policy.default)
            text_parts = []
            subject = str(message.get("subject", "")).strip()
            sender = str(message.get("from", "")).strip()
            if subject:
                text_parts.append(f"Subject: {subject}")
            if sender:
                text_parts.append(f"From: {sender}")
            for part in message.walk():
                if part.is_multipart():
                    continue
                if part.get_content_disposition() == "attachment":
                    continue
                content_type = part.get_content_type()
                if content_type not in ("text/plain", "text/html"):
                    continue
                try:
                    content = part.get_payload(decode=True)
                    if content is None:
                        continue
                    charset = part.get_content_charset() or "utf-8"
                    decoded = content.decode(charset, errors="replace")
                except (LookupError, AttributeError):
                    continue
                if content_type == "text/html":
                    parser = _HTMLTextExtractor()
                    parser.feed(decoded)
                    decoded = parser.text()
                if decoded.strip():
                    text_parts.append(decoded.strip())
            return "\n\n".join(text_parts)
        except Exception:
            return ""

    if extension in {".html", ".htm"}:
        try:
            decoded = data.decode("utf-8", errors="replace")
        except Exception:
            return ""
        parser = _HTMLTextExtractor()
        parser.feed(decoded)
        return parser.text()

    try:
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""


def scan_attachment(filename, data, advertised_type=""):
    clean_name = filename.strip() or "unnamed-file"
    lower_name = clean_name.lower()
    extension = "." + lower_name.rsplit(".", 1)[-1] if "." in lower_name else ""
    indicators = []
    risk_score = 0

    if extension in DANGEROUS_ATTACHMENT_EXTENSIONS:
        indicators.append("The attachment has a directly executable or script file extension.")
        risk_score += 45
    if extension in MACRO_DOCUMENT_EXTENSIONS:
        indicators.append("The Office attachment can contain macros.")
        risk_score += 30
    if lower_name.count(".") >= 2:
        final_extension = extension
        disguise_extensions = {
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt",
        }
        preceding_name = lower_name.rsplit(".", 1)[0]
        preceding_extension = (
            "." + preceding_name.rsplit(".", 1)[-1]
            if "." in preceding_name
            else ""
        )
        if (
            preceding_extension in disguise_extensions
            and final_extension in DANGEROUS_ATTACHMENT_EXTENSIONS
        ):
            indicators.append("The filename uses multiple extensions, which may disguise its true type.")
            risk_score += 25
    if len(clean_name) > 120:
        indicators.append("The filename is unusually long.")
        risk_score += 10
    if len(data) > 5 * 1024 * 1024:
        indicators.append("The attachment is larger than 5 MB.")
        risk_score += 10

    nested_files = []
    if extension == ".zip" or extension in ARCHIVE_EXTENSIONS:
        indicators.append("The attachment is an archive and should be inspected before opening.")
        risk_score += 10
    if extension == ".zip":
        try:
            with zipfile.ZipFile(BytesIO(data)) as archive:
                names = archive.namelist()
                nested_files = names[:20]
                if len(names) > 20:
                    indicators.append("The archive contains more than 20 file entries.")
                    risk_score += 10
                for nested_name in names:
                    nested_lower = nested_name.lower()
                    if nested_lower.endswith(tuple(DANGEROUS_ATTACHMENT_EXTENSIONS)):
                        indicators.append("The archive contains an executable or script file.")
                        risk_score += 35
                        break
                    if nested_lower.endswith(".docm") or nested_lower.endswith(".xlsm") or nested_lower.endswith(".pptm"):
                        indicators.append("The archive contains a macro-enabled Office document.")
                        risk_score += 25
                        break
                    if "[content_types].xml" in nested_lower and "vba" in nested_lower:
                        indicators.append("The archive may contain VBA macros.")
                        risk_score += 25
                        break
        except (zipfile.BadZipFile, OSError):
            indicators.append("The file has a ZIP extension but is not a valid ZIP archive.")
            risk_score += 15

    if extension in TEXT_ATTACHMENT_EXTENSIONS:
        extracted_text = extract_attachment_text(clean_name, data)
        text_scannable = bool(extracted_text.strip())
        if not text_scannable:
            indicators.append("The attachment text could not be extracted reliably.")
    else:
        extracted_text = ""
        text_scannable = False
        indicators.append("This format is not text-scannable by the local analyzer.")

    if risk_score >= 55:
        risk_level = "High caution"
    elif risk_score >= 25:
        risk_level = "Review carefully"
    elif risk_score:
        risk_level = "Low caution"
    else:
        risk_level = "No obvious file-name red flags"

    return {
        "filename": clean_name,
        "extension": extension,
        "size_bytes": len(data),
        "advertised_type": advertised_type,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "indicators": indicators,
        "extracted_text": extracted_text,
        "text_scannable": text_scannable,
        "nested_files": nested_files,
    }


def extract_urls(text):
    return [
        match.rstrip(TRAILING_URL_PUNCTUATION)
        for match in URL_PATTERN.findall(text)
    ]


def analyze_email_behavior(text):
    findings = {}
    for category, patterns in BEHAVIOR_PATTERNS.items():
        matches = sorted(
            {
                match.group(0).strip()
                for pattern in patterns
                for match in re.finditer(pattern, text, flags=re.IGNORECASE)
            },
            key=str.casefold,
        )
        if matches:
            findings[category] = matches
    return findings


def inspect_url(url):
    cleaned_url = url.strip().rstrip(TRAILING_URL_PUNCTUATION)
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", cleaned_url) and "://" not in cleaned_url:
        return {
            "url": cleaned_url,
            "hostname": "",
            "status": "Review carefully",
            "indicators": ["The URL uses a non-web or unsupported scheme."],
        }
    candidate = cleaned_url if "://" in cleaned_url else f"https://{cleaned_url}"
    indicators = []

    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        if not hostname:
            return {
                "url": cleaned_url,
                "hostname": "",
                "status": "Invalid URL",
                "indicators": ["The URL does not contain a valid hostname."],
            }
        if parsed.username is not None or parsed.password is not None:
            indicators.append("The URL contains embedded sign-in credentials.")
        if parsed.scheme.lower() != "https":
            indicators.append("The URL does not use HTTPS.")
        try:
            ipaddress.ip_address(hostname)
            indicators.append("The host is an IP address, not a recognizable domain.")
        except ValueError:
            pass
        if "xn--" in hostname:
            indicators.append("The hostname contains an internationalized (punycode) label.")
        if hostname in SHORTENER_HOSTS:
            indicators.append("The link uses a URL-shortening service that hides its destination.")
    except ValueError:
        return {
            "url": cleaned_url,
            "hostname": "",
            "status": "Invalid URL",
            "indicators": ["The URL could not be parsed reliably."],
        }

    if any(
        indicator.startswith(
            (
                "The URL contains embedded",
                "The host is an IP address",
                "The hostname contains",
                "The link uses a URL-shortening",
            )
        )
        for indicator in indicators
    ):
        status = "High caution"
    elif indicators:
        status = "Review carefully"
    else:
        status = "No obvious URL red flags"

    return {
        "url": cleaned_url,
        "hostname": hostname,
        "status": status,
        "indicators": indicators,
    }


def create_recommendations(is_high_risk, behavior_findings, url_findings):
    recommendations = []
    if is_high_risk or url_findings:
        recommendations.extend(
            [
                "Do not click unexpected links in this message.",
                "Verify the sender and request using a contact method you already trust.",
            ]
        )
    if "Sensitive information or payment requests" in behavior_findings:
        recommendations.append(
            "Never send passwords, one-time codes, payment details, or gift-card codes by email."
        )
        recommendations.append(
            "If you already shared a password, change it through the service's official site "
            "and enable multi-factor authentication."
        )
    if "Urgency" in behavior_findings or "Threats" in behavior_findings:
        recommendations.append(
            "Pause before acting on deadlines or threats; confirm them independently."
        )
    if "Impersonation cues" in behavior_findings:
        recommendations.append(
            "Contact the named person or organization through a known phone number or website."
        )
    if any(item["status"] != "No obvious URL red flags" for item in url_findings):
        recommendations.append(
            "Do not use shortened or unfamiliar links; navigate to the organization directly."
        )
    if not recommendations:
        recommendations.append(
            "No strong warning signs were detected, but verify unexpected requests before acting."
        )

    return list(dict.fromkeys(recommendations))


def has_high_risk_indicators(behavior_findings, url_findings):
    high_risk_categories = {
        "Threats",
        "Impersonation cues",
        "Sensitive information or payment requests",
    }
    if high_risk_categories.intersection(behavior_findings):
        return True
    if {"Urgency", "Emotional manipulation"}.issubset(behavior_findings):
        return True
    return any(item["status"] == "High caution" for item in url_findings)


def format_link_assessment(url_findings):
    summaries = []
    for item in url_findings:
        detail = "; ".join(item["indicators"]) or "No obvious URL-pattern warning found."
        summaries.append(f"- `{item['url']}` — **{item['status']}**. {detail}")
    return (
        "I cannot confirm that a link is safe: this check only examines its visible URL "
        "pattern and does not visit the site or check live reputation.\n\n"
        + "\n".join(summaries)
        + "\n\nWhen in doubt, don't click it; open the organization's known website directly."
    )


def answer_security_question(question, analysis):
    lowered = question.casefold()
    link_question = any(
        term in lowered for term in ("safe to click", "click this", "is it safe", "link")
    )
    if not analysis:
        links_in_question = extract_urls(question) if link_question else []
        if links_in_question:
            return format_link_assessment(
                [inspect_url(link) for link in links_in_question]
            )
        if link_question:
            return (
                "I can't assess a link without its visible URL. Paste the URL text for a "
                "local pattern check, or analyze an email to review its links. I cannot "
                "verify live site reputation or guarantee link safety."
            )
        return "Analyze an email first, then I can explain its signals or suggest next steps."

    findings = analysis["behavior_findings"]
    url_findings = analysis["url_findings"]
    recommendations = analysis["recommendations"]
    reasons = []

    if analysis["prediction"] == "phishing":
        reasons.append("the local machine-learning model classified it as phishing")
    if analysis["threat_score"] >= 55:
        reasons.append(f"its estimated threat score is {analysis['threat_score']}/100")
    if findings:
        reasons.append(
            "language indicators include "
            + ", ".join(
                f"{category.lower()} ({', '.join(matches)})"
                for category, matches in findings.items()
            )
        )
    if url_findings:
        flagged_urls = [
            item for item in url_findings if item["status"] != "No obvious URL red flags"
        ]
        if flagged_urls:
            reasons.append(
                f"{len(flagged_urls)} link(s) have URL-pattern warnings"
            )

    if link_question:
        links_in_question = extract_urls(question)
        links_to_review = (
            [inspect_url(link) for link in links_in_question]
            if links_in_question
            else url_findings
        )
        if not links_to_review:
            return (
                "I don't have a link from your question or the latest scan to review. "
                "Share the URL text if you want a local pattern check. I cannot verify "
                "a site's live reputation or guarantee that any link is safe."
            )
        return format_link_assessment(links_to_review)

    if any(term in lowered for term in ("what should i do", "what do i do", "next step", "recommend")):
        return "Recommended next steps:\n\n" + "\n".join(
            f"- {item}" for item in recommendations
        )

    if any(term in lowered for term in ("why", "phishing", "suspicious", "explain")):
        if not analysis["is_high_risk"]:
            return (
                "The latest scan was not marked as high risk. The local model classified it "
                f"as {analysis['prediction']}, with an estimated threat score of "
                f"{analysis['threat_score']}/100. A low-risk result is not a safety guarantee."
            )
        if not reasons:
            reasons.append(
                "no strong phishing indicators were found in this scan"
            )
        return (
            "The scan is an estimate, not proof. I flagged it because "
            + "; ".join(reasons)
            + ".\n\n"
            "The language and URL checks use local pattern matching, and the classifier "
            "learned from its training dataset. Review the original sender and context "
            "before deciding what to do."
        )

    return (
        "I can explain why the latest scan was flagged, recommend what to do, or review "
        "a link's visible URL pattern. Which would help?"
    )

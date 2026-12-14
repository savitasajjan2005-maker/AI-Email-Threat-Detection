import unittest
import zipfile
from io import BytesIO

from security_analysis import (
    analyze_email_behavior,
    answer_security_question,
    create_recommendations,
    extract_urls,
    has_high_risk_indicators,
    inspect_url,
    extract_attachment_text,
    scan_attachment,
)
from classification import classify_phishing_probability


class SecurityAnalysisTests(unittest.TestCase):
    def test_detects_behavior_indicators_and_recommendations(self):
        text = (
            "URGENT: your bank account will be suspended. "
            "Send your password and one-time code immediately."
        )

        findings = analyze_email_behavior(text)
        recommendations = create_recommendations(True, findings, [])

        self.assertIn("Urgency", findings)
        self.assertIn("Threats", findings)
        self.assertIn("Impersonation cues", findings)
        self.assertIn("Sensitive information or payment requests", findings)
        self.assertTrue(any("change it" in item for item in recommendations))
        self.assertTrue(any("one-time codes" in item for item in recommendations))
        self.assertTrue(has_high_risk_indicators(findings, []))

    def test_url_check_never_claims_safety_and_flags_shortened_http_link(self):
        result = inspect_url("http://bit.ly/offer")

        self.assertEqual(result["status"], "High caution")
        self.assertTrue(any("shortening" in item for item in result["indicators"]))
        self.assertNotIn("safe", result["status"].casefold())
        self.assertTrue(has_high_risk_indicators({}, [result]))

    def test_ordinary_http_review_warning_is_not_alone_a_high_risk_signal(self):
        result = inspect_url("http://example.com/account")

        self.assertEqual(result["status"], "Review carefully")
        self.assertFalse(has_high_risk_indicators({}, [result]))

    def test_probability_threshold_does_not_flag_the_reported_68_percent_case(self):
        self.assertEqual(classify_phishing_probability(0.6812), "legitimate")
        self.assertEqual(classify_phishing_probability(0.70), "phishing")

    def test_extract_urls_removes_trailing_sentence_punctuation(self):
        self.assertEqual(
            extract_urls("Visit https://example.com/account."),
            ["https://example.com/account"],
        )

    def test_assistant_explains_latest_scan_and_link_limitations(self):
        analysis = {
            "prediction": "phishing",
            "threat_score": 88,
            "behavior_findings": {"Urgency": ["act now"]},
            "url_findings": [inspect_url("http://bit.ly/offer")],
            "recommendations": ["Do not click the link."],
            "is_high_risk": True,
        }

        explanation = answer_security_question("Why is this phishing?", analysis)
        link_answer = answer_security_question("Is it safe to click this link?", analysis)

        self.assertIn("classified it as phishing", explanation)
        self.assertIn("does not visit the site", link_answer)
        self.assertIn("Do not click", answer_security_question("What should I do?", analysis))

    def test_assistant_can_check_a_link_without_a_prior_email_scan(self):
        response = answer_security_question(
            "Is it safe to click https://bit.ly/offer?", None
        )

        self.assertIn("High caution", response)
        self.assertIn("does not visit the site", response)

    def test_attachment_scan_flags_executable_and_double_extension(self):
        result = scan_attachment(
            "invoice.pdf.exe",
            b"MZ" + (b"\x00" * 100),
            "application/octet-stream",
        )

        self.assertIn("executable", " ".join(result["indicators"]).lower())
        self.assertIn("multiple extensions", " ".join(result["indicators"]).lower())
        self.assertEqual(result["risk_level"], "High caution")

    def test_attachment_scan_extracts_plain_text_and_eml_body(self):
        text_result = scan_attachment("message.txt", b"URGENT: verify your password", "text/plain")
        self.assertTrue(text_result["text_scannable"])
        self.assertIn("password", text_result["extracted_text"])

        eml = (
            b"Subject: Account suspended\r\n"
            b"From: alerts@example.com\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Immediately verify your bank details."
        )
        eml_result = scan_attachment("invoice.eml", eml, "message/rfc822")
        self.assertTrue(eml_result["text_scannable"])
        self.assertIn("Account suspended", eml_result["extracted_text"])

    def test_zip_scan_reports_executable_entries(self):
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("documents/readme.txt", "hello")
            archive.writestr("payload.exe", b"MZ")

        result = scan_attachment("invoice.zip", buffer.getvalue(), "application/zip")

        self.assertIn("payload.exe", result["nested_files"])
        self.assertTrue(any("executable" in item.lower() for item in result["indicators"]))


if __name__ == "__main__":
    unittest.main()

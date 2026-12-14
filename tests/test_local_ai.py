import json
import unittest
from unittest.mock import patch
from urllib.error import URLError

from local_ai import LocalAIError, generate_local_answer, get_local_ai_status


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def read(self):
        return self.payload


class LocalAITests(unittest.TestCase):
    @patch("local_ai.urlopen")
    def test_status_reports_installed_model(self, urlopen):
        urlopen.return_value = FakeResponse(
            {"models": [{"name": "qwen2.5:3b"}]}
        )

        ready, message = get_local_ai_status(model="qwen2.5:3b")

        self.assertTrue(ready)
        self.assertIn("qwen2.5:3b", message)

    @patch("local_ai.urlopen")
    def test_status_explains_when_model_is_not_installed(self, urlopen):
        urlopen.return_value = FakeResponse({"models": []})

        ready, message = get_local_ai_status(model="qwen2.5:3b")

        self.assertFalse(ready)
        self.assertIn("ollama pull qwen2.5:3b", message)

    @patch("local_ai.urlopen")
    def test_generation_sends_scan_context_to_local_chat_api(self, urlopen):
        urlopen.return_value = FakeResponse(
            {"message": {"content": "Do not click this message's link."}}
        )
        analysis = {
            "email_text": "Urgent: verify your account.",
            "prediction": "phishing",
            "threat_score": 82,
            "url_findings": [],
        }

        answer = generate_local_answer(
            "What should I do?",
            analysis,
            chat_history=[{"role": "user", "content": "Why was this flagged?"}],
            model="qwen2.5:3b",
        )

        request = urlopen.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        user_context = json.loads(payload["messages"][-1]["content"])
        self.assertEqual(answer, "Do not click this message's link.")
        self.assertIn("untrusted content", payload["messages"][0]["content"])
        self.assertEqual(user_context["email_excerpt"], analysis["email_text"])
        self.assertEqual(payload["messages"][1]["content"], "Why was this flagged?")
        self.assertFalse(payload["stream"])

    @patch("local_ai.urlopen", side_effect=URLError("connection refused"))
    def test_model_errors_are_explicit(self, _urlopen):
        with self.assertRaises(LocalAIError):
            generate_local_answer("Why?", None)


if __name__ == "__main__":
    unittest.main()

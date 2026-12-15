import unittest

from server import llm, webstore


class StoreIdTests(unittest.TestCase):
    def test_parse_variants(self):
        ext = "eimadpbcbfnmbkopoojfekhnkhdbieeh"
        cases = [
            ext,
            "https://chromewebstore.google.com/detail/dark-reader/%s" % ext,
            "https://chromewebstore.google.com/detail/_/%s?hl=en" % ext,
            "https://chrome.google.com/webstore/detail/dark-reader/%s?utm=x" % ext,
            "https://chromewebstore.google.com/detail/dark-reader/%s?authuser=0" % ext,
        ]
        for value in cases:
            self.assertEqual(webstore.parse_id(value), ext, value)

    def test_invalid(self):
        for value in ("", "hello", "https://example.com/", "a" * 31):
            self.assertEqual(webstore.parse_id(value), "")

    def test_download_rejects_bad_id(self):
        with self.assertRaises(webstore.StoreError):
            webstore.download("not-an-id")


class PromptTests(unittest.TestCase):
    def test_prompt_sets_authorised_context(self):
        prompt = llm.SECURITY_SYSTEM_PROMPT
        self.assertIn("授权", prompt)
        self.assertIn("防御性", prompt)
        self.assertIn("JSON", prompt)

    def test_status_never_leaks_key(self):
        status = llm.public_status({"llm": {"api_key": "sk-1234567890abcdef",
                                            "model": "deepseek-chat"}})
        self.assertTrue(status["configured"])
        self.assertNotIn("1234567890", status["key_hint"])

    def test_parse_json_handles_fences(self):
        data = llm._parse_json('```json\n{"summary": "ok", "findings": []}\n```')
        self.assertEqual(data["summary"], "ok")


if __name__ == "__main__":
    unittest.main()

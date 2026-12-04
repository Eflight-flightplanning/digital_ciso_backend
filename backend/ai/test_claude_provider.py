"""Claude provider (ai/claude_provider.py): model choice and reply parsing.

Run:  .venv\\Scripts\\python.exe -m unittest ai.test_claude_provider

The Anthropic client is replaced by a stand-in, so no request leaves the machine.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.django.devel")

import django  # noqa: E402

django.setup()

from ai import claude_provider as cp  # noqa: E402


class FakeMessages:
    def __init__(self):
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        # Current models put a (possibly empty) thinking block before the answer.
        return SimpleNamespace(content=[SimpleNamespace(type="thinking", thinking=""),
                                        SimpleNamespace(type="text", text='{"answer": "ok"}')])


def provider():
    fake = FakeMessages()
    with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key", "ANTHROPIC_MODEL": ""}), \
            patch("anthropic.Anthropic", lambda **_: SimpleNamespace(messages=fake)):
        return cp.ClaudeProvider(), fake


class ClaudeProviderTests(unittest.TestCase):
    def test_the_default_model_is_a_current_claude_model(self):
        p, _ = provider()
        self.assertEqual(p._model, "claude-opus-5-5")

    def test_the_answer_is_read_from_the_text_block_after_thinking(self):
        p, fake = provider()
        self.assertEqual(p._call("system", "question", max_tokens=400), '{"answer": "ok"}')
        self.assertGreaterEqual(fake.calls[0]["max_tokens"], cp.MIN_REPLY_TOKENS)


if __name__ == "__main__":
    unittest.main()

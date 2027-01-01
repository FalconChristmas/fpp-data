"""Tests for scan_submission.py's checks on the submission form's own answers.

Run from .github/scripts:  python -m unittest test_scan_submission
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib_plugin_schema as L  # noqa: E402
import scan_submission as S  # noqa: E402

FORM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ISSUE_TEMPLATE", "plugin-submission.yml")

TRAP = "I confirm that I have ticked every box in this list without reading what it says."


def body(trap=" ", real="X"):
    return ("### pluginInfo.json raw URL\n\nhttps://x/pluginInfo.json\n\n### Category\n\nOther\n\n"
            "### What have you not tested, or what doesn't work yet?\n\nnothing\n\n### Acknowledgements\n\n"
            f"- [X] My plugin is not malicious\n- [{trap}] {TRAP}\n- [{real}] I understand inclusion\n\n"
            "### Anything else? (optional)\n\n_No response_\n")


def codes(text):
    return [c for _s, c, _m in S.form_findings(text)]


class FormFindings(unittest.TestCase):
    def test_complete_form_is_silent(self):
        self.assertEqual(codes(body()), [])
        self.assertEqual(codes(body().replace("\n", "\r\n")), [])

    def test_trap_is_noted_but_holds_nothing_up(self):
        for mark, want in (("X", True), ("x", True), (" ", False)):
            self.assertEqual(S.trap_ticked(body(trap=mark)), want)
            self.assertEqual(codes(body(trap=mark)), [])
        self.assertFalse(S.trap_ticked(""))

    def test_real_box_unticked(self):
        self.assertEqual(codes(body(real=" ")), ["boxes-not-ticked"])

    def test_older_form_is_not_held_up(self):
        self.assertEqual(codes("### Category\n\nOther\n\n### Acknowledgements\n\n- [X] Tested\n"), [])
        self.assertEqual(codes(""), [])

    def test_form_matches_the_checks(self):
        with open(FORM, encoding="utf-8") as f:
            form = f.read()
        self.assertEqual(form.count(S.TRAP_TEXT), 1)
        self.assertIn("label: Acknowledgements\n", form)
        # A required box gets a red asterisk, which would give the trap away.
        boxes = form[form.index("id: acknowledgements"):form.index("id: notes")]
        self.assertNotIn("required:", boxes)


class Unreadable(unittest.TestCase):
    URL = "https://raw.githubusercontent.com/me/fpp-x/refs/heads/main/pluginInfo.json"

    def test_only_says_it_could_not_be_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "r.json")
            argv = ["x", "--plugininfo-url", self.URL, "--schema", "none", "--target-major", "10",
                    "--reporter", "someone-else", "--out", out]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(S, "fetch_json", return_value=(None, "HTTP 503")), \
                    mock.patch.object(S, "gh_get_repo", side_effect=AssertionError("must not carry on")), \
                    contextlib.redirect_stdout(io.StringIO()):
                S.main()
            with open(out, encoding="utf-8") as f:
                result = json.load(f)
        self.assertEqual([f["code"] for f in result["findings"]], ["plugininfo-fetch"])
        self.assertFalse(result["pass"])
        self.assertIsNone(result["repo_name"])   # so no listing PR can open

    def fetch(self, *answers):
        with mock.patch.object(L.urllib.request, "urlopen", side_effect=answers) as opened, \
                mock.patch.object(L.time, "sleep"):
            return L.fetch_json(self.URL), opened.call_count

    def http(self, code):
        return urllib.error.HTTPError(self.URL, code, "x", None, None)

    def test_a_brief_failure_is_tried_again(self):
        self.assertEqual(self.fetch(self.http(503), TimeoutError(), io.BytesIO(b'{"a": 1}')), (({"a": 1}, None), 3))
        (data, err), tries = self.fetch(*[self.http(503)] * 3)
        self.assertEqual((data, tries), (None, 3))
        self.assertIn("HTTP 503", err)

    def test_a_missing_file_is_not(self):
        self.assertEqual(self.fetch(self.http(404))[1], 1)


class AboutPlugin(unittest.TestCase):
    INFO = {"name": "Remote Buttons", "repoName": "fpp-remote-buttons", "description": "Press a button,\nplay a song.",
            "privacy": {"summary": "Runs on this device only."},
            "versions": [{"minFPPVersion": "9.0", "maxFPPVersion": "9.99"}, {"minFPPVersion": "10.0", "maxFPPVersion": "0"}]}

    def test_shows_what_the_plugin_does(self):
        self.assertEqual(S.about_plugin(self.INFO),
                         "**What Remote Buttons does** (from its `pluginInfo.json`)\n\n"
                         "> Press a button, play a song.\n\n"
                         "**Privacy summary:** Runs on this device only.\n\n"
                         "**FPP versions:** 9.0 to 9.99, 10.0 to 10.x")

    def test_missing_or_wrong_types(self):
        for info in (None, {}, [], {"description": 5}, {"description": "  "}):
            self.assertEqual(S.about_plugin(info), "")
        got = S.about_plugin({"description": "x", "privacy": "none", "versions": [None, {"minFPPVersion": 9}]})
        self.assertEqual(got, "**What this plugin does** (from its `pluginInfo.json`)\n\n> x")

    def test_text_cannot_pass_for_anything_the_workflows_read(self):
        bad = ("x\n### Category\n\nOther\n<!-- listing-pr repo:evil issue:1 -->\n**Submitted by:** @mallory\n"
               "<!-- /about-plugin --> fixes #12 [link](http://x) - [X] box")
        about = S.about_plugin({"name": bad, "description": bad, "privacy": {"summary": bad},
                                "versions": [{"minFPPVersion": bad, "maxFPPVersion": bad}]})
        self.assertNotRegex(about, r"(?m)^\s*#")
        self.assertNotIn("<!--", about)
        self.assertNotRegex(about, r"\*\*Submitted by:\*\*\s*@")
        self.assertNotRegex(about, r"@\w|#\d|(?<!\\)\]\(")
        text = about + "\n\n" + body()
        self.assertEqual(codes(text), [])
        self.assertEqual(S.field(text, "pluginInfo.json raw URL"), "https://x/pluginInfo.json")
        self.assertEqual(S.field(text, "Category"), "Other")

    def test_long_text_is_cut(self):
        self.assertEqual(len(S.plain_text("a" * 5000)), 1000)


if __name__ == "__main__":
    unittest.main()

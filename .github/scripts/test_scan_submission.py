"""Tests for scan_submission.py's checks on the submission form's own answers.

Run from .github/scripts:  python -m unittest test_scan_submission
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan_submission as S  # noqa: E402

FORM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ISSUE_TEMPLATE", "plugin-submission.yml")

TRAP = "I confirm that I have ticked every box in this list without reading what it says."
STEPS = ["Update while running, then Stop", "Reinstall while on", "Stop and start FPP",
         "Uninstall, then install", "Start with no network"]
GOOD = ["new version running, one process, Stop ended it"] * 5


def body(trap=" ", real="X", answers=GOOD):
    return ("### pluginInfo.json raw URL\n\nhttps://x/pluginInfo.json\n\n### Category\n\nOther\n\n"
            "### Life-cycle test results\n\n"
            + "\n".join(f"{i}. {s}: {a}" for i, (s, a) in enumerate(zip(STEPS, answers), 1))
            + "\n\n### What have you not tested, or what doesn't work yet?\n\nnothing\n\n### Acknowledgements\n\n"
            f"- [X] My plugin is not malicious\n- [{trap}] {TRAP}\n- [{real}] I understand inclusion\n\n"
            "### Anything else? (optional)\n\n_No response_\n")


def codes(text):
    return [c for _s, c, _m in S.form_findings(text)]


class FormFindings(unittest.TestCase):
    def test_complete_form_is_silent(self):
        self.assertEqual(codes(body()), [])
        self.assertEqual(codes(body().replace("\n", "\r\n")), [])

    def test_trap_ticked(self):
        self.assertEqual(codes(body(trap="X")), ["boxes-not-read"])
        self.assertEqual(codes(body(trap="x")), ["boxes-not-read"])

    def test_real_box_unticked(self):
        self.assertEqual(codes(body(real=" ")), ["boxes-not-ticked"])

    def test_untouched_and_bare_life_cycle_answers(self):
        self.assertEqual(codes(body(answers=[""] * 5)), ["life-cycle-results"])
        got = S.form_findings(body(answers=[GOOD[0], "pass", "OK.", "✅", "doesn't apply, no network use"]))
        self.assertEqual([c for _s, c, _m in got], ["life-cycle-results"])
        self.assertIn("steps 2, 3, 4.", got[0][2])

    def test_answer_on_the_next_line_counts(self):
        text = body(answers=[""] + GOOD[1:]).replace("then Stop: \n", "then Stop:\n   it stopped at once\n")
        self.assertEqual(codes(text), [])

    def test_missing_step(self):
        self.assertEqual(codes(body().replace(f"5. {STEPS[4]}: {GOOD[4]}\n", "")), ["life-cycle-results"])

    def test_older_form_is_not_held_up(self):
        self.assertEqual(codes("### Category\n\nOther\n\n### Acknowledgements\n\n- [X] Tested\n"), [])
        self.assertEqual(codes(""), [])

    def test_form_matches_the_checks(self):
        with open(FORM, encoding="utf-8") as f:
            form = f.read()
        self.assertEqual(form.count(S.TRAP_TEXT), 1)
        for label in ("Acknowledgements", "Life-cycle test results"):
            self.assertIn(f"label: {label}\n", form)
        for i, s in enumerate(STEPS, 1):
            self.assertIn(f"        {i}. {s}:\n", form)
        # A required box gets a red asterisk, which would give the trap away.
        boxes = form[form.index("id: acknowledgements"):form.index("id: notes")]
        self.assertNotIn("required:", boxes)


class AboutPlugin(unittest.TestCase):
    INFO = {"name": "Remote Buttons", "repoName": "fpp-remote-buttons", "description": "Press a button,\nplay a song.",
            "privacy": {"summary": "Runs on this device only."},
            "versions": [{"minFPPVersion": "9.0", "maxFPPVersion": "9.99"}, {"minFPPVersion": "10.0", "maxFPPVersion": "0"}]}

    def test_shows_what_the_plugin_does(self):
        self.assertEqual(S.about_plugin(self.INFO),
                         "**What Remote Buttons does** (from its `pluginInfo.json`)\n\n"
                         "> Press a button, play a song.\n\n"
                         "**Privacy summary:** Runs on this device only.\n\n"
                         "**FPP versions:** 9.0 to 9.99, 10.0 and later")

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

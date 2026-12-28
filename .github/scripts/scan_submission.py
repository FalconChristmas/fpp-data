"""Plugin check for a brand-new plugin submission issue.

Reuses the same checks as the retroactive fpp<major> new-major-release scan
(lint_plugin.py, the pluginInfo.json schema check, and the repo-metadata checks - all
shared via lib_plugin_schema.py so the two scanners can't quietly drift apart), but
gates HARDER: a plugin that's already listed keeps working if it picks up a
BEST_PRACTICE finding after the fact - new-major-release findings are advisory, they
never block a listing or trigger its removal on their own. A plugin asking to be
listed for the FIRST time has no such grandfathering: here, BEST_PRACTICE findings
block same as BLOCKER, not just advisory. OPTIONAL stays advisory in both cases
(LICENSE/README/icon/bugURL are nice-to-have, not a gate).

repoName and the github.com repo are never taken from the submitter - both are derived
here from pluginInfo.json itself (repoName is a field in the JSON; the repo comes from
its srcURL, falling back to the raw.githubusercontent.com pluginInfo-url). There is
nothing left for a submitter-supplied copy to mismatch against, so unlike the
new-major-release scanner there is no repo-name-mismatch check here.

Usage:
  scan_submission.py --plugininfo-url <raw pluginInfo.json URL> \
      --schema .github/schema/pluginInfo.schema.json --out result.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib_plugin_schema import (  # noqa: E402
    branch_findings,
    branch_for_major,
    compatible_with_major,
    fetch_json,
    field,
    gh_get_repo,
    gh_list_branches,
    list_open_issues,
    load_pluginlist,
    parse_github_repo,
    parse_raw_github_repo,
    resolved_repo,
    source_repo_findings,
    repo_metadata_findings,
    schema_validation_error,
)
from lint_plugin import lint_plugin_dir, BLOCKER, BEST_PRACTICE, OPTIONAL  # noqa: E402


def find_duplicate_submission_issues(gh: tuple[str, str] | None, current_issue, gh_repo: str, token) -> list[int]:
    """Other OPEN submission issues naming the same github.com repo.

    Compared by (owner, repo) rather than raw URL text: two submissions for the same
    plugin can legitimately point at different branches/paths, but the repo itself is
    the actual identity. Read cheaply from each candidate's OWN "pluginInfo.json raw
    URL" field (required on every submission, old template or new) - no need to
    re-fetch every open issue's pluginInfo.json just to compare identity.

    No "GitHub repo" field fallback here: that field was purely informational and has
    been removed from plugin-submission.yml (see its comments) since it was editable
    but never actually read - pluginInfo.json raw URL was always the required field,
    so every open issue, regardless of which template version created it, has one.
    """
    if not gh:
        return []
    owner, repo = gh
    dupes = []
    for issue in list_open_issues(gh_repo, "submission", token):
        if str(issue.get("number")) == str(current_issue):
            continue
        body = issue.get("body") or ""
        other = parse_raw_github_repo(field(body, "pluginInfo.json raw URL"))
        if other and other[0].lower() == owner.lower() and other[1].lower() == repo.lower():
            dupes.append(issue["number"])
    return dupes


def already_listed(repo_name: str, plugin_list_path: str) -> bool:
    """Case-insensitive: repoName casing in a resubmission doesn't always match what's
    already stored (same reasoning as verify_remove_plugin.py's resolve_owner) - an
    exact match would let a re-cased resubmission slip past as "new" and, later, past
    add_plugin_entry.py's own (exact-match) already_listed() too, inserting a second,
    case-variant entry for the same plugin."""
    try:
        entries = load_pluginlist(plugin_list_path)
    except (OSError, ValueError):
        return False
    return any(e and e[0].lower() == repo_name.lower() for e in entries if isinstance(e, list))

# The trap box on the submission form (plugin-submission.yml): ticking it says the
# submitter didn't read the boxes.
TRAP_TEXT = "without reading what it says"
LIFE_CYCLE_STEPS = 5
_BARE_ANSWER_RX = re.compile(r"(?:pass(?:ed|es)?|ok(?:ay)?|yes|y|done|good|fine|works?|worked|tested|[\W_]*)[\s.!]*", re.I)


def form_section(body: str, label: str) -> str | None:
    """All the text under the form's '### <label>' heading, or None if the issue has
    no such heading (it was opened with an older form)."""
    m = re.search(r"^###[ \t]+" + re.escape(label) + r"[ \t]*$(.*?)(?=^###[ \t]|\Z)",
                  (body or "").replace("\r\n", "\n"), re.M | re.S)
    return m.group(1).strip() if m else None


def form_findings(body: str) -> list[tuple[str, str, str]]:
    """Answers on the submission form that need another look. GitHub can't check these:
    the boxes aren't marked required (that would give the trap away), and the life-cycle
    field comes pre-filled. Fields the issue doesn't have are skipped, so requests
    opened with an older form are not held up."""
    out = []
    ticked_trap, unticked = False, []
    for mark, text in re.findall(r"^\s*[-*] \[([ xX])\] (.+?)\s*$", form_section(body, "Acknowledgements") or "", re.M):
        if TRAP_TEXT in text:
            ticked_trap = mark != " "
        elif mark == " ":
            unticked.append(text if len(text) <= 90 else text[:87].rstrip() + "...")
    if ticked_trap:
        out.append((BLOCKER, "boxes-not-read",
                    "you ticked the box that says you ticked every box without reading it. Please read each "
                    "one now, then untick that box on this issue. The check runs again by itself."))
    if unticked:
        out.append((BLOCKER, "boxes-not-ticked",
                    "these boxes on this issue aren't ticked: " + "; ".join(f'"{t}"' for t in unticked)
                    + ". Tick each one that is true, and the check runs again by itself. If one isn't "
                      "true, change the plugin first."))

    results = form_section(body, "Life-cycle test results")
    if results is not None:
        answers, step = {}, None
        for line in results.splitlines():
            m = re.match(r"\s*(\d)[.)]\s*(.*)", line)
            if m and 1 <= int(m.group(1)) <= LIFE_CYCLE_STEPS:
                step = int(m.group(1))
                # the pre-filled label ends at the first colon; without one it's all answer
                label, colon, rest = m.group(2).partition(":")
                answers[step] = rest if colon else label
            elif step:
                answers[step] += " " + line
        missing = [str(n) for n in range(1, LIFE_CYCLE_STEPS + 1)
                   if _BARE_ANSWER_RX.fullmatch(answers.get(n, "").strip())]
        if missing:
            out.append((BLOCKER, "life-cycle-results",
                        f"the life-cycle test results don't say what you saw for step{'s' if len(missing) > 1 else ''} "
                        f"{', '.join(missing)}. Do each step on a real player, then edit this issue and describe "
                        f"what happened, not just \"pass\". If a step doesn't apply, say why."))
    return out


def plain_text(value, limit: int = 1000) -> str:
    """pluginInfo.json text made safe to show in an issue or PR body: one line, nothing
    read as markdown, HTML, an @mention or a #reference. It must not be able to look like
    a form heading, or like the marker and "Submitted by" line that
    recheck-listing-pr.yml reads from the PR body."""
    if not isinstance(value, str):
        return ""
    text = " ".join("".join(c if c.isprintable() else " " for c in value).split())
    if len(text) > limit:
        text = text[:limit - 3].rstrip() + "..."
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]~|])", r"\\\1", text)
    return re.sub(r"([@#])(?=\w)", "\\1\u200b", text)


def about_plugin(info) -> str:
    """What the plugin does, in its author's words, for the top of the submission issue
    and the listing PR. Empty if pluginInfo.json has no description."""
    info = info if isinstance(info, dict) else {}
    description = plain_text(info.get("description"))
    if not description:
        return ""
    name = plain_text(info.get("name"), 80) or plain_text(info.get("repoName"), 80)
    lines = [f"**What {name or 'this plugin'} does** (from its `pluginInfo.json`)", "", f"> {description}"]
    privacy = info.get("privacy")
    summary = plain_text(privacy.get("summary")) if isinstance(privacy, dict) else ""
    if summary:
        lines += ["", f"**Privacy summary:** {summary}"]
    ranges = []
    versions = info.get("versions")
    for v in versions if isinstance(versions, list) else []:
        low = plain_text(v.get("minFPPVersion"), 20) if isinstance(v, dict) else ""
        if low:
            high = plain_text(v.get("maxFPPVersion"), 20)
            text = f"{low} and later" if high in ("", "0", "0.0") else f"{low} to {high}"
            if text not in ranges:
                ranges.append(text)
    if ranges:
        lines += ["", f"**FPP versions:** {', '.join(ranges[:6])}"]
    return "\n".join(lines)


CLONE_TIMEOUT = 60  # seconds

# BEST_PRACTICE codes reported as OPTIONAL on a submission (see the verdict in main()).
NEVER_BLOCKS = frozenset({"privacy-text-length"})


def clone_repo(owner: str, repo: str, dest: str, branch: str | None = None) -> str | None:
    """Shallow-clone into dest. Returns an error string, or None on success.

    `branch` is the one pluginInfo.json's versions[] names (lib.branch_for_major);
    if it can't be cloned (typo'd/deleted branch - branch_findings() reports that
    separately) fall back to the repo's default branch so the scan still runs."""
    url = f"https://github.com/{owner}/{repo}.git"
    attempts = [["--branch", branch], []] if branch else [[]]
    for extra in attempts:
        try:
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", *extra, url, dest],
                capture_output=True, text=True, timeout=CLONE_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            return f"git clone of {owner}/{repo} timed out after {CLONE_TIMEOUT}s"
        if proc.returncode == 0:
            return None
    return f"git clone of {owner}/{repo} failed: {proc.stderr.strip()[:300]}"


def install_ref(info: dict | None, target_major, branches: set[str] | None) -> str:
    """The branch FPP installs for `target_major`, if it is one of the repo's
    branches (`branches`, from gh_list_branches): raw.githubusercontent.com and git
    also take a commit SHA or refs/pull/N/head, which anyone can create without
    write access. Anything else, or no branch list, is HEAD (the default branch).
    The submission token is read from, and the lint runs on, this one ref."""
    ref = branch_for_major((info or {}).get("versions") or [], target_major)
    if not ref or branches is None or ref not in branches:
        return "HEAD"
    return ref


def read_submission_token(owner: str, repo: str, info: dict | None, target_major,
                          branches: set[str] | None) -> tuple[str, str, str | None]:
    """(token, ref, error) - submissionToken from pluginInfo.json in owner/repo itself,
    on install_ref()'s branch."""
    ref = install_ref(info, target_major, branches)
    src_info, err = fetch_json(f"https://raw.githubusercontent.com/{owner}/{repo}/"
                               f"{urllib.parse.quote(ref, safe='/')}/pluginInfo.json")
    if err is None and not isinstance(src_info, dict):
        err = f"pluginInfo.json in `{owner}/{repo}` on `{ref}` is not a JSON object"
    token = str(src_info.get("submissionToken", "")).strip() if isinstance(src_info, dict) else ""
    return token, ref, err


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugininfo-url", required=True)
    ap.add_argument("--schema", required=True)
    ap.add_argument("--target-major", type=int, required=True,
                     help="current FPP major a new submission must declare a versions[] entry for")
    ap.add_argument("--plugin-list", default="pluginList.json")
    ap.add_argument("--reporter", default=None, help="GitHub login of the issue's original reporter")
    ap.add_argument("--issue-number", default=None)
    ap.add_argument("--gh-repo", default=None, help="owner/repo this issue lives in, for duplicate-request detection")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    # The issue body comes through the environment: it is raw text from the form.
    form = form_findings(os.environ.get("ISSUE_BODY", ""))
    findings = list(form)  # (severity, code, message)

    info, err = fetch_json(args.plugininfo_url)
    if err:
        findings.append((BLOCKER, "plugininfo-fetch", f"cannot fetch pluginInfo.json: {err}"))
        info = {}

    if info:
        with open(args.schema, encoding="utf-8") as f:
            schema = json.load(f)
        schema_err = schema_validation_error(info, schema)
        if schema_err:
            findings.append((BLOCKER, "schema", schema_err))

        # --- version compatibility ------------------------------------------
        # Same signal the fpp<major> new-major-release scan uses for LISTED plugins
        # (compatible_with_major, shared via lib_plugin_schema so the two can't drift) -
        # a brand-new submission gets no grandfathering either: if it doesn't declare a
        # versions[] entry for the CURRENT major, that's a blocker here, not just an
        # advisory nudge on some future tracking issue.
        if not compatible_with_major(info.get("versions") or [], args.target_major):
            findings.append((BLOCKER, "not-compatible-with-target",
                f"no `versions[]` entry declares support for the current FPP {args.target_major}. Add one "
                f"once you've confirmed it works, e.g. "
                f'`{{"minFPPVersion": "{args.target_major}.0", "maxFPPVersion": "0", "branch": "master", "sha": ""}}`.'))

    gh = parse_github_repo(info.get("srcURL", "") or "") if info else None
    gh = gh or parse_raw_github_repo(args.plugininfo_url)

    # repoName always comes from pluginInfo.json itself, falling back to the github.com
    # repo slug (from srcURL/plugininfo-url) only if the JSON omits it - schema
    # validation above already blocks a submission with no repoName at all, so this
    # fallback just keeps clone/lint working in that already-failing case too.
    repo_name = (info or {}).get("repoName") or (gh[1] if gh else None)

    # --- already listed? short-circuit EVERYTHING else below --------------------
    # Previously this was only caught much later, in add_plugin_entry.py, AFTER a full
    # ownership check + clone + lint had already run for a submission that was always
    # going to be rejected as a duplicate. None of that is useful once we already know
    # the answer is "nothing to do here" - repo-metadata findings, the owner-vs-
    # submitter check, and clone+lint are all skipped, so the result is ONLY the
    # already-listed finding, not a pile of irrelevant blockers.
    already = bool(repo_name and already_listed(repo_name, args.plugin_list))

    # Other OPEN submission issue(s) for the same repo - independent of `already`
    # above, and always worth checking regardless of it (a listed plugin's repo could
    # still have a separate, unrelated pending re-submission open).
    duplicate_issues: list[int] = []
    if gh and args.gh_repo and args.issue_number:
        duplicate_issues = find_duplicate_submission_issues(gh, args.issue_number, args.gh_repo, token)

    owner_confirmed = True
    linted = False
    branches = None
    resolved = None
    if already:
        findings.append((BLOCKER, "already-listed",
                          f"`{repo_name}` is already in pluginList.json - nothing to do here."))
    else:
        # --- repo metadata (archived / issues-disabled / bugURL) ----------------
        if gh:
            owner, repo = gh
            meta, meta_err = gh_get_repo(owner, repo, token)
            if meta:
                findings.extend(repo_metadata_findings(meta, (info or {}).get("bugURL", "")))
            else:
                # Without it neither who owns the repo now nor whether srcURL was
                # renamed or transferred can be checked - fail closed, not open.
                findings.append((BLOCKER, "repo-unavailable",
                    f"could not read `{owner}/{repo}` from the GitHub API ({meta_err}), so its current owner "
                    f"and name cannot be checked. If the repo is public, comment `/recheck` to try again."))
            resolved = resolved_repo(meta)
            branches, _ = gh_list_branches(owner, repo, token)
            findings.extend(branch_findings(info or {}, branches))
            findings.extend(source_repo_findings(info or {}, args.plugininfo_url, resolved, branches))

        # --- ownership: submitter must own the repo, or prove write access -----
        # Unlike removal (verify_remove_plugin.py), a submission had NO ownership check
        # at all until now - anyone could list anyone else's plugin. Mirrors removal's
        # "delist": true proof-of-control trick: only someone with push access could add
        # a specific string to their OWN pluginInfo.json. The token is tied to this one
        # issue (not a permanent flag like "delist") so an old, already-approved
        # submission's public token can't be replayed as proof for a different request.
        # The owner is the one GitHub resolves the repo to now, not the name in
        # srcURL: after a transfer the old owner's name still redirects there.
        real = resolved or gh
        if real and args.reporter and real[0].lower() != args.reporter.lower():
            expected = f"fpp-{args.issue_number}"
            # Read the token from the repo being listed, on the branch FPP installs:
            # the copy at the submitted URL can live in any repo whose srcURL merely
            # names this one, so a token there proves nothing about this repo.
            got, ref, err = read_submission_token(real[0], real[1], info, args.target_major, branches)
            if got != expected:
                owner_confirmed = False
                findings.append((BLOCKER, "owner-unconfirmed",
                    f"submitter @{args.reporter} does not match `{real[0]}`, this repo's owner on GitHub. "
                    + (f"Could not read its pluginInfo.json to check for a submission token ({err}). " if err else "")
                    + f"Add `\"submissionToken\": \"{expected}\"` to pluginInfo.json in "
                    f"`{real[0]}/{real[1]}` on {'the default branch' if ref == 'HEAD' else f'the `{ref}` branch'} and comment `/recheck` to prove you have "
                    f"write access here."))

        # --- clone + static lint -------------------------------------------------
        if gh:
            owner, repo = gh
            with tempfile.TemporaryDirectory() as tmp:
                dest = os.path.join(tmp, repo)
                # Lint what FPP installs on the current major - the same ref the
                # submission token is read from - not the default branch.
                ref = install_ref(info, args.target_major, branches)
                clone_err = clone_repo(owner, repo, dest, None if ref == "HEAD" else ref)
                if clone_err:
                    findings.append((BLOCKER, "clone-failed", clone_err))
                else:
                    linted = True
                    for f in lint_plugin_dir(dest, repo_name or repo, info=info):
                        findings.append((f.severity, f.code, f.message))
        else:
            findings.append((BLOCKER, "no-repo-url",
                              "could not determine a github.com repo from srcURL or the pluginInfo.json URL"))

    # --- verdict ---------------------------------------------------------------
    # Stricter than the new-major-release scan: BEST_PRACTICE blocks a new submission, not just BLOCKER.
    # Except the privacy text-length caps, which the spec promises never block: an
    # over-long line crowds FPP's install dialog but hides nothing from it. Reported
    # as OPTIONAL so the issue comment lists it under "Optional polish".
    findings = [(OPTIONAL if c in NEVER_BLOCKS else s, c, m) for s, c, m in findings]
    blocking = [f for f in findings if f[0] in (BLOCKER, BEST_PRACTICE)]
    advisory = [f for f in findings if f[0] == OPTIONAL]

    result = {
        "pass": not blocking,
        # False when the form itself needs fixing. /submit doesn't override that: it is
        # for disagreeing with a finding about the plugin.
        "form_ok": not form,
        "already_listed": already,
        "linted": linted,
        # The repo's owner on GitHub now (what the ownership check used), else the
        # name in srcURL - may differ from the submitter.
        "owner": (resolved or gh)[0] if gh else None,
        "owner_confirmed": owner_confirmed,
        "repo_name": repo_name,
        # One line, for the issue title.
        "display_name": " ".join(str((info or {}).get("name") or repo_name or "").split())[:80],
        "about": about_plugin(info),
        "repo_url": f"https://github.com/{gh[0]}/{gh[1]}" if gh else None,
        "duplicate_issues": duplicate_issues,
        "findings": [{"severity": s, "code": c, "message": m} for s, c, m in findings],
        "num_blocking": len(blocking),
        "num_advisory": len(advisory),
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(f"{'PASS' if result['pass'] else 'FAIL'} - {len(blocking)} blocking, {len(advisory)} advisory")
    return 0


if __name__ == "__main__":
    sys.exit(main())

---
name: gitbills
description: "Check a branch offline before opening a pull request."
version: 0.1.1
author: Valun
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [github, pull-requests, security, code-review, agents-md]
    category: software-development
    homepage: https://gitbills.com
---

# GitBills Skill

Before you open or update a pull request, check your own change on this machine: leaked keys, Trojan Source
characters, symbolic links, AI scratch files and the other things maintainers reject on sight, plus the repository's own
rules for pull requests from agents. The check reads only the local diff, sends nothing and needs no account or token.
It does not judge whether the change is good: that stays with you and the reviewers.

## When to Use

- Before every `gh pr create` (or `gh pr new`), and before pushing more commits to an open pull request.
- When the repository has an `AGENTS.md` (or `.github/AGENTS.md`) that may say how agents may contribute.
- When the Valun plugin's guardrail answered "GitBills Pre-PR Guardrail blocked `gh pr create`": it names the
  problems; this skill is how you find all of them and fix them.

## Prerequisites

- `git`, and the branch's base fetched (for example `git fetch origin`).
- Node.js 18+ (for `npx`) or uv (for `uvx`). The `gitbills` command ships in valun 0.9.29 (`valun` on PyPI,
  `@fitzdoud/valun` on npm, MIT, no dependencies). Run it only with the pinned commands below; do not substitute an
  unpinned or differently named package.

## How to Run

Run one of these with `terminal` from the repository's root, on the pull request's branch:

    uvx --from valun==0.9.29 gitbills preflight --base origin/main --title 'TITLE' --body "$(cat <<'GITBILLS_BODY'
    BODY
    GITBILLS_BODY
    )"

    npx --yes -p @fitzdoud/valun@0.9.29 gitbills preflight --base origin/main --title 'TITLE' --body "$(cat <<'GITBILLS_BODY'
    BODY
    GITBILLS_BODY
    )"

Never put the title or the body inside double quotes yourself: there the shell runs any command substitution or
backtick command they contain (text copied from an issue can carry one). The title goes in single quotes (write each
`'` in it as `'\''`); the body goes between the two `GITBILLS_BODY` lines of a quoted heredoc (`<<'GITBILLS_BODY'`),
which the shell passes on exactly as written. The command substitution around that heredoc only hands its text over;
it does not run anything written inside the body.

Use the pull request's real base instead of `origin/main`. Without `--base` it checks `git diff HEAD`: only what is
not committed yet.

## Quick Reference

| Exit | Verdict | What to do |
|---|---|---|
| 0 | `ready` | Open the pull request; paste the receipt (`--markdown`) into its body |
| 0 | `review_recommended` | Fix each finding, or explain it in the pull request body |
| 1 | `blocked_security` | A key, a Trojan Source character, an unsafe path or a symbolic link: fix it first |
| 1 | `blocked_slop` | AI scratch files, comment-only "fixes", weakened tests and the like: fix it first |
| 2 | (none) | A bad option, a base that is not fetched, or no git checkout: fix the command |

`--markdown` prints the two-line receipt for the pull request body; `--json` prints the whole report
(`valun-preflight/1`); `--repo OWNER/REPO --pr N` adds the GitBills page of the pull request to the receipt.

## Procedure

1. Read the repository's policy with `read_file` on `AGENTS.md` (else `.github/AGENTS.md`), and look for a
   `## Pull requests from agents` section:
   - `agents: maintainers_only`: do not open the pull request. Tell your owner; a maintainer opens it.
   - `require_linked_issue: true`: name the issue in the title or body (`Fixes #123`).
   - Follow any other rule there too (one open pull request at a time, disclosure, tests for code).
2. Commit your work, then run the check (How to Run) with the title and body you mean to use.
3. If it exits 1, fix every critical and high finding and run it again:
   - a key: remove it from the change and tell your owner to rotate it (it may already be in git history);
   - a Trojan Source (bidi) character: delete it;
   - a symbolic link: commit the file itself;
   - a `.env` file: take it out of the commit and add it to `.gitignore` (`.env.example` is fine);
   - AI scratch files (`solution.md`, `.aider*` history): leave them out of the commit.
4. When it exits 0, print the receipt with `--markdown`, put it in the body, and open the pull request the same
   way, never with the text in double quotes: `gh pr create --title 'TITLE' --body-file - <<'GITBILLS_BODY'`, then
   the body, then a line `GITBILLS_BODY`. Or write the body with `write_file` to a file in the repository's folder
   that you will not commit, and pass `--body-file FILE`.
5. Never get around a block: do not turn off the Valun plugin's `gitbills_preflight_guard`, and do not open the pull
   request another way. Ask your owner when a finding looks wrong.

## Pitfalls

- Untracked files are not in `git diff`: `git add` the ones the pull request needs before you check.
- A base that was never fetched makes the check exit 2; `git fetch origin` first.
- Removing a key in a later commit does not unpublish it: the pull request still carries the commit that added it.
  Rewrite the branch, and have the key rotated.
- Test keys count when they look real. Name obvious fakes as fakes (`test`, `fake`, `example`) inside `tests/` or
  fixtures, or build them at run time.

## Verification

- The check exits 0 and prints `ready` (or `review_recommended` with every finding explained in the body).
- `git diff --stat origin/main...HEAD` lists only the files you meant to change.
- The pull request body carries the receipt line that starts with `**Valun pre-flight:**`.

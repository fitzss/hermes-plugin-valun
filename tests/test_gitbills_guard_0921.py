"""0.9.21 (Wave 79): the GitBills pre-PR guardrail. Before a shell tool runs `gh pr create`, the pre_tool_call hook checks
offline what the pull request would publish (gitbills_guard.py), and blocks the call on a confirmed secret, a Trojan
Source character, a new symbolic link, .env file or AI scratch file, or a broken explicit AGENTS.md rule; every other
call is left alone without a subprocess or a file read, and Valun's own commitment gate is unchanged.

Offline: temporary git checkouts with fake remotes (refs written by hand), throwaway keys built at run time (no
secret-shaped literal in this file), never a real Hermes home. Tests that need git skip without it."""
import importlib.util
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if 'valun_plugin_pkg' not in sys.modules:
    spec = importlib.util.spec_from_file_location('valun_plugin_pkg', os.path.join(ROOT, '__init__.py'), submodule_search_locations=[ROOT])
    mod = importlib.util.module_from_spec(spec)
    sys.modules['valun_plugin_pkg'] = mod
    spec.loader.exec_module(mod)
plugin = sys.modules['valun_plugin_pkg']
guard = sys.modules['valun_plugin_pkg.gitbills_guard']
core = sys.modules['valun_plugin_pkg.valun_core']
tools = sys.modules['valun_plugin_pkg.tools']
tools.data_dir = lambda: None
tools.secret_value = lambda name: None

# Throwaway keys, assembled here so that no source line holds one.
_RND = random.Random(921)


def _rand(n, alphabet=string.ascii_letters + string.digits):
    return ''.join(_RND.choice(alphabet) for _ in range(n))


GITHUB_TOKEN = 'gh' + 'p_' + _rand(36)
ANTHROPIC_KEY = 'sk-' + 'ant-' + 'api03-' + _rand(80)
OPENAI_KEY = 'sk-' + 'proj-' + _rand(64)
AWS_KEY = 'AK' + 'IA' + _rand(16, string.ascii_uppercase + string.digits)
SLACK_TOKEN = 'xo' + 'xb-' + _rand(12, string.digits) + '-' + _rand(24)
STRIPE_KEY = 'sk' + '_live_' + _rand(24)
PEM_HEADER = '-----BEGIN ' + 'RSA PRIVATE' + ' KEY-----'
RLO = '\u202e'
LRI = '\u2066'
GIT = shutil.which('git')
SHELL_TOOLS = ('terminal', 'bash', 'shell', 'execute_command', 'run_command')


class Ctx:
    """A plugin context: settings, and optionally the session's folder (PluginContext.session_cwd)."""

    def __init__(self, session_cwd=None, raises=False, **config):
        self.config = {'confirm_commitments': True, 'participant_id': 'vp_000000000001', 'server_url': 'http://127.0.0.1:9'}
        self.config.update(config)
        self.asked, self._session_cwd, self._raises = [], session_cwd, raises
        self.profile_name, self.plugin_id = 'valun-test', 'valun'

    def get_config(self, key, default=None):
        self.asked.append(key)
        if self._raises:
            raise RuntimeError('settings unreadable')
        return self.config.get(key, default)

    def session_cwd(self):
        return self._session_cwd or ''


def added_diff(path, lines, new=True, mode='100644'):
    """A git diff that adds lines to path (a new file by default)."""
    head = f'diff --git a/{path} b/{path}\n'
    if new:
        head += f'new file mode {mode}\nindex 0000000..1111111\n--- /dev/null\n'
    else:
        head += f'index 1111111..2222222 {mode}\n--- a/{path}\n'
    body = ''.join(f'+{line}\n' for line in lines)
    return f'{head}+++ b/{path}\n@@ -{0 if new else 1},{0 if new else 1} +1,{len(lines)} @@\n{body}'


def kinds(findings):
    return sorted({f[0] for f in findings})


def _git_env():
    return {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_')}


def _rmtree(path):
    def retry(func, p, _exc):
        os.chmod(p, 0o700)
        func(p)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


# ---------------------------------------------------------------------------------------------------------------------
class FastPath(unittest.TestCase):
    """Every call that does not open a pull request returns None with no subprocess, no file read and no settings
    read; comments, quoted text, heredoc bodies and `echo gh pr create` do not open one."""

    ORDINARY = ['ls', 'ls -la', 'pytest -q tests/', 'python -m pytest', 'git status', 'git push -u origin HEAD',
                'git commit -m "fix: pr create flow"', 'gh pr list', 'gh pr view 12', 'gh pr checks', 'gh issue create',
                'npm test', 'cat README.md', 'make build']
    NOT_A_PR = ['echo gh pr create', '# gh pr create', 'ls # gh pr create --fill', "printf 'gh pr create'",
                'git commit -m "gh pr create"', 'cat <<EOF\ngh pr create --fill\nEOF\n', 'command -v gh pr create',
                'echo "run: gh pr create"', "grep -r 'gh pr create' docs"]

    def no_io(self):
        return [mock.patch.object(guard.subprocess, 'Popen'), mock.patch.object(guard, '_read_regular'),
                mock.patch.object(guard, '_usable_dir'), mock.patch.object(guard, '_repo_root'),
                mock.patch.object(guard, 'find_trusted_git'), mock.patch.object(guard, '_run_git'),
                mock.patch.object(guard.os, 'getcwd')]

    def test_ordinary_shell_commands_never_touch_git_files_or_settings(self):
        patches = self.no_io()
        mocks = [p.start() for p in patches]
        try:
            for tool in SHELL_TOOLS:
                for command in self.ORDINARY + self.NOT_A_PR:
                    ctx = Ctx()
                    with self.subTest(tool=tool, command=command):
                        self.assertIsNone(plugin._gate(ctx, tool, {'command': command}))
                        self.assertNotIn('gitbills_preflight_guard', ctx.asked)
        finally:
            for p in patches:
                p.stop()
        for m in mocks:
            m.assert_not_called()

    def test_echo_comments_and_quotes_are_not_pull_requests_but_a_real_one_is(self):
        for command in self.NOT_A_PR:
            self.assertIsNone(guard.parse_tool_call('terminal', {'command': command}), command)
        for command in ('gh pr create --fill', 'echo start && gh pr create --fill', 'gh pr new --fill'):
            parsed = guard.parse_tool_call('terminal', {'command': command})
            self.assertIsNotNone(parsed, command)
            self.assertEqual(len(parsed.calls), 1, command)

    def test_other_tools_and_argument_shapes_are_left_alone(self):
        for tool in ('web_search', 'read_file', 'write_file', 'valun_status', 'execute_code', None, 7):
            self.assertIsNone(guard.parse_tool_call(tool, {'command': 'gh pr create --fill'}), tool)
        for args in ('gh pr create', ['gh pr create'], None, {}, {'command': None}, {'command': 42}):
            self.assertIsNone(guard.parse_tool_call('terminal', args), args)
        for key in ('command', 'cmd', 'script'):
            self.assertIsNotNone(guard.parse_tool_call('execute_command', {key: 'gh pr create --fill'}), key)

    def test_the_fast_path_takes_under_50_microseconds(self):
        ctx, args = Ctx(), {'command': 'python -m pytest -q tests/ && git status --short'}
        best = None
        for _ in range(5):
            t0 = time.perf_counter()
            for _ in range(2000):
                plugin._gate(ctx, 'terminal', args)
            per_call = (time.perf_counter() - t0) / 2000
            best = per_call if best is None else min(best, per_call)
        self.assertLess(best, 50e-6, f'{best * 1e6:.1f} microseconds a call')


class ReadsTheShell(unittest.TestCase):
    """parse_command reads a command as a shell would, through the usual wrappers."""

    def test_wrappers_subshells_and_continuations_are_seen_through(self):
        for command in ('cd /tmp && gh pr create --fill', 'GH_TOKEN=x gh pr create --fill', 'sudo -E gh pr create --fill',
                        'env -u X FOO=1 gh pr create --fill', 'bash -lc "gh pr create --fill"', "sh -c 'gh pr new --fill'",
                        'eval "gh pr create --fill"', 'url=$(gh pr create --fill)', 'echo "$(gh pr create --fill)"',
                        'if true; then gh pr create --fill; fi', '"C:/Program Files/GitHub CLI/gh.exe" pr create --fill',
                        'gh pr -R owner/repo create --fill', 'timeout 30 gh pr create --fill', 'time gh pr create --fill',
                        'xargs gh pr create --fill', 'gh pr \\\n  create --fill', 'bash <<EOF\ngh pr create --fill\nEOF\n',
                        'git add -A && git commit -m wip && git push && gh pr create --fill', 'cmd /c gh pr create --fill',
                        'pwsh -Command gh pr create --fill', '`gh pr create --fill`', '(cd repo; gh pr create --fill)'):
            with self.subTest(command=command):
                self.assertEqual(len(guard.parse_command(command).calls), 1)

    def test_gh_pr_create_options_follow_pflag(self):
        cases = {
            'gh pr create --title T --body B': {'title': 'T', 'body': 'B'},
            'gh pr create --title=T --body=B --base main': {'title': 'T', 'body': 'B', 'base': 'main'},
            'gh pr create -t T -b B -B dev': {'title': 'T', 'body': 'B', 'base': 'dev'},
            'gh pr create -tT -bB': {'title': 'T', 'body': 'B'},
            'gh pr create -dt T --fill': {'title': 'T', 'draft': True, 'fill': True},
            'gh pr create -F notes.md': {'body-file': 'notes.md'},
            'gh pr create --fill=false': {'fill': False},
            "gh pr create --body $'a\\u202eb'": {'body': 'a' + RLO + 'b'},
        }
        for command, want in cases.items():
            with self.subTest(command=command):
                self.assertEqual(guard.parse_command(command).calls[0].opts, want)

    def test_cd_before_the_call_sets_its_folder(self):
        base = tempfile.gettempdir()
        calls = []
        guard._analyze(guard._lex('cd sub && cd .. && cd other && gh pr create --fill', 0), base, 0, calls, [])
        self.assertEqual(calls[0].cwd, os.path.normpath(os.path.join(base, 'other')))
        calls = []
        guard._analyze(guard._lex('cd "$REPO" && gh pr create --fill', 0), base, 0, calls, [])
        self.assertIsNone(calls[0].cwd, 'a folder only the shell knows is unknown here')
        calls = []
        guard._analyze(guard._lex('cd "$(git rev-parse --show-toplevel)" && gh pr create --fill', 0), base, 0, calls, [])
        self.assertEqual(calls[0].cwd, base, "the checkout's top level is found from the folder itself")

    def test_arithmetic_shifts_are_no_heredocs(self):
        self.assertEqual(len(guard.parse_command('((n = 1 << 2))\ngh pr create --fill').calls), 1)
        self.assertEqual(len(guard.parse_command('echo $((1 << 2))\ngh pr create --fill').calls), 1)


# ---------------------------------------------------------------------------------------------------------------------
class ScansDiffs(unittest.TestCase):
    """scan_diff: confirmed secrets, bidi characters, symbolic links, .env files and AI scratch files on what is added."""

    def test_a_github_token_blocks(self):
        found = guard.scan_diff(added_diff('src/settings.py', ['import os', f'TOKEN = "{GITHUB_TOKEN}"']))
        self.assertEqual(found, [('secret', 'src/settings.py', 2, 'GitHub token')])

    def test_anthropic_and_openai_keys_block(self):
        found = guard.scan_diff(added_diff('app/llm.py', [f'A = "{ANTHROPIC_KEY}"', f'O = "{OPENAI_KEY}"']))
        self.assertEqual({(f[3], f[2]) for f in found}, {('Anthropic API key', 1), ('OpenAI API key', 2)})

    def test_an_aws_key_blocks_but_the_documented_example_does_not(self):
        self.assertEqual(kinds(guard.scan_diff(added_diff('deploy.sh', [f'export AWS_ACCESS_KEY_ID={AWS_KEY}']))), ['secret'])
        example = 'AK' + 'IA' + 'IOSFODNN7' + 'EXAMPLE'
        self.assertEqual(guard.scan_diff(added_diff('docs/aws.md', [f'AWS_ACCESS_KEY_ID={example}'])), [])

    def test_slack_and_stripe_live_keys_block(self):
        found = guard.scan_diff(added_diff('ops/notify.py', [f'SLACK = "{SLACK_TOKEN}"', f'STRIPE = "{STRIPE_KEY}"']))
        self.assertEqual({f[3] for f in found}, {'Slack token', 'Stripe live key'})

    def test_a_pem_private_key_blocks_everywhere_even_in_tests(self):
        for path in ('keys/deploy.pem', 'tests/fixtures/signer.pem'):
            found = guard.scan_diff(added_diff(path, [PEM_HEADER, _rand(64), '-----END RSA PRIVATE KEY-----']))
            self.assertEqual(found, [('secret', path, 1, 'private key')], path)

    def test_a_new_env_file_blocks_but_templates_and_fixtures_do_not(self):
        for path in ('.env', '.env.local', 'config/.env.production', 'web/.env.development.local'):
            self.assertIn(('env', path, None, None), guard.scan_diff(added_diff(path, ['DEBUG=1'])), path)
        for path in ('.env.example', '.env.sample', '.env.template', 'config/.env.dist', 'tests/fixtures/.env',
                     'spec/.env', '.envrc', 'docs/env.md', '.env.vault'):
            self.assertEqual(guard.scan_diff(added_diff(path, ['DEBUG=1'])), [], path)
        self.assertEqual(guard.scan_diff(added_diff('.env', ['DEBUG=0'], new=False)), [],
                         'a .env the repository already tracks may change; only a secret in it would block')

    def test_fake_keys_in_tests_pass_and_the_same_key_elsewhere_blocks(self):
        fake = 'gh' + 'p_' + 'test' + _rand(32)
        self.assertEqual(guard.scan_diff(added_diff('tests/test_api.py', [f'TOKEN = "{fake}"'])), [])
        self.assertEqual(guard.scan_diff(added_diff('src/test_helpers_api.py', [f'TOKEN = "{fake}"'])), [],
                         'a test_ file is a test file')
        self.assertEqual(kinds(guard.scan_diff(added_diff('src/api.py', [f'TOKEN = "{fake}"']))), ['secret'])
        self.assertEqual(kinds(guard.scan_diff(added_diff('tests/test_api.py', [f'TOKEN = "{GITHUB_TOKEN}"']))), ['secret'],
                         'a key that looks real counts in tests too')
        for placeholder in ('sk-' + 'proj-' + 'x' * 40, 'sk-' + 'ant-' + 'your-key-goes-here-and-more-words-here',
                            'gh' + 'p_' + 'EXAMPLE' + _rand(29)):
            self.assertEqual(guard.scan_diff(added_diff('README.md', [f'KEY={placeholder}'])), [], placeholder)

    def test_kebab_case_words_are_no_keys(self):
        lines = ['risk-' + 'assessment-' + _rand(40, string.ascii_lowercase), 'use sk-' + 'learn-compatible-estimators-here-ok',
                 'task-' + _rand(40)]
        self.assertEqual(guard.scan_diff(added_diff('docs/notes.md', lines)), [])

    def test_only_added_lines_count(self):
        diff = ('diff --git a/app.py b/app.py\nindex 1111111..2222222 100644\n--- a/app.py\n+++ b/app.py\n'
                f'@@ -1,3 +1,3 @@\n context {GITHUB_TOKEN}\n-OLD = "{AWS_KEY}"\n+NEW = 1\n-x {RLO}\n+y\n')
        self.assertEqual(guard.scan_diff(diff), [])

    def test_trojan_source_bidi_blocks_on_an_added_line_and_in_a_path(self):
        found = guard.scan_diff(added_diff('src/auth.js', ['if (isAdmin) {', f'  /* {RLO} }} {LRI} */ grant();']))
        self.assertEqual(found, [('bidi', 'src/auth.js', 2, 'U+202E')])
        found = guard.scan_diff(added_diff(f'src/a{RLO}b.js', ['x = 1']))
        self.assertEqual(found, [('bidi', f'src/a{RLO}b.js', None, 'U+202E')])

    def test_a_new_symbolic_link_blocks_and_a_mode_change_does_not(self):
        diff = ('diff --git a/latest b/latest\nnew file mode 120000\nindex 0000000..3333333\n--- /dev/null\n+++ b/latest\n'
                '@@ -0,0 +1 @@\n+../../etc/passwd\n\\ No newline at end of file\n')
        self.assertEqual(guard.scan_diff(diff), [('symlink', 'latest', None, None)])
        chmod = 'diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n'
        self.assertEqual(guard.scan_diff(chmod), [])
        typechange = 'diff --git a/docs b/docs\nold mode 100644\nnew mode 120000\n'
        self.assertEqual(guard.scan_diff(typechange), [('symlink', 'docs', None, None)])

    def test_ai_scratch_files_block(self):
        for path in ('solution.md', 'fix_summary.md', '.aider.chat.history.md', 'pkg/.aider.tags.cache.v3/cache.db'):
            self.assertEqual(kinds(guard.scan_diff(added_diff(path, ['notes']))), ['scratch'], path)
        for path in ('docs/solution.md', 'exercises/week1/solution.md', '.aider.conf.yml', '.aiderignore'):
            self.assertEqual(guard.scan_diff(added_diff(path, ['notes'])), [], path)
        self.assertEqual(kinds(guard.scan_diff(added_diff('notes.py', ["read_file('src/app.py')", '']))), ['stub'])
        self.assertEqual(guard.scan_diff(added_diff('notes.py', ["data = read_file('src/app.py')"])), [])

    def test_quoted_paths_are_decoded(self):
        diff = ('diff --git "a/caf\\303\\251.env" "b/caf\\303\\251.env"\nnew file mode 100644\n--- /dev/null\n'
                f'+++ "b/caf\\303\\251.env"\n@@ -0,0 +1 @@\n+K={GITHUB_TOKEN}\n')
        self.assertEqual(guard.scan_diff(diff), [('secret', 'caf\u00e9.env', 1, 'GitHub token')])

    def test_scanning_a_typical_diff_takes_under_3_ms(self):
        diff = ''.join(added_diff(f'src/mod{i}.py', [f'def handler_{j}(request): return render(request, "page_{j}.html")'
                                                     for j in range(40)]) for i in range(10))
        self.assertGreater(len(diff), 20_000)
        best = None
        for _ in range(7):
            t0 = time.perf_counter()
            self.assertEqual(guard.scan_diff(diff), [])
            spent = time.perf_counter() - t0
            best = spent if best is None else min(best, spent)
        self.assertLess(best, 0.003, f'{best * 1000:.2f} ms for {len(diff)} bytes')


class AgentsPolicy(unittest.TestCase):
    """parse_pr_policy reads the explicit rules of `## Pull requests from agents` (gitbills-agents-policy/1)."""

    def test_explicit_rules_are_read(self):
        text = ('# Contributing\n\nBe kind.\n\n## Pull requests from agents\n\n- agents: maintainers_only  # strict\n'
                '- require-linked-issue: yes\n\n## Other\nagents: welcome\n')
        self.assertEqual(guard.parse_pr_policy(text), {'agents': 'maintainers_only', 'require_linked_issue': True})
        text = '### GitBills policy\nrequire_linked_issue: "true"\nagents: allowed_with_preflight\n'
        self.assertEqual(guard.parse_pr_policy(text), {'agents': 'allowed_with_preflight', 'require_linked_issue': True})

    def test_hostile_text_costs_linear_time(self):
        """Hermes blocks a call whose hook runs past 30 s, so no input may cost quadratic time."""
        run = ' ' * 200_000
        cases = [
            (guard.parse_pr_policy, f'## Pull requests from agents{run}x\nagents{run}x\nagents: welcome{run}x\n'),
            (guard.parse_pr_policy, f'## x{run}y ##\n'),
            (guard._ISSUE_REF_RE.search, 'a.' * 100_000),
            (guard._ISSUE_REF_RE.search, 'https://github.com/' + 'a' * 200_000),
            (guard.mentions_pr_create, ('gh' + run + 'x') * 3),
            (guard.scan_diff, added_diff('a.py', ['sk-' + 'ant-' * 50_000, 'gh' + 'p_' * 50_000, 'x' + run + 'y'])),
            (guard.parse_command, '$(' * 5_000 + 'gh pr create' + ')' * 5_000),
            (guard.parse_command, "'" + 'gh pr create ' * 20_000),
        ]
        for fn, text in cases:
            t0 = time.perf_counter()
            fn(text)
            self.assertLess(time.perf_counter() - t0, 1.0, f'{fn.__name__} on {text[:40]!r}')

    def test_fences_comments_other_sections_and_unknown_values_state_nothing(self):
        for text in ('## Pull requests from agents\n```\nagents: maintainers_only\nrequire_linked_issue: true\n```\n',
                     '## Pull requests from agents\n<!-- agents: maintainers_only\nrequire_linked_issue: true -->\n',
                     '## Contributing\nagents: maintainers_only\nrequire_linked_issue: true\n',
                     '## Pull requests from agents\nagents: nobody\nrequire_linked_issue: maybe\n',
                     '# Pull requests from agents\nagents: maintainers_only\n', ''):
            self.assertEqual(guard.parse_pr_policy(text), {'agents': None, 'require_linked_issue': None}, text)


# ---------------------------------------------------------------------------------------------------------------------
class PullRequestText(unittest.TestCase):
    """The title, body and command are checked always: a secret or a bidi character there blocks, git or not."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ggt')

    def tearDown(self):
        _rmtree(self.tmp)

    def test_a_secret_in_the_body_blocks_outside_any_checkout_and_is_never_echoed(self):
        out = guard.inspect_pre_pr_command(f'gh pr create --title "Fix" --body "token {GITHUB_TOKEN}"', cwd=self.tmp)
        self.assertEqual(out['action'], 'block')
        self.assertTrue(out['message'].startswith(guard.BLOCK_PREFIX), out)
        self.assertIn('a GitHub token in the pull request body', out['message'])
        self.assertIn(guard.RUN_PREFLIGHT, out['message'])
        self.assertNotIn(GITHUB_TOKEN, out['message'])
        self.assertNotIn(GITHUB_TOKEN[4:20], out['message'])

    def test_bidi_in_the_title_or_command_blocks(self):
        out = guard.inspect_pre_pr_command(f'gh pr create --title "Fix {RLO}lla" --body ok', cwd=self.tmp)
        self.assertIn('(U+202E) in the pull request title', out['message'])
        self.assertNotIn(RLO, out['message'])
        out = guard.inspect_pre_pr_command(f'gh pr create --fill --head feat{LRI}x', cwd=self.tmp)
        self.assertIn('(U+2066) in the command', out['message'])

    def test_a_body_file_and_a_heredoc_body_are_read(self):
        path = os.path.join(self.tmp, 'pr.md')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(f'Summary\n\nkey: {ANTHROPIC_KEY}\n')
        out = guard.inspect_pre_pr_command('gh pr create --title T --body-file pr.md', cwd=self.tmp)
        self.assertIn('an Anthropic API key in the pull request body file', out['message'])
        out = guard.inspect_pre_pr_command(f'gh pr create --title T --body-file - <<EOF\nkey {OPENAI_KEY}\nEOF\n', cwd=self.tmp)
        self.assertIn('an OpenAI API key in the pull request body', out['message'])

    def test_a_clean_pull_request_outside_a_checkout_passes(self):
        self.assertIsNone(guard.inspect_pre_pr_command('gh pr create --title "Fix the parser" --body "Fixes #3"', cwd=self.tmp))
        self.assertIsNone(guard.inspect_pre_pr_command('echo gh pr create', cwd=self.tmp))

    def test_the_message_names_the_pinned_gitbills_of_the_vendored_core(self):
        v = core.__version__
        out = plugin._gate(Ctx(), 'terminal', {'command': f'gh pr create -t T -b "{STRIPE_KEY}"', 'workdir': self.tmp})
        self.assertIn(f'`uvx --from valun=={v} gitbills preflight --base origin/main`', out['message'])
        self.assertIn(f'`npx --yes -p @fitzdoud/valun@{v} gitbills preflight --base origin/main`', out['message'])
        self.assertNotIn('npx gitbills', out['message'])
        self.assertNotIn('pip install gitbills', out['message'])


# ---------------------------------------------------------------------------------------------------------------------
@unittest.skipUnless(GIT, 'needs git on PATH')
class Checkouts(unittest.TestCase):
    """End to end, with real git in a temporary checkout whose origin/HEAD is written by hand."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ggr')
        self.repo = os.path.join(self.tmp, 'r')
        os.mkdir(self.repo)
        self.nohooks = os.path.join(self.tmp, 'nohooks')
        self.git('-c', 'init.defaultBranch=main', 'init', '-q')
        self.git('config', 'core.autocrlf', 'false')
        self.write('README.md', 'hello\n')
        self.commit('base')
        sha = self.git('rev-parse', 'HEAD')
        self.git('update-ref', 'refs/remotes/origin/main', sha)
        self.git('symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main')
        self.git('checkout', '-q', '-b', 'feature')

    def tearDown(self):
        _rmtree(self.tmp)

    def git(self, *args, stdin=None):
        return subprocess.run([GIT, '-c', 'commit.gpgsign=false', '-c', 'user.name=Guard Test', '-c',
                               'user.email=guard@example.invalid', '-c', f'core.hooksPath={self.nohooks}', *args],
                              cwd=self.repo, env=_git_env(), input=stdin, capture_output=True, text=True,
                              check=True).stdout.strip()

    def write(self, rel, text):
        path = os.path.join(self.repo, *rel.split('/'))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)

    def commit(self, message):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', message)

    def gate(self, command, ctx=None, **args):
        return plugin._gate(ctx or Ctx(), 'terminal', dict({'command': command, 'workdir': self.repo}, **args))

    def test_a_clean_branch_passes(self):
        self.write('src/app.py', 'print("hello")\n')
        self.write('.env.example', 'API_KEY=\n')
        self.write('tests/test_app.py', 'FAKE = "%s"\n' % ('gh' + 'p_' + 'fake' + _rand(32)))
        self.commit('feature')
        self.assertIsNone(self.gate('gh pr create --title "Add app" --body "Adds the app."'))

    def test_a_committed_github_token_blocks_through_the_hook(self):
        self.write('src/settings.py', f'TOKEN = "{GITHUB_TOKEN}"\n')
        self.commit('settings')
        out = self.gate('gh pr create --fill')
        self.assertEqual(out['action'], 'block')
        self.assertIn('a GitHub token on an added line of src/settings.py line 1', out['message'])
        self.assertNotIn(GITHUB_TOKEN, out['message'])

    def test_an_uncommitted_key_blocks(self):
        self.write('src/app.py', 'x = 1\n')
        self.commit('app')
        self.write('src/app.py', f'x = 1\nKEY = "{AWS_KEY}"\n')
        self.assertIn('an AWS access key on an added line of src/app.py line 2', self.gate('gh pr create --fill')['message'])

    def test_a_committed_env_file_and_a_symbolic_link_block(self):
        self.write('.env', 'DEBUG=1\n')
        self.git('add', '.env')
        blob = self.git('hash-object', '-w', '--stdin', stdin='README.md')
        self.git('update-index', '--add', '--cacheinfo', f'120000,{blob},docs/latest')   # no link on disk needed
        self.git('commit', '-q', '-m', 'env and link')
        message = self.gate('gh pr create --fill')['message']
        self.assertIn('a new .env file .env', message)
        self.assertIn('a new symbolic link docs/latest', message)

    def test_the_base_flag_picks_the_base(self):
        self.write('src/release.py', f'K = "{SLACK_TOKEN}"\n')
        self.commit('release')
        self.git('update-ref', 'refs/remotes/origin/release', self.git('rev-parse', 'HEAD'))
        self.assertIsNone(self.gate('gh pr create --fill --base release'), 'already on the base: not in this pull request')
        self.assertIn('Slack token', self.gate('gh pr create --fill')['message'], 'against origin/HEAD it is new')

    def test_untracked_files_count_only_when_the_same_command_stages_them(self):
        self.write('notes/creds.txt', f'{ANTHROPIC_KEY}\n')
        self.write('.env', 'X=1\n')
        self.assertIsNone(self.gate('gh pr create --fill'), 'untracked and not added: not in the pull request')
        message = self.gate('git add -A && git commit -m wip && git push && gh pr create --fill')['message']
        self.assertIn('Anthropic API key on an added line of notes/creds.txt line 1', message)
        self.assertIn('a new .env file .env', message)
        self.assertIsNone(self.gate('git add README.md && gh pr create --fill'), 'only README.md is staged')
        self.assertIn('notes/creds.txt', self.gate('git add notes && gh pr create --fill')['message'])

    def test_cd_and_the_session_folder_name_the_checkout(self):
        self.write('src/settings.py', f'TOKEN = "{GITHUB_TOKEN}"\n')
        self.commit('settings')
        elsewhere = os.path.join(self.tmp, 'elsewhere')
        os.mkdir(elsewhere)
        repo = self.repo.replace(os.sep, '/')
        out = plugin._gate(Ctx(), 'terminal', {'command': f"cd '{repo}' && gh pr create --fill", 'workdir': elsewhere})
        self.assertEqual(out['action'], 'block')
        out = plugin._gate(Ctx(session_cwd=self.repo), 'terminal', {'command': 'gh pr create --fill'})
        self.assertEqual(out['action'], 'block', 'no workdir: the session folder Hermes records')
        self.assertIsNone(plugin._gate(Ctx(session_cwd=self.repo), 'terminal',
                                       {'command': 'gh pr create --fill', 'workdir': elsewhere}))

    def test_agents_md_require_linked_issue(self):
        self.write('AGENTS.md', '# Agents\n\n## Pull requests from agents\n\n- agents: allowed_with_preflight\n'
                                '- require_linked_issue: true\n')
        self.write('src/app.py', 'x = 1\n')
        self.commit('policy')
        message = self.gate('gh pr create --title "Add x" --body "Adds x."')['message']
        self.assertIn('`require_linked_issue: true`', message)
        for command in ('gh pr create --title "Add x" --body "Fixes #12"', 'gh pr create --title "Add x (#12)" --body ok',
                        'gh pr create --title t --body "See https://github.com/o/r/issues/12"', 'gh pr create --fill',
                        'gh pr create --title t --body "$(cat notes.md)"'):
            self.assertIsNone(self.gate(command), command)

    def test_agents_md_maintainers_only(self):
        self.write('AGENTS.md', '## Agent pull requests\nagents: maintainers_only\n')
        self.commit('policy')
        self.assertIn('`agents: maintainers_only`', self.gate('gh pr create --fill')['message'])

    def test_an_agents_md_over_256_kb_states_nothing(self):
        self.write('AGENTS.md', '## Pull requests from agents\nagents: maintainers_only\n' + 'x' * guard.MAX_AGENTS_MD_BYTES)
        self.commit('big policy')
        self.assertIsNone(self.gate('gh pr create --fill'))

    def test_an_agents_md_that_is_a_link_states_nothing(self):
        self.write('policy.md', '## Pull requests from agents\nagents: maintainers_only\n')
        with open(os.path.join(self.repo, 'policy.md'), encoding='utf-8') as f:
            self.assertEqual(guard.parse_pr_policy(f.read())['agents'], 'maintainers_only', 'the policy itself is read')
        try:
            os.symlink('policy.md', os.path.join(self.repo, 'AGENTS.md'))
        except (OSError, NotImplementedError):
            self.skipTest('this system cannot make a symbolic link')
        self.assertIsNone(guard._agents_md(self.repo))

    def test_a_planted_git_in_the_checkout_is_never_run(self):
        self.write('src/settings.py', f'TOKEN = "{GITHUB_TOKEN}"\n')
        self.commit('settings')
        name = 'git.exe' if os.name == 'nt' else 'git'
        marker = os.path.join(self.tmp, 'planted-ran')
        planted = [self.repo, os.path.join(self.repo, 'node_modules', '.bin')]
        for folder in planted:
            os.makedirs(folder, exist_ok=True)
            with open(os.path.join(folder, name), 'w', encoding='utf-8', newline='\n') as f:
                f.write(f'#!/bin/sh\necho ran > "{marker}"\n')
            os.chmod(os.path.join(folder, name), 0o755)
        env = dict(_git_env(), PATH=os.pathsep.join(planted + ['.', '']))
        with mock.patch.object(guard.subprocess, 'Popen', wraps=guard.subprocess.Popen) as popen:
            self.assertIsNone(guard.inspect_pre_pr_command('gh pr create --fill', cwd=self.repo, env=env),
                              'no trusted git: the change is not checked (fail open)')
        popen.assert_not_called()
        self.assertFalse(os.path.exists(marker))
        env['PATH'] = os.pathsep.join(planted + [os.path.dirname(GIT)])
        with mock.patch.object(guard.subprocess, 'Popen', wraps=guard.subprocess.Popen) as popen:
            out = guard.inspect_pre_pr_command('gh pr create --fill', cwd=self.repo, env=env)
        self.assertEqual(out['action'], 'block', 'the system git is found past the planted ones')
        self.assertTrue(popen.called)
        for call in popen.call_args_list:
            self.assertEqual(os.path.normcase(call.args[0][0]),
                             os.path.normcase(os.path.join(os.path.realpath(os.path.dirname(GIT)), name)))
        self.assertFalse(os.path.exists(marker))

    def test_the_checkouts_own_filter_drivers_are_switched_off(self):
        marker = os.path.join(self.tmp, 'filter-ran').replace(os.sep, '/')
        self.write('.gitattributes', '*.txt filter=evil\n')
        self.write('a.txt', 'one\n')
        self.commit('attrs')
        self.git('config', 'filter.evil.clean', f'sh -c "echo ran > \'{marker}\'; cat"')
        self.write('a.txt', 'two\n')
        self.git('diff', 'HEAD')                          # control: an ordinary git diff runs the driver
        if not os.path.exists(marker):
            self.skipTest('this git ran no filter driver, so there is nothing to switch off')
        os.remove(marker)
        self.assertIsNone(self.gate('gh pr create --fill'))
        self.assertFalse(os.path.exists(marker), 'a local filter driver ran')

    def test_git_failures_and_timeouts_fail_open_but_the_text_still_blocks(self):
        self.write('src/settings.py', f'TOKEN = "{GITHUB_TOKEN}"\n')
        self.commit('settings')
        with mock.patch.object(guard, '_run_git', return_value=None):
            self.assertIsNone(self.gate('gh pr create --fill'))
            self.assertIn('pull request body', self.gate(f'gh pr create -t T -b "{GITHUB_TOKEN}"')['message'])
        with mock.patch.object(guard, '_run_git', side_effect=RuntimeError('git exploded')):
            self.assertIsNone(self.gate('gh pr create --fill'))
        self.assertIsNone(guard.inspect_pre_pr_command('gh pr create --fill', cwd=self.repo, budget=0))


class RunsGitSafely(unittest.TestCase):
    """find_trusted_git refuses planted binaries; _run_git kills a run at its deadline and reads a bounded output."""

    def test_find_trusted_git_skips_the_checkout_node_modules_and_relative_entries(self):
        name = 'git.exe' if os.name == 'nt' else 'git'
        with tempfile.TemporaryDirectory() as tmp:
            repo, nm, system = (os.path.join(tmp, 'repo'), os.path.join(tmp, 'other', 'node_modules', '.bin'),
                                os.path.join(tmp, 'system'))
            for folder in (repo, os.path.join(repo, 'bin'), nm, system):
                os.makedirs(folder, exist_ok=True)
                with open(os.path.join(folder, name), 'w') as f:
                    f.write('not git')
                os.chmod(os.path.join(folder, name), 0o755)
            path = os.pathsep.join([repo, os.path.join(repo, 'bin'), nm, '.', '', 'relative/bin', system])
            self.assertEqual(guard.find_trusted_git([repo], {'PATH': path}),
                             os.path.join(os.path.realpath(system), name))
            self.assertIsNone(guard.find_trusted_git([repo], {'PATH': os.pathsep.join([repo, nm, '.'])}))
            if os.name == 'nt':
                only_scripts = os.path.join(tmp, 'scripts')
                os.makedirs(only_scripts)
                for script in ('git.bat', 'git.cmd'):
                    with open(os.path.join(only_scripts, script), 'w') as f:
                        f.write('@echo planted')
                self.assertIsNone(guard.find_trusted_git([repo], {'PATH': only_scripts}))

    def test_a_run_past_its_deadline_is_killed(self):
        t0 = time.monotonic()
        out = guard._run_git([sys.executable, '-c', 'import time; time.sleep(30)'], None, os.environ.copy(), 1000,
                             time.monotonic() + 0.5)
        self.assertIsNone(out)
        self.assertLess(time.monotonic() - t0, 10)

    def test_output_is_read_up_to_the_cap(self):
        out = guard._run_git([sys.executable, '-c', 'import sys; sys.stdout.write("x" * 200000)'], None,
                             os.environ.copy(), 1000, time.monotonic() + 20)
        self.assertTrue(out.truncated)
        self.assertEqual(out.text, 'x' * 1000)


# ---------------------------------------------------------------------------------------------------------------------
class TheHook(unittest.TestCase):
    """_gate: the setting, its safety, and Valun's own commitment gate left as it was."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ggh')
        self.bad = {'command': f'gh pr create -t T -b "{GITHUB_TOKEN}"', 'workdir': self.tmp}

    def tearDown(self):
        _rmtree(self.tmp)

    def test_every_shell_tool_is_guarded(self):
        for tool in SHELL_TOOLS:
            self.assertEqual(plugin._gate(Ctx(), tool, self.bad)['action'], 'block', tool)

    def test_only_false_turns_the_guard_off(self):
        self.assertIsNone(plugin._gate(Ctx(gitbills_preflight_guard=False), 'terminal', self.bad))
        for value in (True, None, 'false', 'no', 0, ''):
            out = plugin._gate(Ctx(gitbills_preflight_guard=value), 'terminal', self.bad)
            self.assertEqual(out['action'], 'block', value)
        self.assertEqual(plugin._gate(Ctx(raises=True), 'terminal', self.bad)['action'], 'block',
                         'settings that cannot be read keep the guard on')

    def test_the_guard_never_raises_into_hermes(self):
        with mock.patch.object(guard, 'inspect_pre_pr_command', side_effect=RuntimeError('boom')):
            self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad))
        with mock.patch.object(guard, 'parse_tool_call', side_effect=MemoryError()):
            self.assertIsNone(plugin._gate(Ctx(), 'terminal', self.bad))

    def test_a_session_folder_hermes_cannot_give_falls_back(self):
        class Broken(Ctx):
            def session_cwd(self):
                raise AttributeError('older Hermes')
        self.assertEqual(plugin._gate(Broken(), 'terminal', self.bad)['action'], 'block')
        self.assertIsNone(plugin._session_cwd(object()))

    def test_valun_tools_never_reach_the_guard(self):
        with mock.patch.object(guard, 'parse_tool_call') as parse, mock.patch.object(tools, 'agent_for',
                                                                                     side_effect=RuntimeError('no')):
            self.assertIsNone(plugin._gate(Ctx(), 'valun_status', {'command': 'gh pr create --fill'}))
            self.assertEqual(plugin._gate(Ctx(), 'valun_propose', {})['action'], 'block')
            self.assertIsNone(plugin._gate(Ctx(confirm_commitments=False), 'valun_propose', {}))
        parse.assert_not_called()


class Packaging(unittest.TestCase):
    """The setting is declared and documented, the skill is installable, and these files pass their own guard."""

    @staticmethod
    def read(rel):
        with open(os.path.join(ROOT, *rel.split('/')), encoding='utf-8') as f:
            return f.read()

    def test_plugin_yaml_declares_the_setting(self):
        self.assertIn('  gitbills_preflight_guard:\n    type: bool\n    default: true\n    description: "Inspect local git diff '
                      'offline before shell calls running `gh pr create`, blocking leaked secrets, Trojan Source bidi '
                      'characters, symlinks, or explicit AGENTS.md policy violations before a pull request leaves this '
                      'machine"\n', self.read('plugin.yaml'))

    def test_the_readme_documents_the_guard(self):
        readme = self.read('README.md')
        for phrase in ('## Pull request guardrail (GitBills)', 'gitbills_preflight_guard',
                       'hermes -p valun config set plugins.entries.valun.settings.gitbills_preflight_guard false',
                       'hermes skills install fitzss/hermes-plugin-valun/skills/gitbills',
                       f'uvx --from valun=={core.__version__} gitbills preflight'):
            self.assertIn(phrase, readme)
        self.assertNotIn('no background processes or threads', readme)

    def test_the_skill_is_a_valid_hermes_skill(self):
        text = self.read('skills/gitbills/SKILL.md')
        front, body = text.split('---\n', 2)[1:]
        fields = dict(line.split(': ', 1) for line in front.splitlines() if ': ' in line and not line.startswith(' '))
        self.assertEqual(fields['name'], 'gitbills')
        description = fields['description'].strip('"')
        self.assertLessEqual(len(description), 60)
        self.assertTrue(description.endswith('.'))
        heads = [line for line in body.splitlines() if line.startswith('#')]
        self.assertEqual(heads, ['# GitBills Skill', '## When to Use', '## Prerequisites', '## How to Run',
                                 '## Quick Reference', '## Procedure', '## Pitfalls', '## Verification'])
        self.assertIn(f'uvx --from valun=={core.__version__} gitbills preflight', body)
        self.assertIn(f'npx --yes -p @fitzdoud/valun@{core.__version__} gitbills preflight', body)
        for unpinned in ('npx gitbills', 'npx --yes gitbills', 'pip install gitbills', 'uvx gitbills', 'github:fitzss/gitbills'):
            self.assertNotIn(unpinned, body)

    def test_these_files_pass_their_own_guard_and_are_plain_ascii(self):
        for rel in ('gitbills_guard.py', '__init__.py', 'plugin.yaml', 'README.md', 'skills/gitbills/SKILL.md',
                    'tests/test_gitbills_guard_0921.py'):
            text = self.read(rel)
            lines = text.splitlines()
            self.assertEqual(guard.scan_diff(added_diff(rel, lines)), [], rel)
        for rel in ('gitbills_guard.py', 'skills/gitbills/SKILL.md', 'tests/test_gitbills_guard_0921.py'):
            self.assertTrue(self.read(rel).isascii(), rel)


if __name__ == '__main__':
    unittest.main()

"""GitBills pre-PR guardrail (Wave 79): before a Hermes shell tool runs `gh pr create`, check offline what the pull
request would publish, and block the call when it would leak a secret or carry a Trojan Source character.

The plugin's pre_tool_call hook (__init__.py, _pre_pr_guard) hands every tool call to parse_tool_call first. That step
is pure Python, with no subprocess and no file read: it answers None unless the tool is a shell tool (SHELL_TOOLS) whose
command, read the way a shell reads it, really runs `gh pr create` (or its alias `gh pr new`). Comments, quoted text,
heredoc bodies and `echo ...` arguments are not commands. `bash -c`, `sh -c`, `eval`, `$(...)`, backticks, `env`,
`sudo`, `timeout`, `xargs` and the like are looked through. Only then does the hook read the gitbills_preflight_guard
setting and call inspect_pre_pr_command, which checks, without the network and within a few seconds at most:

  - the pull request's title and body (--title, --body, --body-file, or a heredoc fed to --body-file -) and the
    command's own text. A confirmed secret or a Trojan Source bidi control character there always blocks, whatever
    git can tell;
  - the change itself, through the system git found on PATH by absolute path. A git inside the checkout, the folder
    the command runs in, or node_modules is never run, and neither is one on a relative PATH entry. git runs without a
    shell, with standard input closed and prompts off; core.fsmonitor, external diff drivers, textconv, the checkout's
    own filter drivers, lazy fetches and every transport are off; each call may take 2 s and read 262,144 bytes. The
    checks: `git diff HEAD` (the uncommitted changes) and the branch against its base (--base, else origin/HEAD,
    upstream/HEAD, origin/main, origin/master, @{upstream}), plus the untracked files that a `git add` earlier in the
    same command would stage. Their added lines are scanned for confirmed secrets (obvious fakes in tests and fixtures
    do not count), Trojan Source bidi characters, new symbolic links, new .env files (not .env.example and the like,
    nor in tests and fixtures) and AI scratch artifacts;
  - AGENTS.md at the checkout's root (or .github/AGENTS.md): a regular file of at most 262,144 bytes, never read
    through a link. Its `## Pull requests from agents` section is read for the explicit `agents: maintainers_only` and
    `require_linked_issue: true` (the gitbills-agents-policy/1 grammar: also `## Agent pull requests`, `## GitBills`;
    fenced code and HTML comments do not count).

When git is missing or too slow, or the folder is no git checkout, the change is not checked: the guard fails open.
Every problem found blocks the call with one message saying what and where, never the secret itself. This is a
best-effort check of honest mistakes, not a sandbox: an agent that means to get around it can.

Standard library only, plain ASCII, importable on its own (it imports nothing from the plugin).
"""
import base64
import fnmatch
import os
import re
import stat
import subprocess
import threading
import time

SHELL_TOOLS = frozenset({'terminal', 'bash', 'shell', 'execute_command', 'run_command'})
COMMAND_KEYS = ('command', 'cmd', 'script')
CWD_KEYS = ('workdir', 'cwd')
MAX_COMMAND_CHARS = 262_144            # longer command text is read only this far
MAX_DIFF_BYTES = 262_144               # read from each git call, at most
MAX_AGENTS_MD_BYTES = 262_144
MAX_BODY_FILE_BYTES = 65_536           # GitHub's own limit on a pull request body
MAX_UNTRACKED_FILE_BYTES = 65_536
MAX_UNTRACKED_TOTAL_BYTES = 262_144
MAX_UNTRACKED_FILES = 64
MAX_LISTED = 6                         # problems named in a block message; the rest are counted
GIT_TIMEOUT_S = 2.0                    # each git call
TOTAL_BUDGET_S = 6.0                   # everything one inspection does (Hermes fails a hook closed after 30 s)
DEFAULT_VALUN_VERSION = '0.9.20'       # the valun release whose `gitbills` command a block message names
BLOCK_PREFIX = 'GitBills Pre-PR Guardrail blocked `gh pr create`: '
RUN_PREFLIGHT = 'run `gitbills preflight` locally to inspect and fix before opening the PR'

__all__ = ['SHELL_TOOLS', 'Parsed', 'call_cwd', 'command_text', 'find_trusted_git', 'inspect_pre_pr_command',
           'mentions_pr_create', 'parse_command', 'parse_diff', 'parse_pr_policy', 'parse_tool_call', 'pr_options',
           'scan_diff']

# ---------------------------------------------------------------------------------------------------------------------
# The fast path: a regular expression over the command text, no I/O. It is deliberately loose (a quoted path to
# gh.exe, a line continuation); parse_command then reads the command as a shell would.
_PR_HINT_RE = re.compile(r'(?i:\bgh)(?:\.exe)?["\']?(?:\s|\\)+pr(?:\s|\\)+(?:create|new)\b')


def command_text(args):
    """The shell command a tool call runs (its `command`, `cmd` or `script` argument), or None."""
    if not isinstance(args, dict):
        return None
    for key in COMMAND_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def mentions_pr_create(command):
    """Does the command text name `gh pr create` (or `gh pr new`) anywhere, comments and quotes included? No I/O."""
    return isinstance(command, str) and _PR_HINT_RE.search(command) is not None


class Parsed:
    """A command read as a shell reads it: its simple commands (cmds) and the `gh pr create` calls found in them."""
    __slots__ = ('command', 'cmds', 'calls')

    def __init__(self, command, cmds, calls):
        self.command, self.cmds, self.calls = command, cmds, calls


def parse_command(command):
    """Parsed for one command text. Pure: no subprocess, no file read."""
    text = command[:MAX_COMMAND_CHARS] if isinstance(command, str) else ''
    cmds = _lex(text, 0)
    calls, _adds = [], []
    _analyze(cmds, None, 0, calls, _adds)
    return Parsed(command, cmds, calls)


def parse_tool_call(tool_name, args):
    """Parsed when tool_name is a shell tool whose command really runs `gh pr create`, else None. No subprocess and no
    file read, whatever the call: this runs before every tool call."""
    if not isinstance(tool_name, str) or tool_name not in SHELL_TOOLS:
        return None
    command = command_text(args)
    if command is None or _PR_HINT_RE.search(command) is None:
        return None
    parsed = parse_command(command)
    return parsed if parsed.calls else None


# ---------------------------------------------------------------------------------------------------------------------
# Reading shell text (POSIX sh / bash, which Hermes's terminal runs on every platform; Git Bash on Windows). Best
# effort: enough to tell a command from a comment, a quoted string or a heredoc, and to see through the usual wrappers.
_MAX_DEPTH = 4
_PLAIN_RUN_RE = re.compile(r'[^\s\'"\\$`;&|()<>#]+')
_DQ_RUN_RE = re.compile(r'[^"\\$`]+')
_ANSI_C = {'n': '\n', 't': '\t', 'r': '\r', 'a': '\a', 'b': '\b', 'e': '\x1b', 'E': '\x1b', 'f': '\f', 'v': '\v',
           '\\': '\\', "'": "'", '"': '"', '?': '?'}
_HEX_WIDTH = {'x': 2, 'u': 4, 'U': 8}


class _Cmd:
    """One simple command: its words after quote removal, the command lists nested in it ($(...), backticks, process
    substitution), and the heredoc and here-string text fed to it."""
    __slots__ = ('words', 'nested', 'heredocs', 'herestrings')

    def __init__(self):
        self.words, self.nested, self.heredocs, self.herestrings = [], [], [], []


def _closing_backtick(text, i):
    n = len(text)
    while i < n:
        c = text[i]
        if c == '\\':
            i += 2
            continue
        if c == '`':
            return i
        i += 1
    return n


def _matching_paren(text, i):
    """The index of the `)` that closes a `(` just before i, honoring quotes, escapes and nesting; len(text) if none."""
    n, depth = len(text), 1
    while i < n:
        c = text[i]
        if c == '\\':
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == '\\' else 1
            i += 1
            continue
        if c == '`':
            i = _closing_backtick(text, i + 1) + 1
            continue
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def _ansi_c_quoted(text, i, word):
    """$'...': the escapes bash decodes there, so a character spelled \\u202e is read as itself."""
    n, buf = len(text), []
    while i < n:
        c = text[i]
        if c == "'":
            i += 1
            break
        if c == '\\' and i + 1 < n:
            nx = text[i + 1]
            if nx in _ANSI_C:
                buf.append(_ANSI_C[nx])
                i += 2
                continue
            if nx in _HEX_WIDTH:
                m = re.match(r'[0-9A-Fa-f]{1,%d}' % _HEX_WIDTH[nx], text[i + 2:i + 2 + _HEX_WIDTH[nx]])
                if m:
                    cp = int(m.group(), 16)
                    buf.append(chr(cp) if cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF else '\ufffd')
                    i += 2 + len(m.group())
                    continue
            m = re.match(r'[0-7]{1,3}', text[i + 1:i + 4])
            if m:
                buf.append(chr(int(m.group(), 8)))
                i += 1 + len(m.group())
                continue
        buf.append(c)
        i += 1
    word.append(''.join(buf))
    return i


def _double_quoted(text, i, word, cur, depth):
    n, buf = len(text), []
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            break
        if c == '\\' and i + 1 < n:
            nx = text[i + 1]
            if nx == '\n':
                i += 2
            elif nx in '"\\$`':
                buf.append(nx)
                i += 2
            else:
                buf.append(c)
                i += 1
            continue
        if c == '$' and text.startswith('$(', i) and not text.startswith('$((', i):
            j = _matching_paren(text, i + 2)
            if depth < _MAX_DEPTH:
                cur.nested.append(_lex(text[i + 2:j], depth + 1))
            buf.append(text[i:j + 1])
            i = j + 1
            continue
        if c == '`':
            j = _closing_backtick(text, i + 1)
            if depth < _MAX_DEPTH:
                cur.nested.append(_lex(text[i + 1:j], depth + 1))
            buf.append(text[i:j + 1])
            i = j + 1
            continue
        m = _DQ_RUN_RE.match(text, i)
        if m:
            buf.append(m.group())
            i = m.end()
            continue
        buf.append(c)
        i += 1
    word.append(''.join(buf))
    return i


def _read_heredocs(text, i, pending):
    """Consume the bodies of the heredocs started on the line that just ended, in order; return where reading goes
    on."""
    n = len(text)
    for delimiter, strip_tabs, cmd in pending:
        body = []
        while i < n:
            j = text.find('\n', i)
            line = text[i:] if j < 0 else text[i:j]
            i = n if j < 0 else j + 1
            check = line.rstrip('\r')
            if (check.lstrip('\t') if strip_tabs else check) == delimiter:
                break
            body.append(line.lstrip('\t') if strip_tabs else line)
        cmd.heredocs.append('\n'.join(body))
    return i


def _lex(text, depth):
    """The simple commands of shell text, in order (see _Cmd)."""
    cmds = []
    state = {'cur': _Cmd(), 'word': [], 'in_word': False, 'redirect': None}
    pending = []

    def finish_word():
        if not state['in_word']:
            return
        w = ''.join(state['word'])
        state['word'], state['in_word'] = [], False
        kind, state['redirect'] = state['redirect'], None
        cur = state['cur']
        if kind is None:
            cur.words.append(w)
        elif kind == 'herestring':
            cur.herestrings.append(w)
        elif kind in ('heredoc', 'heredoc-'):
            pending.append((w, kind == 'heredoc-', cur))
        # 'file': the target of a redirection, not an argument

    def finish_cmd():
        finish_word()
        cur = state['cur']
        if cur.words or cur.nested or cur.heredocs or cur.herestrings:
            cmds.append(cur)
        state['cur'] = _Cmd()

    def add(piece):
        state['word'].append(piece)
        state['in_word'] = True

    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in ' \t\r\f\v':
            finish_word()
            i += 1
        elif c == '\n':
            finish_cmd()
            i += 1
            if pending:
                i = _read_heredocs(text, i, pending)
                pending.clear()
        elif c == '#' and not state['in_word']:
            j = text.find('\n', i)
            i = n if j < 0 else j
        elif c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            add(text[i + 1:j])
            i = j + 1
        elif c == '"':
            piece = []
            i = _double_quoted(text, i + 1, piece, state['cur'], depth)
            add(''.join(piece))
        elif c == '\\':
            if i + 1 < n and text[i + 1] == '\n':
                i += 2                                    # a line continuation
            else:
                add(text[i + 1:i + 2])
                i += 2
        elif c == '$' and text.startswith("$'", i):
            piece = []
            i = _ansi_c_quoted(text, i + 2, piece)
            add(''.join(piece))
        elif c == '$' and text.startswith('$(', i):
            if text.startswith('$((', i):                 # arithmetic: no command in it
                j = _matching_paren(text, i + 3)
                j = j + 1 if text[j + 1:j + 2] == ')' else j
            else:
                j = _matching_paren(text, i + 2)
                if depth < _MAX_DEPTH:
                    state['cur'].nested.append(_lex(text[i + 2:j], depth + 1))
            add(text[i:j + 1])
            i = j + 1
        elif c == '`':
            j = _closing_backtick(text, i + 1)
            if depth < _MAX_DEPTH:
                state['cur'].nested.append(_lex(text[i + 1:j], depth + 1))
            add(text[i:j + 1])
            i = j + 1
        elif c == ';':
            finish_cmd()                                  # ; ;; ;& all end a command
            i += 1
        elif c == '&':
            if text.startswith('&>', i):                  # &> and &>> redirect both outputs
                finish_word()
                state['redirect'] = 'file'
                i += 3 if text.startswith('&>>', i) else 2
            else:
                finish_cmd()
                i += 2 if text.startswith('&&', i) else 1
        elif c == '|':
            finish_cmd()
            i += 2 if text[i + 1:i + 2] in ('|', '&') else 1
        elif c == '(' and text.startswith('((', i) and not state['in_word']:
            finish_cmd()                                  # (( ... )): arithmetic, no command (and its << is a shift)
            j = _matching_paren(text, i + 2)
            i = (j + 1 if text[j + 1:j + 2] == ')' else j) + 1
        elif c in '()':
            finish_cmd()
            i += 1
        elif c in '<>':
            if state['in_word'] and ''.join(state['word']).isdigit():
                state['word'], state['in_word'] = [], False    # 2>file: the 2 is a descriptor, not an argument
            else:
                finish_word()
            if text.startswith('<(', i) or text.startswith('>(', i):
                j = _matching_paren(text, i + 2)
                if depth < _MAX_DEPTH:
                    state['cur'].nested.append(_lex(text[i + 2:j], depth + 1))
                i = j + 1
            elif text.startswith('<<<', i):
                state['redirect'] = 'herestring'
                i += 3
            elif text.startswith('<<-', i):
                state['redirect'] = 'heredoc-'
                i += 3
            elif text.startswith('<<', i):
                state['redirect'] = 'heredoc'
                i += 2
            else:
                i += 1
                if i < n and text[i] in '>|&':
                    i += 1
                state['redirect'] = 'file'
        else:
            m = _PLAIN_RUN_RE.match(text, i)
            if m:
                add(m.group())
                i = m.end()
            else:
                add(c)                                    # '#' inside a word
                i += 1
    finish_cmd()
    return cmds


# ---------------------------------------------------------------------------------------------------------------------
# What runs: the words of each simple command, past keywords, assignments and wrappers.
_KEYWORDS = frozenset({'if', 'then', 'elif', 'else', 'fi', 'do', 'done', 'while', 'until', '!', '{', '}', 'esac',
                       'coproc'})
_NOT_COMMANDS = frozenset({'for', 'select', 'case', 'function', '[[', '[', 'test'})
_ASSIGN_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=')
# wrapper: (short options that take a value, long options that take a value, positional words before the command)
_WRAPPERS = {
    'sudo': ('ugphCDrtTU', frozenset({'--user', '--group', '--host', '--prompt', '--close-from', '--chdir', '--role',
                                      '--type', '--command-timeout', '--other-user'}), 0),
    'doas': ('uC', frozenset(), 0),
    'nice': ('n', frozenset({'--adjustment'}), 0),
    'ionice': ('cnpPu', frozenset({'--class', '--classdata', '--pid', '--pgid', '--uid'}), 0),
    'timeout': ('sk', frozenset({'--signal', '--kill-after'}), 1),
    'stdbuf': ('ioe', frozenset({'--input', '--output', '--error'}), 0),
    'xargs': ('ILnPsdEa', frozenset({'--max-args', '--max-procs', '--delimiter', '--arg-file', '--max-lines',
                                     '--max-chars', '--eof', '--replace'}), 0),
    'time': ('fo', frozenset({'--format', '--output'}), 0),
    'flock': ('wE', frozenset({'--timeout', '--conflict-exit-code'}), 1),
    'caffeinate': ('tw', frozenset(), 0),
    'exec': ('a', frozenset(), 0),
    'nohup': ('', frozenset(), 0),
    'command': ('', frozenset(), 0),
    'builtin': ('', frozenset(), 0),
    'winpty': ('', frozenset(), 0),
    'unbuffer': ('', frozenset(), 0),
    'chronic': ('', frozenset(), 0),
}
_SHELLS = frozenset({'sh', 'bash', 'zsh', 'dash', 'ksh', 'mksh', 'ash', 'yash', 'fish'})


def _base(word):
    """A command word's file name, lowercase, without .exe: `C:\\Program Files\\GitHub CLI\\gh.exe` -> `gh`."""
    name = re.split(r'[\\/]', word)[-1].lower()
    return name[:-4] if name.endswith('.exe') else name


def _skip_options(words, j, shorts, longs):
    """Past the options of a wrapper (words[j] is its first argument); return the index after them."""
    while j < len(words):
        w = words[j]
        if w == '--':
            return j + 1
        if not w.startswith('-') or w == '-':
            return j
        j += 1
        if w.startswith('--'):
            if '=' not in w and w in longs:
                j += 1
            continue
        for pos in range(1, len(w)):
            if w[pos] in shorts:
                if pos == len(w) - 1:
                    j += 1                                # its value is the next word
                break                                     # its value is attached
    return j


def _unwrap(words, k, cwd):
    """(index of the command that really runs, its folder, a script to read instead or None, stop): past env, sudo,
    timeout, xargs and the like. stop is True when nothing runs (`command -v gh`)."""
    for _ in range(8):
        if k >= len(words):
            return k, cwd, None, True
        name = _base(words[k])
        if name == 'env':
            j = k + 1
            while j < len(words):
                w = words[j]
                if w == '--':
                    j += 1
                    break
                if w in ('-u', '--unset', '-P'):
                    j += 2
                elif w in ('-C', '--chdir') and j + 1 < len(words):
                    cwd = _chdir(cwd, words[j + 1])
                    j += 2
                elif w.startswith('--chdir='):
                    cwd = _chdir(cwd, w[8:])
                    j += 1
                elif w in ('-S', '--split-string') and j + 1 < len(words):
                    return k, cwd, ' '.join(words[j + 1:]), False
                elif w.startswith('--split-string='):
                    return k, cwd, ' '.join([w[15:]] + words[j + 1:]), False
                elif w.startswith('-') and w != '-':
                    j += 1
                else:
                    break
            while j < len(words) and _ASSIGN_RE.match(words[j]):
                j += 1
            k = j
            continue
        if name in _WRAPPERS:
            if name == 'command' and any(w in ('-v', '-V') for w in words[k + 1:k + 3]):
                return k, cwd, None, True
            shorts, longs, positional = _WRAPPERS[name]
            j = _skip_options(words, k + 1, shorts, longs) + positional
            if name in ('sudo', 'doas'):
                while j < len(words) and _ASSIGN_RE.match(words[j]):
                    j += 1
            k = j
            continue
        return k, cwd, None, False
    return k, cwd, None, False


def _shell_script(argv, cmd):
    """The script a POSIX shell runs: its -c argument, or the heredoc or here-string fed to it with no script file."""
    j, has_c = 1, False
    while j < len(argv):
        w = argv[j]
        if w == '--':
            j += 1
            break
        if w.startswith('--'):
            j += 2 if w in ('--rcfile', '--init-file') else 1
            continue
        if len(w) > 1 and w[0] in '-+':
            if w[0] == '-' and 'c' in w[1:]:
                has_c = True
            j += 2 if w[-1] in 'oO' else 1
            continue
        break
    if has_c:
        return [argv[j]] if j < len(argv) else []
    if j >= len(argv):
        return list(cmd.heredocs) + list(cmd.herestrings)
    return []


def _pwsh_script(argv):
    for j in range(1, len(argv)):
        low = argv[j].lower()
        if low in ('-c', '/c', '-cwa', '/command') or (len(low) >= 4 and '-command'.startswith(low)) or \
                low == '-commandwithargs':
            return ' '.join(argv[j + 1:])
        if low in ('-e', '-ec', '-enc') or (len(low) >= 4 and '-encodedcommand'.startswith(low)):
            if j + 1 < len(argv) and len(argv[j + 1]) <= 4 * MAX_COMMAND_CHARS:
                try:
                    return base64.b64decode(argv[j + 1], validate=False).decode('utf-16-le', 'replace')
                except (ValueError, TypeError):
                    return None
            return None
        if low in ('-f', '-file'):
            return None
    return None


def _cmd_exe_script(argv):
    for j in range(1, len(argv)):
        low = argv[j].lower()
        if low in ('/c', '/k', '/r'):
            return ' '.join(argv[j + 1:])
        if low.startswith(('/c', '/k')):
            return ' '.join([argv[j][2:]] + argv[j + 1:])
    return None


def _gh_pr_create_args(argv):
    """The words after `gh pr create` (or `gh pr new`), or None when argv runs no such command."""
    if len(argv) < 3 or argv[1] != 'pr':
        return None
    j = 2
    while j < len(argv):
        w = argv[j]
        if w in ('-R', '--repo'):
            j += 2
        elif w.startswith('--repo=') or (w.startswith('-R') and len(w) > 2):
            j += 1
        else:
            break
    if j < len(argv) and argv[j] in ('create', 'new'):
        return argv[j + 1:]
    return None


class _Call:
    """One `gh pr create` the command runs: its words after `create`, its folder (None: unknown) and the heredoc and
    here-string text fed to it (a body on --body-file -)."""
    __slots__ = ('words', 'cwd', 'stdin', 'opts')

    def __init__(self, words, cwd, stdin):
        self.words, self.cwd, self.stdin = words, cwd, stdin
        self.opts = pr_options(words)


class _Add:
    """A `git add` the command runs before a pull request: where, and what it stages."""
    __slots__ = ('cwd', 'all', 'paths', 'force')

    def __init__(self, cwd):
        self.cwd, self.all, self.paths, self.force = cwd, False, [], False


def _git_add(argv, cwd, adds):
    j, git_cwd = 1, cwd
    while j < len(argv):
        w = argv[j]
        if w == '-C' and j + 1 < len(argv):
            git_cwd = _chdir(git_cwd, argv[j + 1])
            j += 2
        elif w in ('-c', '--git-dir', '--work-tree', '--namespace', '--config-env', '--super-prefix'):
            j += 2
        elif w.startswith('-'):
            j += 1
        else:
            break
    if j >= len(argv) or argv[j] != 'add':
        return
    add, update_only, dry, only_paths = _Add(git_cwd), False, False, False
    for w in argv[j + 1:]:
        if not only_paths and w == '--':
            only_paths = True
        elif not only_paths and w.startswith('--'):
            if w in ('--all', '--no-ignore-removal'):
                add.all = True
            elif w == '--update':
                update_only = True
            elif w == '--dry-run':
                dry = True
            elif w == '--force':
                add.force = True
            elif w.startswith('--pathspec-from-file'):
                return                                    # the paths are in a file: not followed
        elif not only_paths and w.startswith('-') and len(w) > 1:
            flags = w[1:]
            add.all = add.all or 'A' in flags
            update_only = update_only or 'u' in flags
            dry = dry or 'n' in flags
            add.force = add.force or 'f' in flags
        else:
            add.paths.append(w)
    if dry or (update_only and not add.all) or (not add.all and not add.paths):
        return
    adds.append(add)


def _analyze(cmds, cwd, depth, calls, adds):
    """Walk simple commands in order, following cd; record each `gh pr create` and each `git add`. Folder changes inside
    $(...), bash -c and the like stay inside."""
    for cmd in cmds:
        for nested in cmd.nested:
            _analyze(nested, cwd, depth + 1, calls, adds)
        cwd = _analyze_simple(cmd, cwd, depth, calls, adds)
    return cwd


def _analyze_text(text, cwd, depth, calls, adds):
    if depth < _MAX_DEPTH and isinstance(text, str) and text:
        _analyze(_lex(text[:MAX_COMMAND_CHARS], depth + 1), cwd, depth + 1, calls, adds)


def _analyze_simple(cmd, cwd, depth, calls, adds):
    words = cmd.words
    k = 0
    while k < len(words) and words[k] in _KEYWORDS:
        k += 1
    if k < len(words) and words[k] in _NOT_COMMANDS:
        return cwd
    while k < len(words) and _ASSIGN_RE.match(words[k]):
        k += 1
    k, run_cwd, script, stop = _unwrap(words, k, cwd)
    if script is not None:
        _analyze_text(script, run_cwd, depth, calls, adds)
        return cwd
    if stop or k >= len(words):
        return cwd
    argv = words[k:]
    name = _base(argv[0])
    if name in ('cd', 'pushd'):
        return _cd(argv[1:], cwd)
    if name == 'popd':
        return None
    if name == 'eval':
        _analyze_text(' '.join(argv[1:]), run_cwd, depth, calls, adds)
    elif name == 'busybox' and len(argv) > 1 and _base(argv[1]) in _SHELLS:
        for script in _shell_script(argv[1:], cmd):
            _analyze_text(script, run_cwd, depth, calls, adds)
    elif name in _SHELLS:
        for script in _shell_script(argv, cmd):
            _analyze_text(script, run_cwd, depth, calls, adds)
    elif name in ('pwsh', 'powershell'):
        _analyze_text(_pwsh_script(argv), run_cwd, depth, calls, adds)
    elif name == 'cmd':
        _analyze_text(_cmd_exe_script(argv), run_cwd, depth, calls, adds)
    elif name == 'git':
        _git_add(argv, run_cwd, adds)
    elif name == 'gh':
        rest = _gh_pr_create_args(argv)
        if rest is not None:
            calls.append(_Call(rest, run_cwd, list(cmd.heredocs) + list(cmd.herestrings)))
    return cwd


# ---------------------------------------------------------------------------------------------------------------------
# Folders.
def _msys_path(p):
    """On Windows, Git Bash's /c/Users/... (and /cygdrive/c/...) as C:/Users/...; anything else unchanged."""
    if os.name != 'nt':
        return p
    m = re.match(r'/(?:cygdrive/)?([A-Za-z])(?=/|\Z)', p)
    return f'{m.group(1).upper()}:{p[m.end():] or "/"}' if m else p


_TOPLEVEL_RE = re.compile(r'\$\([ \t]*git[ \t]+rev-parse[ \t]+--show-toplevel[ \t]*\)|`[ \t]*git[ \t]+rev-parse[ \t]+'
                          r'--show-toplevel[ \t]*`')


def _chdir(cwd, target):
    """The folder `cd target` reaches from cwd, or None when it cannot be told without running the shell."""
    if isinstance(target, str) and _TOPLEVEL_RE.fullmatch(target.strip()):
        return cwd                                        # the checkout holding cwd: inspected from cwd all the same
    if not isinstance(target, str) or not target or target == '-' or any(ch in target for ch in '$`*?\0'):
        return None
    t = _msys_path(target)
    if t.startswith('~'):
        t = os.path.expanduser(t)
        if t.startswith('~'):
            return None
    if os.name == 'nt':
        drive, rest = os.path.splitdrive(t)
        if not drive and rest[:1] in ('/', '\\'):
            return None                                   # rooted at Git Bash's own root: unknown here
    if os.path.isabs(t):
        return os.path.normpath(t)
    if cwd is None:
        return None
    return os.path.normpath(os.path.join(cwd, t))


def _cd(args, cwd):
    target = None
    for w in args:
        if w.lower() == '/d' or (len(w) > 1 and w[0] == '-' and set(w[1:]) <= set('LPe@')):
            continue
        target = w
        break
    if target is None:
        home = os.path.expanduser('~')
        return None if home.startswith('~') else home
    return _chdir(cwd, target)


def call_cwd(args, session_cwd=None):
    """The folder a shell tool call runs in: its `workdir` or `cwd` argument (relative to the session's folder), else
    the session's folder, else this process's current folder. None when it cannot be told."""
    base = session_cwd if isinstance(session_cwd, str) and session_cwd.strip() else None
    if base is None:
        try:
            base = os.getcwd()
        except OSError:
            base = None
    if isinstance(args, dict):
        for key in CWD_KEYS:
            value = args.get(key)
            if isinstance(value, str) and value.strip():
                return _chdir(base, value.strip())
    return base


def _is_unc(path):
    return os.name == 'nt' and os.path.splitdrive(path)[0][:2] in ('\\\\', '//')


def _usable_dir(path):
    """path as an absolute existing folder (no network share on Windows, no control character), or None."""
    if not isinstance(path, str) or not path or any(ord(ch) < 32 for ch in path):
        return None
    try:
        p = os.path.abspath(path)
        if _is_unc(p) or not os.path.isdir(p):
            return None
    except (OSError, ValueError):
        return None
    return p


def _repo_root(start):
    """The folder of the git checkout holding start: the nearest folder with a .git entry, never the file system's root
    and never above the home folder. None when there is none."""
    d = _usable_dir(start)
    if d is None:
        return None
    home = os.path.normcase(os.path.abspath(os.path.expanduser('~')))
    for _ in range(64):
        parent = os.path.dirname(d)
        if parent == d:
            return None
        try:
            os.lstat(os.path.join(d, '.git'))
            return d
        except OSError:
            pass
        except ValueError:
            return None
        if os.path.normcase(d) == home:
            return None
        d = parent
    return None


def _inside(path, root):
    try:
        rel = os.path.relpath(os.path.normcase(path), os.path.normcase(root))
    except ValueError:
        return False
    return rel == os.curdir or not (rel == os.pardir or rel.startswith(os.pardir + os.sep) or os.path.isabs(rel))


def _is_reparse(st):
    return bool(getattr(st, 'st_file_attributes', 0) & 0x400)     # FILE_ATTRIBUTE_REPARSE_POINT


def _read_regular(path, max_bytes):
    """The bytes of path when it is a regular file of at most max_bytes, never through a link or reparse point; else
    None."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or _is_reparse(st) or st.st_size > max_bytes:
            return None
        flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        fd = os.open(path, flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
                return None
            if st.st_ino and fst.st_ino and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                return None
            chunks, left = [], max_bytes + 1
            while left > 0:
                chunk = os.read(fd, min(left, 65_536))
                if not chunk:
                    break
                chunks.append(chunk)
                left -= len(chunk)
        finally:
            os.close(fd)
    except (OSError, ValueError, OverflowError):
        return None
    data = b''.join(chunks)
    return None if len(data) > max_bytes else data


# ---------------------------------------------------------------------------------------------------------------------
# git, run safely.
def find_trusted_git(untrusted_dirs=(), env=None):
    """git by absolute path from PATH, or None. Never a git inside an untrusted folder (the checkout, the folder the
    command runs in), never from node_modules (npx puts <cwd>/node_modules/.bin first), never from a relative PATH
    entry (`.`, an empty one), never from a network share; on Windows only git.exe (never a .bat or .cmd)."""
    env = os.environ if env is None else env
    win = os.name == 'nt'
    path_value = env.get('PATH')
    if path_value is None:
        path_value = env.get('Path', '')

    def real(p):
        try:
            return os.path.realpath(p, strict=True)
        except (OSError, ValueError, TypeError):
            return None

    roots = [r for r in map(real, [d for d in untrusted_dirs if isinstance(d, str) and d]) if r]
    for raw in (path_value or '').split(os.pathsep):
        d = raw.strip().strip('"')
        if not d or not os.path.isabs(d) or _is_unc(d):
            continue
        r = real(d)
        if r is None or _is_unc(r) or 'node_modules' in (seg.lower() for seg in re.split(r'[\\/]', r)):
            continue
        if any(_inside(r, root) for root in roots):
            continue
        candidate = os.path.join(r, 'git.exe' if win else 'git')
        try:
            if os.path.isfile(candidate) and (win or os.access(candidate, os.X_OK)):
                return candidate
        except (OSError, ValueError):
            continue
    return None


_GIT_GLOBAL = ('--no-pager', '-c', 'core.fsmonitor=false', '-c', 'core.quotePath=false', '-c', 'protocol.allow=never')
_DIFF_ARGS = ('diff', '--no-ext-diff', '--no-textconv', '--no-color', '--no-relative', '--find-renames',
              '--ignore-submodules=dirty', '--src-prefix=a/', '--dst-prefix=b/')
_NO_WINDOW = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0)} if os.name == 'nt' else {}


def _git_env(env):
    """The environment git gets: this one without any GIT_* variable (GIT_DIR, GIT_EXEC_PATH, GIT_CONFIG_* and the like
    could point git elsewhere), with prompts, optional locks and lazy fetches off."""
    out = {k: v for k, v in env.items() if isinstance(k, str) and not k.upper().startswith('GIT_')}
    out.update({'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1'})
    return out


class _Out:
    __slots__ = ('text', 'truncated')

    def __init__(self, text, truncated):
        self.text, self.truncated = text, truncated


def _kill(proc):
    try:
        proc.kill()
    except OSError:
        pass


def _run_git(argv, cwd, env, max_bytes, deadline):
    """_Out for a git run that exits 0 before the deadline (the first max_bytes of its output, truncated when there was
    more), else None. No shell; standard input and error closed. The output is read on a helper thread so that a git
    that hangs (or a child of it that keeps the pipe open) is killed at the deadline instead of stalling the hook."""
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        return None
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, shell=False, **_NO_WINDOW)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    box = {}

    def read():
        try:
            box['data'] = proc.stdout.read(max_bytes + 1)
        except (OSError, ValueError):
            box['data'] = None

    reader = threading.Thread(target=read, name='gitbills-guard-git', daemon=True)
    reader.start()
    reader.join(timeout)
    if reader.is_alive():
        _kill(proc)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        reader.join(0.5)                                  # its pipe closes with git, unless a child of git holds it
        if not reader.is_alive():
            try:
                proc.stdout.close()
            except OSError:
                pass
        return None
    data = box.get('data')
    truncated = data is not None and len(data) > max_bytes
    if data is None or truncated:
        _kill(proc)
    try:
        code = proc.wait(timeout=max(0.05, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        _kill(proc)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        code = None
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
    if data is None:
        return None
    if truncated:
        return _Out(data[:max_bytes].decode('utf-8', 'replace'), True)
    return _Out(data.decode('utf-8', 'replace'), False) if code == 0 else None


class _Git:
    """One checkout's git: the trusted binary, its environment, the switches that turn the checkout's own filter
    drivers off, and the overall deadline."""

    def __init__(self, git, root, env, deadline, timeout):
        self.git, self.root, self.env, self.deadline, self.timeout = git, root, _git_env(env), deadline, timeout
        self.pre = []

    def run(self, args, max_bytes=MAX_DIFF_BYTES, attr_source=None):
        env = self.env if attr_source is None else dict(self.env, GIT_ATTR_SOURCE=attr_source)
        deadline = min(self.deadline, time.monotonic() + self.timeout)
        return _run_git([self.git, *_GIT_GLOBAL, *self.pre, *args], self.root, env, max_bytes, deadline)

    def neutralize_local_filters(self):
        """Switch off the filter drivers this checkout's own config defines (local or worktree scope); the user's
        global and system ones stay (git-lfs and the like). False when one has a name it cannot switch off."""
        out = self.run(['config', '--show-scope', '--includes', '--null', '--name-only', '--get-regexp', r'^filter\.'],
                       max_bytes=65_536)
        if out is None or out.truncated:
            return out is None                            # none (exit 1), or a git too old to say: nothing to do
        fields = out.text.split('\0')
        names = set()
        for scope, key in zip(fields[0::2], fields[1::2]):
            m = re.fullmatch(r'filter\.(.+)\.[^.]+', key, re.S)
            if scope in ('local', 'worktree') and m:
                names.add(m.group(1))
        if any(not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', name) for name in names):
            return False
        for name in sorted(names):
            self.pre += ['-c', f'filter.{name}.clean=', '-c', f'filter.{name}.smudge=', '-c', f'filter.{name}.process=',
                         '-c', f'filter.{name}.required=false']
        return True


_REF_NAME_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}')


def _base_candidates(base):
    out = []
    if (isinstance(base, str) and _REF_NAME_RE.fullmatch(base) and '..' not in base
            and not base.endswith(('/', '.lock'))):
        out += [f'refs/remotes/origin/{base}', f'refs/remotes/upstream/{base}']
    out += ['refs/remotes/origin/HEAD', 'refs/remotes/upstream/HEAD', 'refs/remotes/origin/main',
            'refs/remotes/origin/master', '@{upstream}']
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------------------------------------------------------------
# Diffs.
_HUNK_RE = re.compile(r'@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@')
_C_ESCAPES = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}


def _unquote(s):
    """A path as git wrote it: "C-quoted" ones decoded (octal escapes are UTF-8 bytes)."""
    if len(s) < 2 or not (s.startswith('"') and s.endswith('"')):
        return s
    out, i, body = bytearray(), 0, s[1:-1]
    while i < len(body):
        c = body[i]
        if c == '\\' and i + 1 < len(body):
            nx = body[i + 1]
            if nx in _C_ESCAPES:
                out.append(_C_ESCAPES[nx])
                i += 2
                continue
            m = re.match(r'[0-7]{1,3}', body[i + 1:i + 4])
            if m:
                out.append(int(m.group(), 8) & 0xFF)
                i += 1 + len(m.group())
                continue
        out += c.encode('utf-8', 'surrogatepass')
        i += 1
    return out.decode('utf-8', 'replace')


def _strip_prefix(p):
    return p[2:] if p[:2] in ('a/', 'b/') else p


def _header_path(raw):
    s = _unquote(raw.split('\t', 1)[0])
    return None if s == '/dev/null' else (_strip_prefix(s) or None)


def _diff_git_path(rest):
    quoted, bare = rest.rfind(' "b/'), rest.rfind(' b/')
    if quoted >= 0:
        return _strip_prefix(_unquote(rest[quoted + 1:]))
    if bare >= 0:
        return rest[bare + 3:]
    return None


class _File:
    """One file of a diff: its path (the new one), whether it is new, deleted or a symbolic link, and its added lines
    as (line number in the new file, text)."""
    __slots__ = ('path', 'new', 'deleted', 'symlink', 'added', 'hunks')

    def __init__(self, path):
        self.path, self.new, self.deleted, self.symlink, self.added, self.hunks = path, False, False, False, [], 0


def parse_diff(text):
    """The files of a unified diff (git's format; a plain one too), with their added lines."""
    files, f = [], None
    in_hunk, old_rem, new_rem, line_no = False, 0, 0, 0
    for raw in text.split('\n'):
        line = raw[:-1] if raw.endswith('\r') else raw
        if in_hunk and (old_rem > 0 or new_rem > 0):
            if line.startswith('+'):
                f.added.append((line_no, line[1:]))
                line_no += 1
                new_rem -= 1
                continue
            if line.startswith('-'):
                old_rem -= 1
                continue
            if line.startswith(' ') or line == '':
                old_rem -= 1
                new_rem -= 1
                line_no += 1
                continue
            if line.startswith('\\'):
                continue                                  # \ No newline at end of file
            in_hunk = False
        elif in_hunk and line.startswith('\\'):
            continue
        else:
            in_hunk = False
        if line.startswith('diff --git '):
            f = _File(_diff_git_path(line[11:]))
            files.append(f)
            continue
        if line.startswith('--- ') and (f is None or f.hunks):
            f = _File(None)                               # a plain diff's next file
            files.append(f)
        if f is None:
            continue
        if line.startswith('new file mode '):
            f.new = True
            f.symlink = f.symlink or line[14:].strip() == '120000'
        elif line.startswith('new mode '):
            f.symlink = f.symlink or line[9:].strip() == '120000'
        elif line.startswith('deleted file mode '):
            f.deleted = True
        elif line.startswith('--- '):
            if line[4:].split('\t', 1)[0] == '/dev/null':
                f.new = True
        elif line.startswith('+++ '):
            p = _header_path(line[4:])
            if p is None:
                f.deleted = True
            else:
                f.path = p
        elif line.startswith('rename to ') or line.startswith('copy to '):
            f.path = _unquote(line.split(' to ', 1)[1])
            f.new = f.new or line.startswith('copy to ')
        elif line.startswith('@@ '):
            m = _HUNK_RE.match(line)
            if m:
                in_hunk, f.hunks = True, f.hunks + 1
                old_rem = 1 if m.group(2) is None else int(m.group(2))
                new_rem = 1 if m.group(4) is None else int(m.group(4))
                line_no = int(m.group(3))
    return files


# ---------------------------------------------------------------------------------------------------------------------
# What blocks.
_BIDI_RE = re.compile(r'[\u202a-\u202e\u2066-\u2069]')
_SECRET_HINT_RE = re.compile(r'sk-|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|k_live_|PRIVATE KEY')
_PEM_RE = re.compile(r'-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----')
# (what it is, pattern, extra check): boundary-aware, so a kebab-case word such as `risk-...` or `task-...` is no key.
_SECRET_RES = (
    ('Anthropic API key', re.compile(r'(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{32,}'), None),
    ('OpenAI API key', re.compile(r'(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,}'), None),
    ('OpenAI API key', re.compile(r'(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{32,}'), None),
    ('GitHub token', re.compile(r'(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,251}(?![A-Za-z0-9_])'), None),
    ('GitHub token', re.compile(r'(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{60,}'), None),
    ('AWS access key', re.compile(r'(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![0-9A-Za-z])'), None),
    ('Slack token', re.compile(r'(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}'),
     lambda t: any(c.isdigit() for c in t)),
    ('Stripe live key', re.compile(r'(?<![A-Za-z0-9_])[rs]k_live_[A-Za-z0-9]{16,}'), None),
    ('private key', _PEM_RE, None),
)
_KEY_PREFIX_RE = re.compile(r'(?:sk-ant-|sk-proj-|sk-svcacct-|sk-admin-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|AKIA|'
                            r'xox[baprs]-)', re.I)
# Text no real key holds: a placeholder anywhere, and in tests and fixtures also the usual fake-key words.
_PLACEHOLDER_RE = re.compile(r'example|sample|placeholder|dummy|fake|redacted|change-?me|your[-_]|x{6}|0{8}|abcdef|'
                             r'123456|(.)\1{7}', re.I)
_FIXTURE_HINT_RE = re.compile(r'test|mock|stub|demo|xxxx|0000|1234|not-?real|invalid|bogus|foo|bar|baz', re.I)
_WORDS_RE = re.compile(r'[a-z]+(?:[-_][a-z]+)+')
_TEST_SEGMENTS = frozenset({'test', 'tests', '__tests__', 'spec', 'specs', 'testdata', 'test_data', 'fixtures',
                            '__fixtures__', '__mocks__', 'mocks', 'testing'})
_TEST_LEAF_RE = re.compile(r'(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_|^conftest\.py$)')


def _is_fixture_path(path):
    low = (path or '').lower()
    parts = low.split('/')
    return any(seg in _TEST_SEGMENTS for seg in parts) or bool(_TEST_LEAF_RE.search(parts[-1])) or 'fixture' in low


def _looks_fake(token, fixture):
    core = _KEY_PREFIX_RE.sub('', token, count=1)
    if _PLACEHOLDER_RE.search(core) or _WORDS_RE.fullmatch(core):
        return True
    return fixture and bool(_FIXTURE_HINT_RE.search(core))


_ENV_KEEP = frozenset({'example', 'examples', 'sample', 'samples', 'template', 'templates', 'tmpl', 'tpl', 'dist',
                       'default', 'defaults', 'schema', 'skeleton', 'stub', 'placeholder', 'vault', 'enc', 'encrypted',
                       'sops', 'age', 'gpg'})


def _is_env_file(path):
    """A dotenv file that may hold real values: .env, .env.local, .env.production ... but not .env.example,
    .env.sample, .env.template and the like (nor an encrypted .env.vault)."""
    leaf = path.rsplit('/', 1)[-1].lower()
    if leaf != '.env' and not leaf.startswith('.env.'):
        return False
    return not any(part in _ENV_KEEP for part in leaf.split('.')[2:])


_SCRATCH_ROOT_FILES = frozenset({'solution.md', 'solution.txt', 'fix_summary.md'})
_AIDER_KEEP = frozenset({'.aider.conf.yml', '.aiderignore', '.aider.model.settings.yml', '.aider.model.metadata.json'})
_TOOL_STUB_RE = re.compile(r'[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*[\'"][^\'"]+[\'"]'
                           r'[ \t]*\)[ \t]*\Z')


def _is_scratch(path):
    """An AI agent's scratch file: solution.md, solution.txt or fix_summary.md at the root, or aider's chat history,
    input history and tag cache anywhere (its config files are fine)."""
    parts = path.lower().split('/')
    if len(parts) == 1 and parts[0] in _SCRATCH_ROOT_FILES:
        return True
    return any(seg.startswith('.aider') and seg not in _AIDER_KEEP for seg in parts)


def _is_tool_stub(lines):
    """A new file holding only an unexecuted tool call (one to three lines such as read_file('x'))."""
    texts = [t for t in lines if t.strip()]
    return 1 <= len(lines) <= 3 and bool(texts) and all(_TOOL_STUB_RE.match(t) for t in texts)


class _Findings:
    """What blocks, each named once: (kind, where, line, label)."""

    def __init__(self):
        self.items, self._seen = [], set()

    def add(self, kind, where=None, line=None, label=None):
        key = (kind, where, label)
        if key in self._seen or len(self.items) >= 64:
            return
        self._seen.add(key)
        self.items.append((kind, where, line, label))

    def __bool__(self):
        return bool(self.items)


def _first_secret(text, fixture):
    """(label, offset) of the first confirmed secret in text, or None."""
    if not _SECRET_HINT_RE.search(text):
        return None
    best = None
    for label, rx, check in _SECRET_RES:
        for m in rx.finditer(text):
            token = m.group()
            if rx is not _PEM_RE and (_looks_fake(token, fixture) or (check is not None and not check(token))):
                continue
            if best is None or m.start() < best[1]:
                best = (label, m.start())
            break
    return best


def _scan_lines(path, added, fixture, findings):
    if not added:
        return
    text = '\n'.join(t for _, t in added)
    m = _BIDI_RE.search(text)
    if m:
        findings.add('bidi', path, added[text.count('\n', 0, m.start())][0], f'U+{ord(m.group()):04X}')
    if not _SECRET_HINT_RE.search(text):
        return
    seen = set()
    for label, rx, check in _SECRET_RES:
        if label in seen:
            continue
        for m in rx.finditer(text):
            token = m.group()
            if rx is not _PEM_RE and (_looks_fake(token, fixture) or (check is not None and not check(token))):
                continue
            findings.add('secret', path, added[text.count('\n', 0, m.start())][0], label)
            seen.add(label)
            break


def _scan_files(files, findings):
    for f in files:
        if f.deleted or not f.path:
            continue
        path, fixture = f.path, _is_fixture_path(f.path)
        m = _BIDI_RE.search(path)
        if m:
            findings.add('bidi', path, None, f'U+{ord(m.group()):04X}')
        if f.symlink:
            findings.add('symlink', path)
        if f.new:
            if not fixture and _is_env_file(path):
                findings.add('env', path)
            if _is_scratch(path):
                findings.add('scratch', path)
            if _is_tool_stub([t for _, t in f.added]):
                findings.add('stub', path)
        _scan_lines(path, f.added, fixture, findings)


def scan_diff(text):
    """The problems a unified diff's added lines, paths and modes would publish, as a list of (kind, path, line, label):
    kind is secret, bidi, symlink, env, scratch or stub. Pure: no I/O."""
    findings = _Findings()
    _scan_files(parse_diff(text if isinstance(text, str) else ''), findings)
    return list(findings.items)


# ---------------------------------------------------------------------------------------------------------------------
# gh pr create's options (pflag rules: --name value, --name=value, -t value, -tvalue, -t=value, -dt value).
_PR_VALUE_LONG = frozenset({'title', 'body', 'body-file', 'base', 'head', 'repo', 'template', 'label', 'assignee',
                            'reviewer', 'milestone', 'project', 'recover'})
_PR_VALUE_SHORT = {'t': 'title', 'b': 'body', 'F': 'body-file', 'B': 'base', 'H': 'head', 'R': 'repo', 'T': 'template',
                   'l': 'label', 'a': 'assignee', 'r': 'reviewer', 'm': 'milestone', 'p': 'project'}
_PR_BOOL_SHORT = {'f': 'fill', 'd': 'draft', 'w': 'web', 'e': 'editor', 'h': 'help'}


def pr_options(words):
    """gh pr create's options from its words: {name: value}, a string for title, body, body-file, base ... and True or
    False for fill, fill-first, fill-verbose, draft, web, editor ...; the last of a repeated option wins."""
    opts, i = {}, 0
    while i < len(words):
        w = words[i]
        i += 1
        if w == '--':
            break
        if w.startswith('--') and len(w) > 2:
            name, eq, value = w[2:].partition('=')
            if name in _PR_VALUE_LONG:
                if not eq:
                    value = words[i] if i < len(words) else ''
                    i += 1
                opts[name] = value
            else:
                opts[name] = value.strip().lower() not in ('false', '0') if eq else True
            continue
        if w.startswith('-') and len(w) > 1:
            for pos in range(1, len(w)):
                ch = w[pos]
                if ch in _PR_VALUE_SHORT:
                    rest = w[pos + 1:]
                    if rest == '':
                        rest = words[i] if i < len(words) else ''
                        i += 1
                    elif rest.startswith('='):
                        rest = rest[1:]
                    opts[_PR_VALUE_SHORT[ch]] = rest
                    break
                if ch not in _PR_BOOL_SHORT:
                    break
                opts[_PR_BOOL_SHORT[ch]] = True
    return opts


def _fills(opts):
    return any(opts.get(k) is True for k in ('fill', 'fill-first', 'fill-verbose'))


def _pr_texts(call):
    """[(field, text)] of what the pull request would say: its title, its body, the file or heredoc its body comes
    from (a regular file of at most 65,536 bytes, never through a link)."""
    out, opts = [], call.opts
    for field in ('title', 'body'):
        if isinstance(opts.get(field), str) and opts[field]:
            out.append((field, opts[field]))
    body_file = opts.get('body-file')
    if body_file == '-':
        out += [('body', s) for s in call.stdin if s]
    elif isinstance(body_file, str) and body_file:
        path = _chdir(call.cwd, body_file)
        data = _read_regular(path, MAX_BODY_FILE_BYTES) if path else None
        if data is not None:
            out.append(('body file', data.decode('utf-8', 'replace')))
    return out


# ---------------------------------------------------------------------------------------------------------------------
# AGENTS.md (the gitbills-agents-policy/1 grammar, the two rules this guard enforces offline).
_POLICY_HEADINGS = frozenset({'pull requests from agents', 'agent pull requests', 'gitbills', 'gitbills policy'})
_ATX_RE = re.compile(r' {0,3}(#{1,6})(?=[ \t]|\Z)')
_FENCE_RE = re.compile(r' {0,3}(`{3,}|~{3,})')
_BULLET_RE = re.compile(r' {0,3}(?:[-*][ \t]+)?')
_DIRECTIVE_RE = re.compile(r'([A-Za-z][A-Za-z0-9_-]{0,48})[ \t]*:[ \t]*(.*)\Z')
_AGENT_VALUES = frozenset({'welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only'})
# Bounded repeats throughout: a 64 KB body must not cost quadratic time inside a hook Hermes fails closed after 30 s.
_ISSUE_REF_RE = re.compile(r'(?:^|[^\w/&])#[0-9]{1,9}\b|\b[\w.-]{1,100}/[\w.-]{1,100}#[0-9]{1,9}\b|'
                           r'https?://github\.com/[^\s/]{1,100}/[^\s/]{1,100}/issues/[0-9]{1,9}|\bGH-[0-9]{1,9}\b', re.I)
_COMMENT_START_RE = re.compile(r'[ \t]#')
_EXPANSION_RE = re.compile(r'\$[({A-Za-z_]|`')


def _strip_html_comments(s):
    out, i = [], 0
    while True:
        j = s.find('<!--', i)
        if j < 0:
            out.append(s[i:])
            break
        out.append(s[i:j])
        k = s.find('-->', j + 4)
        if k < 0:
            break                                         # an unclosed comment runs to the end
        i = k + 3
    return ''.join(out)


def parse_pr_policy(text):
    """{'agents': ..., 'require_linked_issue': ...} as an AGENTS.md's `## Pull requests from agents` section states them
    explicitly (None for each one it does not state, or states with a value the grammar does not know)."""
    rules, fence, level = {}, None, None
    for line in _strip_html_comments((text or '').replace('\r\n', '\n')).split('\n'):
        if fence is not None:
            m = _FENCE_RE.match(line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not line[m.end():].strip():
                fence = None
            continue
        m = _FENCE_RE.match(line)
        if m:
            fence = m.group(1)
            continue
        h = _ATX_RE.match(line)
        if h:
            depth = len(h.group(1))
            title = line[h.end():].strip()
            bare = title.rstrip('#')
            if bare != title and (not bare or bare[-1] in ' \t'):
                title = bare                              # a closing sequence: ## Title ##
            title = title.strip().lower()
            if depth in (2, 3) and title in _POLICY_HEADINGS:
                level = depth
            elif level is not None and depth <= level:
                level = None
            continue
        if level is None:
            continue
        d = _DIRECTIVE_RE.match(line[_BULLET_RE.match(line).end():])
        if not d:
            continue
        value = d.group(2)
        comment = _COMMENT_START_RE.search(value)
        value = (value[:comment.start()] if comment else value).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
            value = value[1:-1].strip()
        rules[d.group(1).replace('-', '_').lower()] = value.lower()
    agents = rules.get('agents')
    linked = rules.get('require_linked_issue')
    return {'agents': agents if agents in _AGENT_VALUES else None,
            'require_linked_issue': True if linked in ('true', 'yes') else False if linked in ('false', 'no') else None}


def _agents_md(root):
    """The policy of the checkout's AGENTS.md (or .github/AGENTS.md, when the root has none), or None."""
    for folder in (root, os.path.join(root, '.github')):
        try:
            present = 'AGENTS.md' in os.listdir(folder)
        except OSError:
            continue
        if present:
            data = _read_regular(os.path.join(folder, 'AGENTS.md'), MAX_AGENTS_MD_BYTES)
            return None if data is None else parse_pr_policy(data.decode('utf-8', 'replace'))
    return None


def _check_policy(root, calls, findings):
    policy = _agents_md(root)
    if policy is None:
        return
    if policy['agents'] == 'maintainers_only':
        findings.add('maintainers_only')
    if policy['require_linked_issue']:
        for call in calls:
            opts = call.opts
            if _fills(opts) or opts.get('web') is True or opts.get('editor') is True:
                continue                                  # gh writes or asks for the text: not seen here
            texts = _pr_texts(call)
            if not texts or any(_ISSUE_REF_RE.search(t) for _, t in texts):
                continue
            if any(_EXPANSION_RE.search(t) for _, t in texts):
                continue                                  # "$(cat notes.md)", "$BODY": the text is not known here
            findings.add('linked_issue')


# ---------------------------------------------------------------------------------------------------------------------
# The repository: uncommitted changes, the branch against its base, untracked files the command stages.
def _rel(path, root):
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        return None
    rel = rel.replace(os.sep, '/')
    if rel == '.':
        return ''
    return None if rel == '..' or rel.startswith('../') or os.path.isabs(rel) else rel


def _staged_by(rel, root, adds):
    for add in adds:
        here = _rel(add.cwd, root) if add.cwd else None
        if here is None:
            continue
        if add.all and not add.paths:
            return True
        for spec in add.paths:
            if spec in (':/', ':/*', ':(top)'):
                return True
            if spec.startswith(':'):
                continue                                  # other pathspec magic: not followed
            full = os.path.normpath(os.path.join(here, spec)).replace(os.sep, '/') if here else \
                os.path.normpath(spec).replace(os.sep, '/')
            if full in ('.', ''):
                if here == '' or rel.startswith(here + '/'):
                    return True
                continue
            if any(ch in spec for ch in '*?['):
                if fnmatch.fnmatchcase(rel, full):
                    return True
            elif rel == full or rel.startswith(full + '/'):
                return True
    return False


_WIN_DEVICES = frozenset({'con', 'prn', 'aux', 'nul'} | {f'com{i}' for i in range(1, 10)}
                         | {f'lpt{i}' for i in range(1, 10)})


def _scan_untracked(git, root, adds, findings):
    out = git.run(['ls-files', '-z', '--others', '--exclude-standard', '--full-name', '--', ':/'], max_bytes=65_536)
    names = [] if out is None else [p for p in out.text.split('\0') if p]
    if out is not None and out.truncated:
        names = names[:-1]                                # the last name may be cut
    selected = [p for p in names if _staged_by(p, root, adds)]
    for add in adds:                                      # `git add -f PATH`: past .gitignore, so not listed above
        if add.force and add.cwd:
            for spec in add.paths:
                if not any(ch in spec for ch in '*?[:'):
                    rel = _rel(os.path.join(add.cwd, spec), root)
                    if rel and rel not in selected:
                        selected.append(rel)
    files_read, budget = 0, MAX_UNTRACKED_TOTAL_BYTES
    for rel in selected[:4096]:
        if os.name == 'nt' and rel.rsplit('/', 1)[-1].split('.', 1)[0].lower() in _WIN_DEVICES:
            continue
        path = os.path.join(root, *rel.split('/'))
        try:
            st = os.lstat(path)
        except (OSError, ValueError):
            continue
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
            findings.add('symlink', rel)
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        fixture = _is_fixture_path(rel)
        m = _BIDI_RE.search(rel)
        if m:
            findings.add('bidi', rel, None, f'U+{ord(m.group()):04X}')
        if not fixture and _is_env_file(rel):
            findings.add('env', rel)
        if _is_scratch(rel):
            findings.add('scratch', rel)
        if files_read >= MAX_UNTRACKED_FILES or st.st_size > min(MAX_UNTRACKED_FILE_BYTES, budget):
            continue
        data = _read_regular(path, MAX_UNTRACKED_FILE_BYTES)
        if data is None or b'\0' in data:
            continue
        files_read += 1
        budget -= len(data)
        lines = data.decode('utf-8', 'replace').splitlines()
        if _is_tool_stub(lines):
            findings.add('stub', rel)
        _scan_lines(rel, [(n, t) for n, t in enumerate(lines, 1)], fixture, findings)


def _inspect_repo(root, calls, adds, env, deadline, timeout, findings):
    git_path = find_trusted_git([root] + [c.cwd for c in calls if c.cwd], env)
    if git_path is None:
        return
    git = _Git(git_path, root, env, deadline, timeout)
    if not git.neutralize_local_filters():
        return                                            # a filter driver it cannot switch off: not run further
    head = git.run([*_DIFF_ARGS, 'HEAD', '--'], attr_source='HEAD')
    if head is None:
        return                                  # no commit yet, not this user's checkout, too slow: not checked
    files = parse_diff(head.text)
    base = next((c.opts.get('base') for c in calls if isinstance(c.opts.get('base'), str)), None)
    for candidate in _base_candidates(base):
        if time.monotonic() >= deadline:
            break
        branch = git.run([*_DIFF_ARGS, f'{candidate}...HEAD', '--'], attr_source=candidate)
        if branch is not None:
            files += parse_diff(branch.text)
            break
    _scan_files(files, findings)
    staged = [a for a in adds if a.cwd and _inside(a.cwd, root)]
    if staged and time.monotonic() < deadline:
        _scan_untracked(git, root, staged, findings)


# ---------------------------------------------------------------------------------------------------------------------
# The block message: what and where, never the secret itself.
_HIDDEN_RE = re.compile(r'[\x00-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff'
                        r'\U000e0000-\U000e007f]')
_VERSION_RE = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}')


def _display(s, limit=120):
    s = _HIDDEN_RE.sub(lambda m: f'[U+{ord(m.group()):04X}]', str(s)).replace('`', "'")
    return s if len(s) <= limit else s[:limit - 3] + '...'


def _where(path, line):
    return f'{_display(path)} line {line}' if line else _display(path)


def _a(label):
    return ('an ' if label[:1].lower() in 'aeio' else 'a ') + label


def _describe(kind, where, line, label):
    if kind == 'secret':
        return f'{_a(label)} on an added line of {_where(where, line)}: remove it from the change and rotate it'
    if kind == 'pr_secret':
        return f'{_a(label)} in the pull request {where}: remove it and rotate it'
    if kind == 'bidi':
        place = f'on an added line of {_where(where, line)}' if line else f'in the file name {_display(where)}'
        return f'a Trojan Source bidi control character ({label}) {place}: delete it'
    if kind == 'pr_bidi':
        return f'a Trojan Source bidi control character ({label}) in the {where}: delete it'
    if kind == 'symlink':
        return f'a new symbolic link {_display(where)}: commit the file itself instead'
    if kind == 'env':
        return f'a new .env file {_display(where)}: keep it out of git (add it to .gitignore)'
    if kind == 'scratch':
        return f'an AI scratch file {_display(where)}: leave it out of the commit'
    if kind == 'stub':
        return f'a file holding only an unexecuted tool call ({_display(where)}): delete it'
    if kind == 'maintainers_only':
        return ("AGENTS.md (## Pull requests from agents) says `agents: maintainers_only`: this repository takes pull "
                'requests from agents only from its maintainers; ask your owner to open it')
    if kind == 'linked_issue':
        return ('AGENTS.md (## Pull requests from agents) says `require_linked_issue: true`: name the issue in the '
                'title or body (Fixes #N)')
    return _display(kind)


def _message(findings, valun_version):
    v = DEFAULT_VALUN_VERSION
    if isinstance(valun_version, str) and _VERSION_RE.fullmatch(valun_version):
        v = valun_version
    items = findings.items
    listed = '; '.join(f'({n}) {_describe(*item)}' for n, item in enumerate(items[:MAX_LISTED], 1))
    more = f'; and {len(items) - MAX_LISTED} more' if len(items) > MAX_LISTED else ''
    return (f'{BLOCK_PREFIX}{listed}{more}. Nothing was run or sent ({RUN_PREFLIGHT}; `gitbills` ships with valun {v}: '
            f'`uvx --from valun=={v} gitbills preflight --base origin/main` or `npx --yes -p @fitzdoud/valun@{v} '
            'gitbills preflight --base origin/main`).')


# ---------------------------------------------------------------------------------------------------------------------
def inspect_pre_pr_command(command, cwd=None, *, parsed=None, env=None, valun_version=None,
                           git_timeout=GIT_TIMEOUT_S, budget=TOTAL_BUDGET_S):
    """The pre_tool_call answer for a shell command run in cwd: {'action': 'block', 'message': ...} when the pull request
    it opens would publish a problem (see the module docstring), else None. parsed: parse_command(command), when the
    caller has it already. env: the environment git is looked up in and run with (default os.environ). Never raises on
    a problem of the checkout or of git (those fail open); what it found before such a problem still blocks."""
    if parsed is None:
        if not mentions_pr_create(command):
            return None
        parsed = parse_command(command)
    env = os.environ if env is None else env
    deadline = time.monotonic() + max(0.0, budget)
    base = _usable_dir(cwd)
    calls, adds = [], []
    _analyze(parsed.cmds, base, 0, calls, adds)
    if not calls:
        return None
    findings = _Findings()
    # 1. What the pull request would say, and the command's own text: checked always, git or not.
    text_bidi = False
    for call in calls:
        try:
            texts = _pr_texts(call)
        except Exception:  # noqa: BLE001 - an unreadable body file is not checked
            texts = []
        for field, text in texts:
            b = _BIDI_RE.search(text)
            if b:
                text_bidi = True
                findings.add('pr_bidi', f'pull request {field}', None, f'U+{ord(b.group()):04X}')
            secret = _first_secret(text, False)
            if secret is not None:
                findings.add('pr_secret', field, None, secret[0])
    m = None if text_bidi else _BIDI_RE.search(parsed.command if isinstance(parsed.command, str) else '')
    if m:
        findings.add('pr_bidi', 'command', None, f'U+{ord(m.group()):04X}')
    # 2. The change and the policy, through a trusted git: best effort, failing open.
    roots = {}
    for call in calls:
        root = _repo_root(call.cwd) if call.cwd else None
        if root is not None:
            roots.setdefault(root, []).append(call)
    for root, root_calls in list(roots.items())[:2]:
        try:
            _inspect_repo(root, root_calls, adds, env, deadline, git_timeout, findings)
        except Exception:  # noqa: BLE001 - git or the checkout misbehaved: the change is not checked
            pass
        try:
            _check_policy(root, root_calls, findings)
        except Exception:  # noqa: BLE001 - an AGENTS.md that cannot be read states no policy
            pass
    if not findings:
        return None
    return {'action': 'block', 'message': _message(findings, valun_version)}

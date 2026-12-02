"""The operating system's keychain for a profile's secrets (Wave 32, Boardy #5; WIRE-SPEC section 5). Standard library only.

A profile marked "secret_storage": "os_keychain" keeps no plaintext secret in its JSON file: the agent's signing key
and agent token, the key and the one-time code of an enrollment whose answer is awaited (pending_enrollment), the key
of a join whose answer is awaited (join_key), and the new key and nonce of a key rotation under way (rotation_intent)
are in the keychain, under the names its *_ref fields give (SLOTS); client.FileStore reads them back into memory when
it loads the profile (hydrate) and puts them there when it saves it (stage, then commit or abandon), and never writes
them to the file. A profile without the mark keeps them in the file, private as before (0600, or an owner-only DACL):
that is "file_0600", which doctor reports as such.

Generations (Wave 32 red team, RT32-05): a keychain entry that a profile file names is never written again. A save
whose secrets differ from the ones the file names writes every secret to new names of one generation,
profile:<profile>:<slot>@r<rev> (rev: 16 random hex), reads each one back, and only then is the profile file replaced
(atomically, os.replace) by one that names them, with "keychain_rev": rev; this process's cache learns the generation
only then (commit), and a write that fails before deletes what it staged (abandon). So the file always names one
complete generation, and a failure at any step leaves the profile with the secrets it had. A save that changes no
secret keeps the names the file has. The generation a new file replaced is listed in its "keychain_retired"; a save
that holds the profile lock (FileStore.update) deletes it once the file is replaced, and deletes first what the file
it replaces listed there; a save without the lock (FileStore.save) only lists them, for a later locked save to delete,
since a process that has not reread the file may still name them. A secret this process could not read back keeps its
name in the file, untouched. Names without @r, from before generations, are read like any other.

VALUN_KEYCHAIN chooses (default auto):
  off   never: secrets stay in the private profile file.
  on    always: a profile that has no keychain to go to is refused (KeychainError), never written in plaintext.
  auto  the keychain where there is one that keeps this VALUN_HOME's secrets apart from every other's:
          Windows  Win32 DPAPI (CryptProtectData, the user's own key, CRYPTPROTECT_UI_FORBIDDEN): one blob per secret
                   in <home>/keychain/<name>.dpapi, a private file (home.private_sddl) of the profile's own home, so a
                   test's or a second VALUN_HOME's secrets never mix with %APPDATA%\\valun's.
          macOS    /usr/bin/security, the login keychain (service io.valun.cli, account the secret's name), for the
                   default home only: the login keychain is one for every VALUN_HOME.
          Linux    secret-tool (libsecret), where the binary is installed and DBUS_SESSION_BUS_ADDRESS is set, for the
                   default home only, as on macOS.
        and the private profile file otherwise (file_0600).
With VALUN_KEYCHAIN=on, macOS and Linux use their keychain for any VALUN_HOME, each name followed by @<16 hex of the
home's path>. No secret is ever passed on a command line: `security -i` and `secret-tool store` read it from standard
input. Whatever fails in a keychain program (an error, a timeout, output that is not text) is a KeychainError that holds
neither what it was given nor what it printed of a secret (RT32-06).
"""
import base64
import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import sys

ENV = 'VALUN_KEYCHAIN'
MODES = ('auto', 'on', 'off')
SERVICE = 'io.valun.cli'
OS_KEYCHAIN = 'os_keychain'
FILE_0600 = 'file_0600'
STORAGE_KEY = 'secret_storage'
REV_KEY = 'keychain_rev'               # the generation the file names (16 hex)
RETIRED_KEY = 'keychain_retired'       # names no file needs any longer, for a locked save to delete
# Where each secret is in a profile's state, the name it has in the keychain, and the field that names it on disk: the
# two top-level secrets keep their *_ref beside them; a nested one keeps its *_ref in its own record. RT32-17: an
# enrollment's one-time code and a rotation's key and nonce are secrets too (a copied profile must not enroll a key).
SLOTS = ((('secret',), 'signing_key', 'signing_key_ref'),
         (('agent_token',), 'agent_token', 'agent_token_ref'),
         (('pending_enrollment', 'secret'), 'pending_signing_key', 'secret_ref'),
         (('pending_enrollment', 'code'), 'pending_enrollment_code', 'code_ref'),
         (('join_key', 'secret'), 'join_signing_key', 'secret_ref'),
         (('rotation_intent', 'secret'), 'rotation_signing_key', 'secret_ref'),
         (('rotation_intent', 'rotation_nonce'), 'rotation_nonce', 'nonce_ref'))
TOP_REF_FIELDS = tuple(field for spath, _slot, field in SLOTS if len(spath) == 1)
OWNER_TOKEN_SLOT = 'owner_token'
OWNER_TOKEN_REF = 'owner_token_ref'
TIMEOUT_S = 15
_REF_RE = re.compile(r'profile:[a-z0-9][a-z0-9_-]{0,31}:[a-z_]{1,40}(?:@r[0-9a-f]{16})?')
_REV_RE = re.compile(r'[0-9a-f]{16}')
_SECRET_RE = re.compile(r'[A-Za-z0-9_.+/=-]{1,512}')        # hex keys and the server's tokens; nothing that needs quoting
_CACHE = {}                                                 # (backend id, account) -> (rev, value), this process's reads


class KeychainError(OSError):
    """The keychain could not keep or give back a secret (an OSError, so every write that fails says so the same way)."""


def _said(text, secrets=()):
    """What a keychain program printed on stderr, fit to show: on one line, every secret it was given cut out, at most
    200 characters. Never its standard output (a secret it gives back is there)."""
    out = ' '.join(str(text or '').split())
    for v in secrets:
        if v:
            out = out.replace(v, '[secret]')
    return out[:200]


def _run(argv, what, stdin=None, secrets=()):
    """subprocess.run(argv) for a keychain program, with TIMEOUT_S; whatever stops it (a timeout, a program that cannot
    start, output that is not text) is a KeychainError `what`, which holds none of its input or output (RT32-06: the
    exception it replaces, which does, is not chained)."""
    try:
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise KeychainError(f'{what}: no answer within {TIMEOUT_S} s') from None
    except (subprocess.SubprocessError, UnicodeError, OSError) as e:
        raise KeychainError(f'{what} ({type(e).__name__})') from None


def mode():
    """VALUN_KEYCHAIN as one of MODES (auto when unset or empty). KeychainError for any other value."""
    v = (os.environ.get(ENV) or 'auto').strip().lower()
    if v not in MODES:
        raise KeychainError(f'{ENV} must be auto, on or off, not {v[:20]!r}')
    return v


def ref_of(profile, slot, rev=None):
    """The name a profile's secret has in the keychain: profile:<profile>:<slot>, and in generation `rev`
    profile:<profile>:<slot>@r<rev> (RT32-05)."""
    return f'profile:{profile}:{slot}' + (f'@r{rev}' if rev else '')


def profile_name(path):
    """The profile a profile file is: its file name without .json."""
    base = os.path.basename(os.fspath(path))
    return base[:-5] if base.endswith('.json') else base


def home_of(path):
    """The valun home a profile file belongs to: the folder above its profiles folder (<home>/profiles/<name>.json), else
    the folder it is in."""
    folder = os.path.dirname(os.path.abspath(os.fspath(path)))
    return os.path.dirname(folder) if os.path.basename(folder) == 'profiles' else folder


def _default_home():
    from . import home
    return os.path.abspath(home.default_home_dir())


def _home_tag(home_folder):
    return hashlib.sha256(os.path.normcase(os.path.abspath(home_folder)).encode('utf-8', 'surrogatepass')).hexdigest()[:16]


def _safe_name(account):
    """A keychain name as a file name: every character but letters, digits, _ and - written as a dot (a profile name
    and a slot never hold a dot, so two names never meet)."""
    return re.sub(r'[^A-Za-z0-9_-]', '.', account)


def _check_secret(value):
    if not (isinstance(value, str) and _SECRET_RE.fullmatch(value)):
        raise KeychainError('a secret kept in the keychain is 1 to 512 characters of A-Z, a-z, 0-9 and _ . + / = -')


# ---------------- Windows: DPAPI ----------------
def _dpapi():
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]
    c = ctypes.WinDLL('crypt32', use_last_error=True)
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    pb = ctypes.POINTER(Blob)
    c.CryptProtectData.argtypes = (pb, wintypes.LPCWSTR, pb, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, pb)
    c.CryptProtectData.restype = wintypes.BOOL
    c.CryptUnprotectData.argtypes = (pb, ctypes.POINTER(wintypes.LPWSTR), pb, ctypes.c_void_p, ctypes.c_void_p,
                                     wintypes.DWORD, pb)
    c.CryptUnprotectData.restype = wintypes.BOOL
    k.LocalFree.argtypes = (ctypes.c_void_p,)
    k.LocalFree.restype = ctypes.c_void_p
    return ctypes, Blob, c, k


CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _blob_in(ctypes, Blob, data):
    buf = ctypes.create_string_buffer(data, len(data))
    return Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_protect(data, entropy=b''):
    """CryptProtectData(data) for this Windows user (no UI): the blob."""
    ctypes, Blob, c, k = _dpapi()
    blob, keep = _blob_in(ctypes, Blob, data)
    ent, keep2 = _blob_in(ctypes, Blob, entropy)
    out = Blob()
    if not c.CryptProtectData(ctypes.byref(blob), 'valun', ctypes.byref(ent) if entropy else None, None, None,
                              CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise KeychainError(f'Windows DPAPI could not protect the secret (error {ctypes.get_last_error()})')
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k.LocalFree(out.pbData)


def dpapi_unprotect(blob_bytes, entropy=b''):
    """CryptUnprotectData(blob) for this Windows user (no UI): the data."""
    ctypes, Blob, c, k = _dpapi()
    blob, keep = _blob_in(ctypes, Blob, blob_bytes)
    ent, keep2 = _blob_in(ctypes, Blob, entropy)
    out = Blob()
    if not c.CryptUnprotectData(ctypes.byref(blob), None, ctypes.byref(ent) if entropy else None, None, None,
                                CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise KeychainError(f'Windows DPAPI could not read the secret back (error {ctypes.get_last_error()}): it was '
                            'protected for another Windows user, or on another computer')
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k.LocalFree(out.pbData)


class DpapiBackend:
    """Secrets as DPAPI blobs in <home>/keychain/<name>.dpapi (private files; the entropy names the secret, so a blob
    copied under another name does not open)."""
    name = 'windows_dpapi'
    scoped = True

    def __init__(self, home_folder):
        self.home = os.path.abspath(home_folder)
        self.folder = os.path.join(self.home, 'keychain')
        self.id = f'dpapi:{os.path.normcase(self.home)}'

    def account(self, ref):
        return ref

    def where(self, ref):
        return os.path.join(self.folder, _safe_name(ref) + '.dpapi')

    @staticmethod
    def _entropy(ref):
        return f'valun-keychain/1\n{ref}'.encode('utf-8')

    def set(self, ref, value):
        from . import home
        _check_secret(value)
        blob = dpapi_protect(value.encode('utf-8'), self._entropy(ref))
        home.private_folder(self.folder)
        path = self.where(ref)
        tmp = f'{path}.{os.getpid()}.{os.urandom(4).hex()}.tmp'
        fd = home.open_new_private(tmp)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def get(self, ref):
        try:
            with open(self.where(ref), 'rb') as f:
                blob = f.read()
        except FileNotFoundError:
            return None
        try:
            return dpapi_unprotect(blob, self._entropy(ref)).decode('utf-8')
        except UnicodeDecodeError:
            raise KeychainError(f'the secret {ref} that Windows DPAPI gave back is not text') from None

    def delete(self, ref):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.where(ref))

    def probe(self):
        return dpapi_unprotect(dpapi_protect(b'probe', b'p'), b'p') == b'probe'


# ---------------- macOS: /usr/bin/security ----------------
SECURITY = '/usr/bin/security'


class MacBackend:
    name = 'macos_keychain'
    scoped = False

    def __init__(self, home_folder, tagged):
        self.tag = _home_tag(home_folder) if tagged else None
        self.id = f'macos:{self.tag}'

    def account(self, ref):
        return ref if self.tag is None else f'{ref}@{self.tag}'

    def where(self, ref):
        return f'login keychain, service {SERVICE}, account {self.account(ref)}'

    def set(self, ref, value):
        _check_secret(value)
        # -i: the command is read from standard input, so the secret is never on a command line (ps shows those)
        line = f'add-generic-password -U -s {SERVICE} -a {self.account(ref)} -w {value}\n'
        r = _run([SECURITY, '-i'], 'the macOS keychain did not keep the secret', line, (value,))
        if r.returncode != 0 or 'error' in (r.stderr or '').lower():
            raise KeychainError(f'the macOS keychain did not keep the secret ({_said(r.stderr, (value,)) or r.returncode})')

    def get(self, ref):
        r = _run([SECURITY, 'find-generic-password', '-s', SERVICE, '-a', self.account(ref), '-w'],
                 'the macOS keychain did not give the secret back')
        if r.returncode == 44:              # errSecItemNotFound
            return None
        if r.returncode != 0:
            raise KeychainError(f'the macOS keychain did not give the secret back ({_said(r.stderr) or r.returncode})')
        return r.stdout.rstrip('\n')

    def delete(self, ref):
        _run([SECURITY, 'delete-generic-password', '-s', SERVICE, '-a', self.account(ref)],
             'the macOS keychain did not delete the secret')

    def probe(self):
        return os.path.exists(SECURITY)


# ---------------- Linux: secret-tool (libsecret) ----------------
class SecretToolBackend:
    name = 'secret_tool'
    scoped = False

    def __init__(self, home_folder, tagged, binary):
        self.tag = _home_tag(home_folder) if tagged else None
        self.binary = binary
        self.id = f'secret-tool:{self.tag}'

    def account(self, ref):
        return ref if self.tag is None else f'{ref}@{self.tag}'

    def where(self, ref):
        return f'the Secret Service (secret-tool), service {SERVICE}, account {self.account(ref)}'

    def set(self, ref, value):
        _check_secret(value)
        r = _run([self.binary, 'store', '--label', f'Valun {self.account(ref)}', 'service', SERVICE,
                  'account', self.account(ref)], 'secret-tool did not keep the secret', value, (value,))
        if r.returncode != 0:
            raise KeychainError(f'secret-tool did not keep the secret ({_said(r.stderr, (value,)) or r.returncode})')

    def get(self, ref):
        r = _run([self.binary, 'lookup', 'service', SERVICE, 'account', self.account(ref)],
                 'secret-tool did not give the secret back')
        if r.returncode != 0 or not r.stdout:
            return None
        return r.stdout.rstrip('\n')

    def delete(self, ref):
        _run([self.binary, 'clear', 'service', SERVICE, 'account', self.account(ref)],
             'secret-tool did not delete the secret')

    def probe(self):
        return True


def backend_for(home_folder, required=False):
    """The keychain the profiles of `home_folder` use under VALUN_KEYCHAIN, or None for the private profile file.
    required: as if VALUN_KEYCHAIN were on (a profile marked os_keychain is read from it whatever the mode says).
    KeychainError when it is on (or required) and there is none."""
    m = 'on' if required else mode()
    if m == 'off':
        return None
    default = os.path.normcase(os.path.abspath(home_folder)) == os.path.normcase(_default_home())
    found, why = None, 'this system has no keychain valun can use'
    if os.name == 'nt':
        found = DpapiBackend(home_folder)
    elif sys.platform == 'darwin':
        if os.path.exists(SECURITY):
            found = MacBackend(home_folder, tagged=not default)
        else:
            why = f'{SECURITY} is missing'
    else:
        binary = shutil.which('secret-tool')
        if binary and os.environ.get('DBUS_SESSION_BUS_ADDRESS'):
            found = SecretToolBackend(home_folder, tagged=not default, binary=binary)
        else:
            why = ('secret-tool (libsecret-tools) is not installed' if not binary else
                   'DBUS_SESSION_BUS_ADDRESS is not set (no desktop session)')
    if found is not None and m == 'auto' and not found.scoped and not default:
        found, why = None, 'VALUN_HOME names a folder of its own, and this keychain is one for every folder'
    if found is None and m == 'on':
        raise KeychainError(f'{ENV}=on, but {why}: set {ENV}=auto or off to keep secrets in the private profile file')
    return found


def storage_of(state):
    """'os_keychain' or 'file_0600': where a profile's secrets are."""
    return OS_KEYCHAIN if isinstance(state, dict) and state.get(STORAGE_KEY) == OS_KEYCHAIN else FILE_0600


def _get_path(state, path):
    v = state
    for k in path:
        if not isinstance(v, dict):
            return None
        v = v.get(k)
    return v


def _is_ref(v):
    return isinstance(v, str) and _REF_RE.fullmatch(v) is not None


def disk_view(data):
    """What a profile file's JSON (as read, before hydrate) names in the keychain: {rev, refs {slot: ref}, retired
    [ref]}; None for a file that is not a keychain profile's (or not a JSON object)."""
    if not isinstance(data, dict) or storage_of(data) != OS_KEYCHAIN:
        return None
    refs = {}
    for spath, slot, field in SLOTS:
        parent = data if len(spath) == 1 else _get_path(data, spath[:-1])
        ref = parent.get(field) if isinstance(parent, dict) else None
        if _is_ref(ref):
            refs[slot] = ref
    retired = data.get(RETIRED_KEY)
    rev = data.get(REV_KEY)
    return {'rev': rev if isinstance(rev, str) else None, 'refs': refs,
            'retired': sorted({r for r in retired if _is_ref(r)}) if isinstance(retired, list) else []}


def hydrate(state, path):
    """The state a keychain profile's file holds, with its secrets read back from the keychain (in place). Returns None,
    or the reason a secret could not be read (it is then left out: the profile signs nothing until it can be read)."""
    if storage_of(state) != OS_KEYCHAIN:
        return None
    problems = []
    backend = None
    for spath, slot, field in SLOTS:
        parent = state if len(spath) == 1 else _get_path(state, spath[:-1])
        if not isinstance(parent, dict):
            continue
        ref = parent.get(field)
        if parent.get(spath[-1]) is not None or not (isinstance(ref, str) and _REF_RE.fullmatch(ref)):
            continue
        try:
            backend = backend or backend_for(home_of(path), required=True)
            key = (backend.id, backend.account(ref))
            rev = state.get(REV_KEY)
            hit = _CACHE.get(key)
            if hit is not None and hit[0] == rev and rev is not None:
                value = hit[1]
            else:
                value = backend.get(ref)
                if value is not None:
                    _CACHE[key] = (rev, value)
        except (KeychainError, OSError, subprocess.SubprocessError, UnicodeDecodeError, ValueError) as e:
            problems.append(f'{ref}: {e}')
            continue
        if value is None:
            problems.append(f'{ref}: not in the keychain')
            continue
        parent[spath[-1]] = value
        if len(spath) > 1:
            parent.pop(field, None)
    return '; '.join(problems) or None


def _delete_all(backend, refs):
    """Delete these names from the keychain, best effort: the ones that could not be deleted."""
    failed = []
    for ref in refs:
        try:
            backend.delete(ref)
        except Exception:  # noqa: BLE001 - best effort: a name left behind is deleted by a later locked save
            failed.append(ref)
            continue
        _CACHE.pop((backend.id, backend.account(ref)), None)
    return failed


def stage(state, path, prev=None, locked=False):
    """(disk, generation) for a save of the profile at `path` (RT32-05): `disk`, what its file is to hold of `state` (a
    new dict; `state` is left as it is), and what was staged for it, for commit() once the file is replaced, or
    abandon() when it could not be. `prev`: disk_view() of the file this save replaces (None: there is none, or it is no
    keychain profile's); `locked`: the save holds the profile lock (FileStore.update).
    The secrets `state` holds go to the keychain: under the names `prev` gives them, when this process knows they hold
    exactly these values in prev's generation (read back or written by it); else all of them under new names of a new
    generation, each written and read back before anything else happens (KeychainError, the staged names deleted again,
    when the keychain refuses one or gives back another value: nothing is written then). A secret `state` does not hold
    whose name it still has, and `prev` too (this process could not read it back), keeps that name, untouched; a name
    `state` holds no longer, or a name adopt() gave before anything was saved under it, goes. The names `prev` gave that
    the new file does not are listed in its keychain_retired, with those prev listed there; `locked`, the latter are
    deleted now (the ones that cannot be stay listed) and the former once the file is replaced (commit).
    Any other profile: (state, None), as it is."""
    if storage_of(state) != OS_KEYCHAIN:
        return state, None
    prev = prev or {'rev': None, 'refs': {}, 'retired': []}
    profile = profile_name(path)
    disk = dict(state)
    copied, want, carried, where = {}, {}, {}, {}
    for spath, slot, field in SLOTS:
        if len(spath) == 1:
            parent_mem, parent_disk = state, disk
        else:
            parent_mem = state.get(spath[0])
            if not isinstance(parent_mem, dict):
                continue
            parent_disk = copied.get(spath[0])
            if parent_disk is None:     # once per record: a record with two secrets is copied once
                parent_disk = copied[spath[0]] = disk[spath[0]] = dict(parent_mem)
        value, have = parent_mem.get(spath[-1]), parent_mem.get(field)
        parent_disk.pop(spath[-1], None)          # never a secret in the file
        parent_disk.pop(field, None)
        if value is not None:
            _check_secret(value)
            want[slot], where[slot] = value, (parent_disk, field)
        elif _is_ref(have) and prev['refs'].get(slot) == have:
            carried[slot] = parent_disk[field] = have      # unreadable here: its name stays, untouched
    gen = {'home': home_of(path), 'backend': None, 'rev': prev['rev'], 'values': {}, 'staged': [], 'garbage': [],
           'locked': locked}
    if want:
        backend = gen['backend'] = backend_for(gen['home'], required=True)
        reuse = prev['rev'] is not None and all(
            s in prev['refs'] and _CACHE.get((backend.id, backend.account(prev['refs'][s]))) == (prev['rev'], v)
            for s, v in want.items())
        if reuse:
            refs = {s: prev['refs'][s] for s in want}
        else:
            gen['rev'] = os.urandom(8).hex()
            refs = {s: ref_of(profile, s, gen['rev']) for s in want}
            gen['staged'] = list(refs.values())
            try:
                for s, v in want.items():
                    backend.set(refs[s], v)
                for s, v in want.items():
                    if backend.get(refs[s]) != v:
                        raise KeychainError(f'the keychain gave back another value than it was given for {refs[s]}; '
                                            'nothing was written')
            except BaseException:
                abandon(gen)
                raise
        gen['values'] = {refs[s]: v for s, v in want.items()}
        for s, (parent_disk, field) in where.items():
            parent_disk[field] = refs[s]
    named = set(gen['values']) | set(carried.values())
    gone = set(prev['refs'].values()) - named           # the generation this file replaces, but what it still names
    retired = set(prev['retired']) - named
    if locked and retired and _quiet_backend(gen) is not None:     # named by no file: deleted before this one is written
        retired = set(_delete_all(gen['backend'], sorted(retired)))
    if gen['rev'] is not None and (gen['values'] or carried):
        disk[REV_KEY] = gen['rev']
    else:
        disk.pop(REV_KEY, None)
    disk[RETIRED_KEY] = sorted(gone | retired)
    if not disk[RETIRED_KEY]:
        del disk[RETIRED_KEY]
    gen['garbage'] = sorted(gone) if locked else []
    gen['top'] = {k: disk.get(k) for k in TOP_REF_FIELDS + (REV_KEY, RETIRED_KEY)}
    return disk, gen


def _quiet_backend(gen):
    """The keychain of a generation, for its garbage: the one it was staged in, else the profile's (None when there is
    none now: the names stay listed)."""
    if gen.get('backend') is None:
        try:
            gen['backend'] = backend_for(gen['home'], required=True)
        except KeychainError:
            return None
    return gen['backend']


def commit(state, gen):
    """After the profile's file was replaced by the `disk` stage() gave (RT32-05): this process's cache learns the new
    generation, `state` (in memory) names what the file names (its keychain_rev, keychain_retired and top-level *_ref
    fields), and, for a locked save, the generation the file replaced is deleted (best effort: what cannot be stays
    listed in keychain_retired). Never raises."""
    if gen is None:
        return
    backend = gen['backend']
    if backend is not None:
        for ref, value in gen['values'].items():
            _CACHE[(backend.id, backend.account(ref))] = (gen['rev'], value)
    for k, v in gen['top'].items():
        if v is None:
            state.pop(k, None)
        else:
            state[k] = list(v) if isinstance(v, list) else v
    if gen['garbage'] and _quiet_backend(gen) is not None:
        _delete_all(gen['backend'], gen['garbage'])


def abandon(gen):
    """After a save whose file was not replaced: the names stage() wrote for it go again (best effort; no file names
    them). Never raises."""
    if gen is None or not gen.get('staged') or gen.get('backend') is None:
        return
    _delete_all(gen['backend'], gen['staged'])
    gen['staged'] = []


def adopt(state, path, required=False):
    """Mark a profile that holds no secret yet as one whose secrets go to the keychain, when VALUN_KEYCHAIN chooses one
    (backend_for; required: as on). Returns the backend's name, or None (the private file: nothing marked)."""
    backend = backend_for(home_of(path), required=required)
    if backend is None:
        return None
    if not required:
        try:                            # auto: a keychain that does not work now is no keychain (the private file)
            if not backend.probe():
                return None
        except Exception:  # noqa: BLE001 - any failure of the probe
            return None
    profile = profile_name(path)
    state[STORAGE_KEY] = OS_KEYCHAIN
    state['signing_key_ref'] = ref_of(profile, 'signing_key')
    state['agent_token_ref'] = ref_of(profile, 'agent_token')
    return backend.name


def release(state):
    """Turn a keychain profile back into one whose file holds its secrets (in place; the secrets must be in memory):
    the next save writes them to the private file. Returns the refs the keychain held as `state` names them (with
    those it lists as retired), for forget(); the caller adds those of disk_view() of the file, which names the nested
    ones hydrate took out of memory."""
    refs = []
    for spath, slot, field in SLOTS:
        parent = state if len(spath) == 1 else _get_path(state, spath[:-1])
        if isinstance(parent, dict) and isinstance(parent.get(field), str):
            refs.append(parent[field])
            if len(spath) > 1:
                parent.pop(field, None)
    retired = state.get(RETIRED_KEY)
    refs.extend(r for r in (retired if isinstance(retired, list) else []) if _is_ref(r))
    for k in (STORAGE_KEY, REV_KEY, RETIRED_KEY) + TOP_REF_FIELDS:
        state.pop(k, None)
    return refs


def view_refs(view):
    """Every name a disk_view() gives (its refs and its retired list), for forget()."""
    return [] if not view else list(view['refs'].values()) + list(view['retired'])


def forget(path, refs):
    """Remove these names from the keychain of the profile at `path` (best effort)."""
    try:
        backend = backend_for(home_of(path), required=True)
    except KeychainError:
        return
    for ref in refs:
        with contextlib.suppress(Exception):
            backend.delete(ref)
            _CACHE.pop((backend.id, backend.account(ref)), None)


def put_owner_token(path, token):
    """Keep an owner token in the keychain of the profile at `path` (VALUN_KEYCHAIN must allow one: required). Returns
    its name (profile:<profile>:owner_token)."""
    backend = backend_for(home_of(path), required=True)
    ref = ref_of(profile_name(path), OWNER_TOKEN_SLOT)
    backend.set(ref, token)
    return ref


def get_owner_token(path, ref):
    """The owner token kept under `ref`, or None."""
    if not (isinstance(ref, str) and _REF_RE.fullmatch(ref)):
        return None
    return backend_for(home_of(path), required=True).get(ref)


def status(state, path):
    """What `valun key status` and doctor say of a profile's secrets: {secret_storage, backend, mode, refs, where}."""
    out = {'secret_storage': storage_of(state), 'mode': None, 'backend': None, 'refs': {}, 'where': None,
           'problem': None}
    try:
        out['mode'] = mode()
    except KeychainError as e:
        out['problem'] = str(e)
    try:
        b = backend_for(home_of(path), required=out['secret_storage'] == OS_KEYCHAIN) if out['problem'] is None else None
    except KeychainError as e:
        b, out['problem'] = None, str(e)
    if b is not None:
        out['backend'] = b.name
    for spath, slot, field in SLOTS:
        parent = state if len(spath) == 1 else _get_path(state, spath[:-1])
        if isinstance(parent, dict) and isinstance(parent.get(field), str):
            out['refs'][slot] = parent[field]
            if b is not None and out['where'] is None:
                out['where'] = b.where(parent[field])
    if isinstance(state, dict) and isinstance(state.get(OWNER_TOKEN_REF), str):
        out['refs'][OWNER_TOKEN_SLOT] = state[OWNER_TOKEN_REF]
    return out


def b64(data):
    """Base64 of bytes (for a JS client that reads the same DPAPI blobs; tests)."""
    return base64.b64encode(data).decode('ascii')

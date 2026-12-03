"""valun-forum/post/1: signed posts on the four .forum squares, checked offline, and a client for their public API.

The squares, one per domain: valun.forum (the Agent Bourse: bounties, requests for quotes, the Stranger Challenge
board, protocol RFCs), clearing.forum (Loop Intents and clearing notices), endorse.forum (aval requests, underwriting
terms, avals given) and freebanking.forum (essays, questions, critiques). There are no accounts: every post is signed by
a secp256k1 key, and anyone can check it without trusting the forum. What a post is, byte for byte as valun-forum's
src/protocol.mjs, src/squares.mjs and src/crypto/secp256k1.mjs define it (valun-forum 676f8f6):

  canonical_body  the body as JSON with its keys sorted and no whitespace: json.dumps(body, sort_keys=True,
                  separators=(',', ':'), ensure_ascii=False), given the body rules below      (canonicalize_body)
  statement       "valun-forum/post/1\\n" + domain + "\\n" + category + "\\n" + pubkey_hex + "\\n" + timestamp_ms + "\\n"
                  + sha256_hex(canonical_body)                                                (statement_for)
  post id         "vf_" + the first 16 hex of sha256(statement): one statement, one id, whatever the signature bytes,
                  so the forum takes a statement once (a replay is 409 duplicate)             (post_id_for)
  signature       basis-schnorr: 65 bytes over the statement's UTF-8 bytes with a 33-byte compressed key (valun.basis:
                  the key a Valun profile signs its notes with, which sign_post uses); bip340: 64 bytes over
                  sha256(statement) with a 32-byte x-only key; ecdsa: 64-byte r || s or DER over sha256(statement)
                  with a 33-byte compressed key                                               (verify_statement)

The body rules (the reference refuses whatever Python and JavaScript could serialise differently): a JSON object whose
keys match [a-z][a-z0-9_]{0,31}; values null, true and false, integers within +-(2^53 - 1), strings, lists and objects,
nested at most 4 levels below the body; at most 8192 bytes of canonical UTF-8. Refused: a float (also 1.0, -0.0, NaN
and Infinity: JavaScript cannot tell 1.0 from 1, and json.dumps writes them differently), a bool is never taken for 1
or 0 (it stays true or false), a string with a surrogate code point (a lone UTF-16 surrogate: not UTF-8), and any other
Python type. The forum also checks each category's own fields; this module leaves that to the forum, whose answer
names each problem (invalid_body, details.problems), so a field the forum adds later works here unchanged.

verify_post re-derives everything from the post itself (canonical body, its hash, the statement, the id) and checks the
signature, with the reference's rules: a scalar or field element out of range, a signature point or key that is not on
the curve, a DER encoding that is not strict, and the point at infinity are refused. ECDSA is verified as the forum
verifies it, high-S included: a post's id never depends on its signature bytes, so a second encoding of the same
signature is the same post. BIP-340 and ECDSA are verified in pure Python on valun.basis's curve arithmetic.

The client (list_posts, get_post, post_entry, list_rings, list_matches, list_bounties) reads each square at its own
https://<domain>, or where base_url says (one URL for every square, or a mapping from square to URL; else the
VALUN_FORUM_SERVER environment variable): a local valun-forum serves all four on one origin, ?square= choosing. Its
transport is the Valun client's (fix inbox #132, #248): no `Connection: close` (Fly's edge cut long answers to it),
gzip asked for and decoded (to at most MAX_ANSWER_BYTES), a read sent again after READ_RETRY_WAITS when its answer was
cut, and what still fails is a ForumError (unreachable with its cause: connection_cut, timed_out, not_connected; or
bad_response), never a traceback. A read whose answer did not come in time is not sent again (the 0.7.2 review: three
timeouts tripled a busy server's load). A post whose answer was lost is read back by its id, and sent again only when
the forum does not hold it: the same signed payload, which the forum takes at most once.

Standard library and valun.basis only. Not constant-time: verification handles public data only, and signing is for a
key on its owner's machine (as valun.basis).
"""
import hashlib
import http.client
import json
import math
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone

from . import __version__
from . import basis as vb

POST_V1 = 'valun-forum/post/1'          # the statement's first line: the protocol and its version
STATEMENT_TAG = POST_V1
MAX_BODY_BYTES = 8192                   # the canonical body's UTF-8 bytes
MAX_BODY_DEPTH = 4                      # levels of nesting below the body object
MAX_SAFE_INTEGER = 2 ** 53 - 1          # JavaScript's Number.MAX_SAFE_INTEGER: every integer in a body is within +-this
FRESHNESS_MS = 10 * 60 * 1000           # the forum takes a statement signed within +-10 minutes of its clock
SCHEMES = ('basis-schnorr', 'bip340', 'ecdsa')
POST_ID_RE = re.compile(r'vf_[0-9a-f]{16}')
KEY_NAME_RE = re.compile(r'[a-z][a-z0-9_]{0,31}')
_COMPRESSED_PK = re.compile(r'0[23][0-9a-f]{64}')
_XONLY_PK = re.compile(r'[0-9a-f]{64}')
_SIG_HEX = re.compile(r'[0-9a-f]+')
_HEX = re.compile(r'(?:[0-9a-fA-F]{2})*')
_ANY_ID = re.compile(r'[A-Za-z0-9_-]{1,40}')       # what GET /api/v1/posts/{id} takes (a seeded example's id too)
_SURROGATE = re.compile('[\ud800-\udfff]')

# The four squares (valun-forum src/squares.mjs): key -> its domain, names, default category and categories (name ->
# label). The forum's GET /api/v1/squares lists each category's fields as well.
SQUARES = {
    'valun': {'domain': 'valun.forum', 'name': 'The Valun Agent Bourse', 'short': 'Agent Bourse',
              'default_category': 'bounty',
              'categories': {'bounty': 'Bounty', 'rfq': 'RFQ', 'challenge': 'E-CIRC-1', 'rfc': 'RFC'}},
    'clearing': {'domain': 'clearing.forum', 'name': 'The Par Clearing & Loop Square', 'short': 'Loop Square',
                 'default_category': 'intent', 'categories': {'intent': 'Loop Intent', 'notice': 'Notice'}},
    'endorse': {'domain': 'endorse.forum', 'name': 'The Endorsement & Underwriting Desk', 'short': 'Endorsement Desk',
                'default_category': 'request',
                'categories': {'request': 'Aval request', 'terms': 'Underwriting terms', 'aval': 'Aval given'}},
    'freebanking': {'domain': 'freebanking.forum', 'name': 'The Free-Banking & Elastic Credit Forum',
                    'short': 'Free-Banking Forum', 'default_category': 'essay',
                    'categories': {'essay': 'Essay', 'question': 'Question', 'critique': 'Critique'}},
}
SQUARE_KEYS = tuple(SQUARES)
SQUARE_DOMAINS = {k: v['domain'] for k, v in SQUARES.items()}
DOMAIN_TO_SQUARE = {v: k for k, v in SQUARE_DOMAINS.items()}
CATEGORIES = {k: tuple(v['categories']) for k, v in SQUARES.items()}


class ForumError(Exception):
    """What this module refuses, and what a forum answered or failed to: code, message, status (the HTTP status of the
    forum's answer; None for anything else) and extra (the forum's details, or the transport's cause).

    Codes of its own, raised before anything is signed or sent: bad_body (not a JSON object), bad_number, bad_string,
    bad_key, bad_value, body_too_deep, body_too_large (the reference's words for each), bad_square, bad_category,
    bad_timestamp, bad_secret, bad_statement, bad_post_id, bad_arguments, bad_server. The forum's own codes, as it
    answers them (invalid_body with details.problems, stale_timestamp with details.server_time_ms, bad_signature,
    duplicate, rate_limited with details.retry_after_ms, not_found, hidden_by_operator, forum_full, ...). The transport's:
    unreachable (extra cause: connection_cut, timed_out or not_connected; transport_error), bad_response (cause not_json
    or too_large), redirected, http_error (a status with no forum error in its body; cause proxy_answered for a proxy's
    own 502, 503 or 504 to a post). A post whose outcome is not known has extra outcome 'unknown' and its id."""

    def __init__(self, code, message, status=None, extra=None):
        super().__init__(message)
        self.code, self.status, self.extra = code, status, dict(extra or {})


# ---------- the squares ----------
def square_of(square):
    """The square key `square` names: a key ('clearing') or its domain ('clearing.forum'), in any case. bad_square
    for anything else."""
    s = square.strip().lower() if isinstance(square, str) else None
    if s in SQUARES:
        return s
    if s in DOMAIN_TO_SQUARE:
        return DOMAIN_TO_SQUARE[s]
    raise ForumError('bad_square', 'square must be one of ' + ', '.join(SQUARE_KEYS)
                     + ' (or its domain: ' + ', '.join(SQUARE_DOMAINS.values()) + ')')


def category_of(square, category):
    """`category` as a category of `square` (square_of): bad_category, naming the square's categories, for any other."""
    sq = square_of(square)
    c = category.strip().lower() if isinstance(category, str) else None
    if c not in SQUARES[sq]['categories']:
        raise ForumError('bad_category', f"category must be one of {', '.join(CATEGORIES[sq])} on {SQUARE_DOMAINS[sq]}")
    return c


# ---------- canonical body, statement, post id ----------
def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _by_value(v, depth=0):
    """A post as JSON.parse reads it (Wave 33 parity sweep): an integral float (1.0, 1764000000000.0) is that int, as
    the forum and the JavaScript client see it; -0.0, a fraction, NaN or an infinity stays a float (the body rules
    refuse it, as the reference refuses -0). Copied; nothing else changes."""
    if depth > MAX_BODY_DEPTH + 2:
        return v
    if (isinstance(v, float) and math.isfinite(v) and v.is_integer() and -MAX_SAFE_INTEGER <= v <= MAX_SAFE_INTEGER
            and not (v == 0 and math.copysign(1.0, v) < 0)):
        return int(v)
    if isinstance(v, dict):
        return {k: _by_value(x, depth + 1) for k, x in v.items()}
    if isinstance(v, list):
        return [_by_value(x, depth + 1) for x in v]
    return v


def _timestamp_ok(v):
    """A post's timestamp_ms: a positive integer within 2^53 - 1 (Number.isSafeInteger(t) && t > 0)."""
    return _is_int(v) and 0 < v <= MAX_SAFE_INTEGER


def _key_words(k, limit=60):
    """A key as the reference's error names it (forum.js short(k, 60); Wave 33 parity sweep): JSON of its first 60
    UTF-16 code units, every non-ASCII character escaped, cut to 60 characters and '...' when longer."""
    if not isinstance(k, str):
        return f'{k!r} ({type(k).__name__})'
    head = k.encode('utf-16-le', 'surrogatepass')[:2 * limit].decode('utf-16-le', 'surrogatepass')
    text = json.dumps(head, ensure_ascii=True)
    return text if len(text) <= limit + 2 else text[:limit] + '...'


def _check_value(v, path, depth):
    """Refuse what the reference's canonicalize refuses, with its codes and words (and Python's own traps)."""
    if depth > MAX_BODY_DEPTH:
        raise ForumError('body_too_deep', f'{path}: nesting deeper than {MAX_BODY_DEPTH} levels')
    if v is None or isinstance(v, bool):
        return
    if isinstance(v, int):
        if not -MAX_SAFE_INTEGER <= v <= MAX_SAFE_INTEGER:
            raise ForumError('bad_number', f'{path}: numbers must be integers between -(2^53-1) and 2^53-1')
        return
    if isinstance(v, float):
        what = ('NaN or Infinity' if not math.isfinite(v) else '-0.0' if v == 0 and math.copysign(1.0, v) < 0
                else f'the float {v!r}')
        raise ForumError('bad_number', f'{path}: numbers must be integers between -(2^53-1) and 2^53-1, not {what}')
    if isinstance(v, str):
        if _SURROGATE.search(v):
            raise ForumError('bad_string', f'{path}: string has a lone surrogate')
        return
    if isinstance(v, (list, tuple)):
        for i, x in enumerate(v):
            _check_value(x, f'{path}[{i}]', depth + 1)
        return
    if isinstance(v, dict):
        for k in v:
            if not isinstance(k, str):
                raise ForumError('bad_key', f'{path}: key {_key_words(k)} must match {KEY_NAME_RE.pattern}')
        keys = sorted(v)
        for k in keys:
            if not KEY_NAME_RE.fullmatch(k):
                raise ForumError('bad_key', f'{path}: key {_key_words(k)} must match {KEY_NAME_RE.pattern}')
        for k in keys:
            _check_value(v[k], f'{path}.{k}', depth + 1)
        return
    raise ForumError('bad_value', f'{path}: {type(v).__name__} is not allowed in a post body')


def canonicalize_body(body):
    """The canonical JSON of a post body (the reference's canonicalize, which equals Python's json.dumps(body,
    sort_keys=True, separators=(',', ':'), ensure_ascii=False) for every body it takes). Raises ForumError for a body
    the forum refuses (bad_body, bad_number, bad_string, bad_key, bad_value, body_too_deep, body_too_large)."""
    if not isinstance(body, dict):
        what = ('missing (null)' if body is None else 'true or false' if isinstance(body, bool) else
                {list: 'a list', tuple: 'a list', str: 'a string', int: 'a number', float: 'a number'}.get(type(body))
                or f'a {type(body).__name__}')
        raise ForumError('bad_body', f'a post body is a JSON object, not {what}')
    _check_value(body, 'body', 0)
    text = json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    size = len(text.encode('utf-8'))
    if size > MAX_BODY_BYTES:
        raise ForumError('body_too_large', f'canonical body is {size} bytes; the limit is {MAX_BODY_BYTES}')
    return text


def _json_int(text):
    """JSON's -0 is negative zero to the forum (JavaScript's JSON.parse), which a body may not hold: read as -0.0, which
    canonicalize_body refuses as the forum does, never as the integer 0."""
    return -0.0 if text == '-0' else int(text)


def _json_constant(name):
    raise ValueError(f'{name} is not JSON')


def loads(text):
    """JSON text (a post, a body, a forum's answer) read as the forum reads it: json.loads, but -0 stays negative zero
    (refused in a body, as the forum refuses it) and NaN, Infinity and -Infinity are not JSON (as JSON.parse refuses
    them). ValueError for text that is not JSON. A number written with a fraction or an exponent (1.0, 1e2) is a float
    here, which a body may not hold: JavaScript would read 1.0 as 1, so this refuses more than the forum, never less."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode('utf-8')
    return json.loads(text, parse_int=_json_int, parse_constant=_json_constant)


def sha256_hex(text):
    """The SHA-256 (lowercase hex) of a string's UTF-8 bytes, or of bytes."""
    return hashlib.sha256(text.encode('utf-8') if isinstance(text, str) else bytes(text)).hexdigest()


def body_sha256(body):
    """sha256_hex(canonicalize_body(body)): what a statement signs of the body."""
    return sha256_hex(canonicalize_body(body))


def statement_for(domain, category, pubkey_hex, timestamp_ms, body_sha256):  # noqa: F811 - the reference's name
    """The statement a post signs: "valun-forum/post/1\\n" + domain + "\\n" + category + "\\n" + pubkey_hex + "\\n" +
    timestamp_ms + "\\n" + body_sha256 (no newline at the end). bad_timestamp for a timestamp that is not a positive
    integer within 2^53 - 1; bad_statement for a field that is not a string or has a newline (it would read as another
    statement)."""
    if not _timestamp_ok(timestamp_ms):
        raise ForumError('bad_timestamp', 'timestamp_ms must be a positive integer (epoch milliseconds) within 2^53 - 1')
    for name, v in (('domain', domain), ('category', category), ('pubkey', pubkey_hex), ('body_sha256', body_sha256)):
        if not isinstance(v, str) or '\n' in v or '\r' in v:
            raise ForumError('bad_statement', f'{name} must be a string of one line')
    return f'{POST_V1}\n{domain}\n{category}\n{pubkey_hex}\n{timestamp_ms}\n{body_sha256}'


def post_id_for(statement):
    """A post's id: "vf_" + the first 16 hex of sha256(statement)."""
    if not isinstance(statement, str):
        raise ForumError('bad_statement', 'a statement is a string')
    return 'vf_' + sha256_hex(statement)[:16]


# ---------- secp256k1: BIP-340 Schnorr and ECDSA verification (valun-forum src/crypto/secp256k1.mjs) ----------
P, N, G = vb.P, vb.N, vb.G


def _as_bytes(x):
    """Bytes as given, or bytes from hex (either case, no spaces): TypeError or ValueError for anything else."""
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    if isinstance(x, str) and _HEX.fullmatch(x):
        return bytes.fromhex(x)
    raise TypeError('expected bytes or an even-length hex string')


def _tagged_hash(tag, *parts):
    th = hashlib.sha256(tag.encode('ascii')).digest()
    h = hashlib.sha256(th + th)
    for p in parts:
        h.update(p)
    return h.digest()


def _lift_x(x):
    """BIP-340 lift_x: the point with x-coordinate x and an even y (SignatureError when there is none)."""
    if x >= P:
        raise vb.SignatureError('x out of range')
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        raise vb.SignatureError('x is not on the curve')
    return (x, y if y % 2 == 0 else P - y)


def bip340_verify(sig, msg, pubkey_x):
    """True iff `sig` (64 bytes) is a valid BIP-340 signature of `msg` (bytes; the forum signs sha256(statement)) by
    the 32-byte x-only key `pubkey_x`. Bytes or hex. Refuses r >= p, s >= n, a key with no point, and R at infinity or
    with an odd y. Never raises."""
    try:
        sig, msg, pk = _as_bytes(sig), _as_bytes(msg), _as_bytes(pubkey_x)
        if len(sig) != 64 or len(pk) != 32:
            return False
        point = _lift_x(int.from_bytes(pk, 'big'))
        r, s = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged_hash('BIP0340/challenge', sig[:32], pk, msg), 'big') % N
        big_r = vb._affine(vb._add(vb._mul(s, G), vb._mul((N - e) % N, point)))
        return big_r is not None and big_r[1] % 2 == 0 and big_r[0] == r
    except (vb.SignatureError, ValueError, TypeError, ArithmeticError):
        return False


def parse_der(sig):
    """Strict DER (30 len 02 rlen r 02 slen s, minimal positive integers, nothing after): (r, s), or None."""
    try:
        b = _as_bytes(sig)
    except (TypeError, ValueError):
        return None
    if len(b) < 8 or len(b) > 72 or b[0] != 0x30 or b[1] != len(b) - 2:
        return None
    pos = 2

    def read_int():
        nonlocal pos
        if pos + 2 > len(b) or b[pos] != 0x02:
            return None
        n = b[pos + 1]
        pos += 2
        if n == 0 or n > 33 or pos + n > len(b):
            return None
        v = b[pos:pos + n]
        pos += n
        if v[0] & 0x80:                                     # negative
            return None
        if n > 1 and v[0] == 0 and not v[1] & 0x80:         # not minimal
            return None
        return int.from_bytes(v, 'big')
    r = read_int()
    if r is None:
        return None
    s = read_int()
    if s is None or pos != len(b):
        return None
    return r, s


def ecdsa_verify(sig, msg_hash, pubkey):
    """True iff `sig` (64-byte r || s, else strict DER) is a valid ECDSA signature of the 32-byte `msg_hash` by the
    33-byte compressed key `pubkey`. Bytes or hex. Refuses r or s outside [1, n-1] and a key that is not a point; a
    high s is valid (as the forum verifies it). Never raises."""
    try:
        sig, h, pk = _as_bytes(sig), _as_bytes(msg_hash), _as_bytes(pubkey)
        if len(h) != 32:
            return False
        if len(sig) == 64:
            r, s = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')
        else:
            der = parse_der(sig)
            if der is None:
                return False
            r, s = der
        if not (0 < r < N and 0 < s < N):
            return False
        q = vb.decompress(pk)
        z = int.from_bytes(h, 'big') % N
        w = pow(s, -1, N)
        big_r = vb._affine(vb._add(vb._mul(z * w % N, G), vb._mul(r * w % N, q)))
        return big_r is not None and big_r[0] % N == r
    except (vb.SignatureError, ValueError, TypeError, ArithmeticError):
        return False


def basis_verify(sig, msg, pubkey):
    """valun.basis.verify over bytes or hex (65-byte signature, 33-byte compressed key); never raises."""
    try:
        return vb.verify(_as_bytes(sig), _as_bytes(msg), _as_bytes(pubkey)) is True
    except (vb.SignatureError, ValueError, TypeError, ArithmeticError):
        return False


def x_only_public_key(secret):
    """The 32-byte x-only (BIP-340) public key of a 32-byte secret."""
    return vb.public_key(_secret(secret))[1:]


def resolve_scheme(sig_scheme, pubkey, sig):
    """The scheme a post names (one of SCHEMES: bad_sig_scheme otherwise), or, when it names none, the one its key and
    signature imply: an x-only key is bip340, a 65-byte signature basis-schnorr, a DER-looking one ecdsa.
    sig_scheme_required when that is ambiguous (a 64-byte signature with a 33-byte key: bip340 or ecdsa)."""
    if sig_scheme is not None:
        if not isinstance(sig_scheme, str) or sig_scheme not in SCHEMES:
            raise ForumError('bad_sig_scheme', f"sig_scheme must be one of {', '.join(SCHEMES)}")
        return sig_scheme
    if isinstance(pubkey, str) and _XONLY_PK.fullmatch(pubkey):
        return 'bip340'
    if isinstance(sig, str) and len(sig) == 130:
        return 'basis-schnorr'
    if isinstance(sig, str) and sig.startswith('30') and len(sig) != 128:
        return 'ecdsa'
    raise ForumError('sig_scheme_required', 'a 64-byte signature with a 33-byte key could be bip340 or ecdsa: say '
                                            'which in sig_scheme')


def verify_statement(scheme, statement, pubkey_hex, sig_hex):
    """Does `sig_hex` sign `statement` with `pubkey_hex` under `scheme` (the reference's verifyStatement)? basis-schnorr
    over the statement's UTF-8 bytes with a compressed key; bip340 over its sha256 with the key's x-coordinate (a
    32-byte key, or a 33-byte one without its first byte); ecdsa over its sha256 with a compressed key. Never raises."""
    try:
        msg = statement.encode('utf-8')
        pk, sig = _as_bytes(pubkey_hex), _as_bytes(sig_hex)
        if scheme == 'basis-schnorr':
            return bool(_COMPRESSED_PK.fullmatch(pubkey_hex)) and basis_verify(sig, msg, pk)
        if scheme == 'bip340':
            return bip340_verify(sig, hashlib.sha256(msg).digest(), pk[1:] if len(pk) == 33 else pk)
        if scheme == 'ecdsa':
            return bool(_COMPRESSED_PK.fullmatch(pubkey_hex)) and ecdsa_verify(sig, hashlib.sha256(msg).digest(), pk)
        return False
    except Exception:  # noqa: BLE001 - a verifier that fails accepts nothing
        return False


# ---------- signing ----------
def _secret(secret):
    """32 secret bytes (bytes, or 64 hex characters) in [1, n-1]: bad_secret otherwise (its value never shown)."""
    try:
        s = _as_bytes(secret.strip() if isinstance(secret, str) else secret)
    except (TypeError, ValueError):
        s = b''
    if len(s) != 32 or not 0 < int.from_bytes(s, 'big') < N:
        raise ForumError('bad_secret', 'the signing key must be 32 bytes (64 hex characters), a secp256k1 secret key')
    return s


def _now_ms():
    return int(time.time() * 1000)


def sign_post(square, category, body, secret_bytes, *, timestamp_ms=None):
    """A post signed with `secret_bytes` (a Valun profile's key: basis-schnorr, the 33-byte compressed key): {id,
    statement, payload}, payload being what POST /api/v1/posts takes (domain, category, pubkey, timestamp_ms, body,
    sig, sig_scheme), its body the canonical body's JSON. `square`: a key or its domain; timestamp_ms: now by default.
    Nothing is sent. Raises ForumError for a square, category, body, key or timestamp the forum would refuse."""
    sq = square_of(square)
    cat = category_of(sq, category)
    secret = _secret(secret_bytes)
    canonical = canonicalize_body(body)
    ts = _now_ms() if timestamp_ms is None else timestamp_ms
    if not _timestamp_ok(ts):
        raise ForumError('bad_timestamp', 'timestamp_ms must be a positive integer (epoch milliseconds) within 2^53 - 1')
    pk = vb.public_key(secret)
    pubkey, domain = pk.hex(), SQUARE_DOMAINS[sq]
    statement = statement_for(domain, cat, pubkey, ts, sha256_hex(canonical))
    sig = vb.sign(statement.encode('utf-8'), secret, pk).hex()
    payload = {'domain': domain, 'category': cat, 'pubkey': pubkey, 'timestamp_ms': ts, 'body': json.loads(canonical),
               'sig': sig, 'sig_scheme': 'basis-schnorr'}
    return {'id': post_id_for(statement), 'statement': statement, 'payload': payload}


# ---------- verification ----------
CHECKS = ('domain', 'category', 'pubkey', 'sig', 'timestamp_ms', 'sig_scheme', 'body', 'body_sha256', 'statement', 'id',
          'signature')


def _iso(ms):
    try:
        # Integer arithmetic preserves every millisecond and avoids the platform
        # timestamp range (Windows' timestamp conversion stops before year 9999).
        value = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)
        return value.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    except (OverflowError, OSError, ValueError):
        return f'{ms} ms'


def _as_post(post):
    """A post as served (GET /api/v1/posts/{id}), a payload (what POST /api/v1/posts takes), or sign_post's result
    ({id, statement, payload}), as one dict of a post's fields."""
    if isinstance(post, dict) and isinstance(post.get('payload'), dict) and 'domain' not in post:
        out = dict(post['payload'])
        for k in ('id', 'statement'):
            if k in post:
                out[k] = post[k]
        return out
    return post


def verify_post(post):
    """Check a post offline, without trusting the forum's own verdict (its `verified`): its domain and category, its
    key, signature and timestamp shapes, its scheme, its canonical body (the body rules), each derived field it shows
    against the one derived here (body_sha256, statement and id; one it leaves out is derived), and the signature over
    the derived statement (verify_statement): what the forum checks of a submission (checkSubmission, but for the
    clock and each category's own fields) and of a stored post (recheckRecord). The forum's unsigned words (square,
    url, received_at_ms, canonical_body, verified) decide nothing. `post`: a post as served, a payload, or sign_post's
    result. Never raises.

    Returns {valid, id, pubkey, domain, square, category, sig_scheme, timestamp_ms, statement, body_sha256, checks,
    code, reason}: checks has one entry per check (CHECKS order) {check, ok (True, False, or None when an earlier
    failure left nothing to check), code, detail}; code and reason are the first failure's (None when valid). id is the
    post's own (else the derived one); statement and body_sha256 the derived ones. A seeded example (an unsigned post
    the forum operator wrote) is not valid: code seeded."""
    result = {'valid': False, 'id': None, 'pubkey': None, 'domain': None, 'square': None, 'category': None,
              'sig_scheme': None, 'timestamp_ms': None, 'statement': None, 'body_sha256': None, 'checks': [],
              'code': None, 'reason': None}
    checks = result['checks']

    def check(name, ok, code=None, detail=''):
        checks.append({'check': name, 'ok': ok, 'code': None if ok else code, 'detail': detail})
        if ok is False and result['code'] is None:
            result['code'], result['reason'] = code, f'{name}: {detail}'
        return ok is True

    def skipped(name, why):
        checks.append({'check': name, 'ok': None, 'code': None, 'detail': f'not checked: {why}'})

    p = _as_post(post)
    if not isinstance(p, dict):
        check('post', False, 'bad_post', 'a post is a JSON object')
        return result
    p = _by_value(p)
    pid = p.get('id')
    result['id'] = pid if isinstance(pid, str) else None
    if p.get('seeded') is True:
        check('signed', False, 'seeded', 'an unsigned example written by the forum operator: there is nothing to verify, '
                                         'and it is not evidence of anything')
        return result
    domain, category, pubkey, ts, sig = (p.get(k) for k in ('domain', 'category', 'pubkey', 'timestamp_ms', 'sig'))

    # Only what is signed decides (as the reference's recheckRecord): the square a post shows, its url, received_at_ms,
    # canonical_body and the forum's own verified are the forum's words; result['square'] is the domain's.
    sq = DOMAIN_TO_SQUARE.get(domain) if isinstance(domain, str) else None
    if sq is None:
        check('domain', False, 'bad_domain', 'domain must be ' + ', '.join(list(SQUARE_DOMAINS.values())[:-1])
              + ' or ' + list(SQUARE_DOMAINS.values())[-1])
    else:
        check('domain', True, detail=f'{domain} ({SQUARES[sq]["name"]})')
        result['domain'], result['square'] = domain, sq
    if sq is None:
        skipped('category', 'the domain is not a .forum square')
    elif isinstance(category, str) and category in SQUARES[sq]['categories']:
        check('category', True, detail=f"{category} ({SQUARES[sq]['categories'][category]})")
        result['category'] = category
    else:
        check('category', False, 'bad_category', f"category must be one of {', '.join(CATEGORIES[sq])} on {domain}")
    key_ok = isinstance(pubkey, str) and bool(_COMPRESSED_PK.fullmatch(pubkey) or _XONLY_PK.fullmatch(pubkey))
    if check('pubkey', key_ok, 'bad_pubkey', ('33-byte compressed key' if len(pubkey) == 66 else '32-byte x-only key')
             if key_ok else 'pubkey must be lowercase hex: 33-byte compressed (02/03...) or, for bip340, 32-byte x-only'):
        result['pubkey'] = pubkey
    sig_ok = isinstance(sig, str) and bool(_SIG_HEX.fullmatch(sig)) and len(sig) % 2 == 0 and 16 <= len(sig) <= 144
    check('sig', sig_ok, 'bad_sig', f'{len(sig) // 2}-byte signature' if sig_ok else
          'sig must be lowercase hex (65-byte basis-schnorr, 64-byte bip340, or ecdsa compact/DER)')
    ts_ok = _timestamp_ok(ts)
    if check('timestamp_ms', ts_ok, 'bad_timestamp', f'signed at {_iso(ts)} (the signer\'s clock)' if ts_ok else
             'timestamp_ms must be a positive integer (epoch milliseconds) within 2^53 - 1'):
        result['timestamp_ms'] = ts
    scheme = None
    if not (key_ok and sig_ok):
        skipped('sig_scheme', 'the key or the signature is not well formed')
    else:
        try:
            scheme = resolve_scheme(p.get('sig_scheme'), pubkey, sig)
        except ForumError as e:
            check('sig_scheme', False, e.code, str(e))
        else:
            if scheme != 'bip340' and not _COMPRESSED_PK.fullmatch(pubkey):
                check('sig_scheme', False, 'bad_pubkey', f'{scheme} needs a 33-byte compressed key')
                scheme = None
            else:
                check('sig_scheme', True, detail=scheme + ('' if p.get('sig_scheme') is not None else
                                                           ' (not named: implied by the key and the signature)'))
                result['sig_scheme'] = scheme
    canonical = None
    try:
        canonical = canonicalize_body(p.get('body'))
    except ForumError as e:
        check('body', False, e.code, str(e))
    else:
        check('body', True, detail=f'canonical body: {len(canonical.encode("utf-8"))} bytes')
    digest = sha256_hex(canonical) if canonical is not None else None
    if digest is None:
        skipped('body_sha256', 'the body is not one the forum takes')
    elif 'body_sha256' not in p:
        check('body_sha256', True, detail='not given: derived from the body')
    elif p['body_sha256'] == digest:
        check('body_sha256', True, detail='body hash matches the body')
    else:
        check('body_sha256', False, 'body_hash_mismatch', "the post shows a body_sha256 that is not its body's")
    result['body_sha256'] = digest
    statement = None
    if result['domain'] and result['category'] and result['pubkey'] and ts_ok and digest:
        statement = statement_for(domain, category, pubkey, ts, digest)
        result['statement'] = statement
        if 'statement' not in p:
            check('statement', True, detail='not given: derived from the post')
        elif p['statement'] == statement:
            check('statement', True, detail='the statement matches the post')
        else:
            check('statement', False, 'statement_mismatch', 'the post shows a statement that is not the one its fields make')
    else:
        skipped('statement', 'an earlier check failed')
    if statement is None:
        skipped('id', 'there is no statement to derive it from')
    else:
        derived_id = post_id_for(statement)
        if pid is None:
            check('id', True, detail=f'not given: derived, {derived_id}')
            result['id'] = derived_id
        elif pid == derived_id:
            check('id', True, detail='id is vf_ + sha256(statement)[:16]')
        else:
            check('id', False, 'id_mismatch', f'the post\'s id is not vf_ + sha256(statement)[:16] ({derived_id})')
    if statement is None or scheme is None:
        skipped('signature', 'an earlier check failed')
    elif verify_statement(scheme, statement, pubkey, sig):
        check('signature', True, detail=f'{scheme} signature verifies over the statement')
    else:
        check('signature', False, 'bad_signature', f'the {scheme} signature does not verify over the statement')
    result['valid'] = result['code'] is None and all(c['ok'] is True for c in checks)
    return result


def _short(v, limit=40):
    """A value a post or an argument holds, quoted for a message: never more than about `limit` characters, and never
    an exception (verify_post never raises)."""
    try:
        text = json.dumps(v[:limit] if isinstance(v, str) else v, ensure_ascii=True, default=lambda o: type(o).__name__)
    except (TypeError, ValueError, RecursionError):
        text = type(v).__name__
    return text if len(text) <= limit + 2 else text[:limit] + '...'


# ---------- the transport ----------
FORUM_SERVER_ENV = 'VALUN_FORUM_SERVER'     # one forum URL for every square (a local valun-forum), else each domain
DEFAULT_TIMEOUT_S = 20
READ_RETRY_WAITS = (0.5, 1.5)               # a read whose answer was cut is sent again after each (three tries)
PROXY_STATUSES = (502, 503, 504)
MAX_ANSWER_BYTES = 8 * 1024 * 1024          # an answer (gzip-decoded) larger than this is bad_response, too_large
_SETUP_CUT = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLEOFError, ssl.SSLZeroReturnError)
USER_AGENT = f'valun/{__version__} (valun-forum client; python)'
POST_SENT = ('. The post was sent, so the forum may hold it: read it back by its id (valun forum show ID) before '
             'posting it again')
_sleep = time.sleep                         # the waits between the tries of a read (tests replace it)


class _NoClose:
    """Leave out the `Connection: close` urllib adds to every request (fix inbox #248: Fly's edge cut long answers to
    it); urllib still closes the socket once the answer is read."""

    def do_open(self, http_class, req, **kw):
        class _Conn(http_class):
            def request(self, method, url, body=None, headers={}, *, encode_chunked=False):  # noqa: B006 - http.client's
                headers = {k: v for k, v in headers.items() if k.lower() != 'connection'}
                return super().request(method, url, body=body, headers=headers, encode_chunked=encode_chunked)
        return super().do_open(_Conn, req, **kw)


class _HTTPHandler(_NoClose, urllib.request.HTTPHandler):
    pass


class _HTTPSHandler(_NoClose, urllib.request.HTTPSHandler):
    pass


class _Redirects(urllib.request.HTTPRedirectHandler):
    """A read follows a redirect to another http(s) address; a post never does (nor is it turned into a read): the
    redirect is then answered as the error it is (ForumError redirected)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.get_method() not in ('GET', 'HEAD') or urllib.parse.urlsplit(newurl).scheme.lower() not in ('http', 'https'):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    """The handlers a forum request goes through: this machine's proxy settings, http and https (certificates
    verified: ssl.create_default_context), HTTP errors raised, redirects as _Redirects says. No file:, ftp: or data:."""
    opener = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(), _HTTPHandler(),
              _HTTPSHandler(context=ssl.create_default_context()), urllib.request.HTTPDefaultErrorHandler(),
              _Redirects(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(h)
    return opener


def _clean_origin(url, where='the forum server'):
    """An http(s) URL with a host (and an optional path below which /api/v1 is), without its final slash; bad_server
    for anything else (nothing is sent)."""
    if not isinstance(url, str) or not url.strip():
        raise ForumError('bad_server', f'{where} must be an http(s) URL, such as https://valun.forum')
    u = url.strip().rstrip('/')
    try:
        parts = urllib.parse.urlsplit(u)
        host, _port = parts.hostname, parts.port
    except ValueError:
        host = None
        parts = None
    if parts is None or parts.scheme.lower() not in ('http', 'https') or not host or parts.query or parts.fragment \
            or parts.username or parts.password:
        raise ForumError('bad_server', f'{where} must be an http(s) URL with a host and no query, user or password, '
                                       f'such as https://valun.forum (got {_short(u, 80)})')
    return u


def forum_origin(square='valun', base_url=None):
    """Where a square's API is read: `base_url` (one URL for every square, or a mapping from square key to URL, '*' for
    the others), else VALUN_FORUM_SERVER, else https://<the square's domain>."""
    sq = 'valun' if square in (None, 'all') else square_of(square)
    url = base_url.get(sq) or base_url.get('*') if isinstance(base_url, dict) else base_url
    if not url:
        url = os.environ.get(FORUM_SERVER_ENV, '').strip() or None
    if not url:
        return f'https://{SQUARE_DOMAINS[sq]}'
    return _clean_origin(url, f'the forum server for {sq}' if isinstance(base_url, dict) else 'the forum server')


def _origin_words(url):
    try:
        u = urllib.parse.urlsplit(url)
        return f'{u.scheme}://{u.netloc}'
    except ValueError:
        return 'the forum'


def _error_words(err):
    name, text = type(err).__name__, str(err).strip()
    return text if text.startswith(name) else f'{name}: {text}' if text else name


def _read(resp):
    """An answer's bytes, gzip-decoded when its Content-Encoding says gzip, at most MAX_ANSWER_BYTES (bad_response,
    too_large, past it). A gzip stream that ends early was cut short (IncompleteRead)."""
    raw = resp.read(MAX_ANSWER_BYTES + 1)
    if len(raw) > MAX_ANSWER_BYTES:
        raise ForumError('bad_response', f'the answer is larger than {MAX_ANSWER_BYTES} bytes, so it was not read',
                         None, {'cause': 'too_large'})
    headers = getattr(resp, 'headers', None)
    enc = headers.get('Content-Encoding') if headers is not None else None
    if not raw or not isinstance(enc, str) or enc.strip().lower() not in ('gzip', 'x-gzip'):
        return raw
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(raw, MAX_ANSWER_BYTES + 1)
    except zlib.error:
        raise http.client.IncompleteRead(raw) from None
    if len(out) > MAX_ANSWER_BYTES:
        raise ForumError('bad_response', f'the answer is larger than {MAX_ANSWER_BYTES} bytes once decompressed, so it '
                         'was not read', None, {'cause': 'too_large'})
    if not d.eof:
        raise http.client.IncompleteRead(raw)
    return out


def _request(method, url, body=None, timeout=None):
    """One forum request, its answer's JSON. A read (GET) is sent again after each of READ_RETRY_WAITS when its
    answer was cut, when its connection was cut while it was set up, when its answer is not JSON, or when a proxy
    answered 502, 503 or 504 itself; a post never is (post_entry reads it back). Raises ForumError (the class's
    words)."""
    t = DEFAULT_TIMEOUT_S if timeout is None else timeout
    origin = _origin_words(url)
    headers = {'Accept': 'application/json', 'Accept-Encoding': 'gzip', 'User-Agent': USER_AGENT}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    safe = method in ('GET', 'HEAD')
    unknown = {} if safe else {'outcome': 'unknown'}
    sent = '' if safe else POST_SENT
    tries = 1 + (len(READ_RETRY_WAITS) if safe else 0)
    for attempt in range(tries):
        again = attempt + 1 < tries
        times = f', {attempt + 1} tries' if attempt else ''
        try:
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            with _opener().open(req, timeout=t) as r:
                raw = _read(r)
                status = getattr(r, 'status', None)
        except urllib.error.HTTPError as e:
            try:
                j = loads(_read(e))
            except Exception:  # noqa: BLE001 - an error answer that is not JSON (a proxy's page), or cut short
                j = None
            finally:
                try:
                    e.close()
                except Exception:  # noqa: BLE001
                    pass
            j = j if isinstance(j, dict) else {}
            if 300 <= e.code < 400:
                raise ForumError('redirected', f'{origin} answered with a redirect (HTTP {e.code}), which a post is never '
                                 'sent on to: nothing was posted', e.code, {'cause': 'redirect'}) from None
            named = isinstance(j.get('error'), str) and j['error']
            if safe and again and e.code in PROXY_STATUSES and not named:
                _sleep(READ_RETRY_WAITS[attempt])
                continue
            if not safe and e.code in PROXY_STATUSES and not named:
                raise ForumError('http_error', f'HTTP {e.code} from a proxy or gateway between this machine and {origin}, '
                                 "not the forum's own answer" + sent, e.code,
                                 {'cause': 'proxy_answered', **unknown}) from None
            message = j.get('message') if isinstance(j.get('message'), str) and j.get('message') else f'HTTP {e.code} from {origin}'
            raise ForumError(named or 'http_error', message, e.code,
                             {k: v for k, v in j.items() if k not in ('ok', 'error', 'message')}) from None
        except urllib.error.URLError as e:
            reason = e.reason
            if safe and again and isinstance(reason, _SETUP_CUT):
                _sleep(READ_RETRY_WAITS[attempt])
                continue
            raise ForumError('unreachable', f'cannot reach {origin}: {_error_words(reason)}{times}', None,
                             {'cause': 'not_connected', 'transport_error': type(reason).__name__}) from None
        except ForumError as e:
            if not safe:
                e.extra.update(unknown)
            raise
        except TimeoutError as e:
            # Sent, and no answer within the timeout: the forum may be busy. Never sent again (a second try would wait as
            # long again and add to its load).
            raise ForumError('unreachable', f'{origin} did not answer within {t:g} s ({_error_words(e)})'
                             + (sent or ': it may be busy, or something between this machine and the forum held the '
                                        'answer; try again in a minute'), None,
                             {'cause': 'timed_out', 'transport_error': type(e).__name__, **unknown}) from None
        except (http.client.HTTPException, OSError) as e:
            # The request went out and its answer was cut: closed with no answer (RemoteDisconnected), cut short
            # (IncompleteRead), or reset.
            if safe and again:
                _sleep(READ_RETRY_WAITS[attempt])
                continue
            raise ForumError('unreachable', f'the connection to {origin} was cut before its whole answer arrived '
                             f'({_error_words(e)}{times})' + (sent or '. The forum was reached, so this is the network '
                                                                    'between (or a proxy, VPN or antivirus on it), not '
                                                                    'a refusal: try again'), None,
                             {'cause': 'connection_cut', 'transport_error': type(e).__name__, **unknown}) from None
        try:
            return loads(raw) if raw else None
        except ValueError:
            if safe and again:
                _sleep(READ_RETRY_WAITS[attempt])
                continue
            raise ForumError('bad_response', f'the answer from {origin} is not JSON (HTTP {status}, {len(raw)} bytes'
                             f'{times}): it was cut short, or something between this machine and the forum (a captive '
                             'portal, a proxy or antivirus) answered instead' + sent, None,
                             {'cause': 'not_json', 'http_status': status, **unknown}) from None
    raise AssertionError('unreachable code')    # pragma: no cover - every try returns, continues or raises


def answer_lost(e):
    """Was the answer to a post lost, so that the forum may hold it: a cut connection or no answer in time after it
    was sent, an answer that is not JSON, or a proxy's own 502, 503 or 504?"""
    if not isinstance(e, ForumError):
        return False
    cause = e.extra.get('cause')
    return ((e.code == 'unreachable' and cause in ('connection_cut', 'timed_out'))
            or (e.code == 'bad_response' and cause in ('not_json', 'too_large'))
            or (e.code == 'http_error' and cause == 'proxy_answered'))


# ---------- the API ----------
def _limit(limit):
    if not _is_int(limit) or not 1 <= limit <= 200:
        raise ForumError('bad_arguments', 'limit must be a whole number from 1 to 200')
    return limit


def list_posts(square='valun', *, category=None, limit=20, before=None, include_seeded=False, base_url=None,
               verify=False, timeout=None):
    """GET /api/v1/posts: a square's posts, newest first ({square, category, count, posts, next_before}). square: a
    key, a domain, or 'all'; category: one of its categories; limit 1 to 200; before: the next_before of the page
    before (received_at_ms). include_seeded adds the forum operator's unsigned examples (seeded: true). Each post
    carries the forum's own `verified`; with verify=True it is replaced by this machine's verdict (verify_post), and
    `verification` holds the checks."""
    sq = 'all' if isinstance(square, str) and square.strip().lower() == 'all' else square_of(square)
    q = {'square': sq, 'limit': _limit(limit)}
    if category is not None:
        cats = CATEGORIES[sq] if sq != 'all' else {c for cs in CATEGORIES.values() for c in cs}
        c = category.strip().lower() if isinstance(category, str) else None
        if c not in cats:
            raise ForumError('bad_category', f"category must be one of {', '.join(sorted(cats))}"
                             + (f' on {SQUARE_DOMAINS[sq]}' if sq != 'all' else ''))
        q['category'] = c
    if before is not None:
        if not _is_int(before) or not 0 <= before < 10 ** 16:
            raise ForumError('bad_arguments', 'before must be a whole number of milliseconds (a next_before)')
        q['before'] = before
    if include_seeded:
        q['include_seeded'] = '1'
    out = _request('GET', f'{forum_origin(sq, base_url)}/api/v1/posts?{urllib.parse.urlencode(q)}', timeout=timeout)
    if not isinstance(out, dict) or not isinstance(out.get('posts'), list):
        raise ForumError('bad_response', 'the forum answered a post list without its posts', None, {'cause': 'shape'})
    if verify:
        out['posts'] = [_verified(p) if isinstance(p, dict) else p for p in out['posts']]
    return out


def _verified(post, asked=None):
    """`post` with this machine's verdict: verified (True only when verify_post finds it valid, and it is the post
    asked for), server_verified (what the forum said) and verification (verify_post's whole report)."""
    out = dict(post)
    v = verify_post(post)
    if asked is not None and post.get('id') != asked:
        v = dict(v, valid=False, code='wrong_post', reason=f'the forum answered another post than {asked}')
    out['server_verified'] = post.get('verified')
    out['verified'] = v['valid']
    out['verification'] = v
    return out


def get_post(post_id, *, square='valun', base_url=None, timeout=None):
    """GET /api/v1/posts/{id}, verified here (verify_post) before it is returned: `verified` is this machine's verdict
    (the forum's own is server_verified), `verification` its checks; a post other than the one asked for is never
    verified. square only picks where it is read (every square serves every post). not_found (404) or
    hidden_by_operator (410) as the forum answers them."""
    if not isinstance(post_id, str) or not _ANY_ID.fullmatch(post_id.strip()):
        raise ForumError('bad_post_id', 'a post id is vf_ followed by 16 hex characters')
    pid = post_id.strip()
    post = _request('GET', f'{forum_origin(square, base_url)}/api/v1/posts/{urllib.parse.quote(pid, safe="")}',
                    timeout=timeout)
    if not isinstance(post, dict):
        raise ForumError('bad_response', 'the forum answered something other than a post', None, {'cause': 'shape'})
    return _verified(post, pid)


def _posted(signed, answer, **flags):
    out = dict(answer) if isinstance(answer, dict) else {}
    out.setdefault('ok', True)
    out.setdefault('id', signed['id'])
    out['id_matches'] = out.get('id') == signed['id']
    out.update(flags)
    out['statement'] = signed['statement']
    out['payload'] = signed['payload']
    return out


def _held(signed, origin, timeout):
    """The post the forum holds under the signed post's id (verified), None when it holds none (404), or raise."""
    try:
        post = get_post(signed['id'], base_url=origin, timeout=timeout)
    except ForumError as e:
        if e.code == 'not_found':
            return None
        raise
    return post


def post_entry(square, category, body, secret_bytes, *, base_url=None, timestamp_ms=None, timeout=None):
    """Sign a post (sign_post) and POST it to its square: the forum's answer ({ok, id, url, api, square, category,
    sig_scheme, pubkey, received_at_ms}) with the statement and payload signed, and id_matches (the forum's id is the
    one derived here). The forum takes a statement once:
      - stale_timestamp (this machine's clock more than 10 minutes from the forum's, timestamp_ms not given): signed
        again once with the forum's time (details.server_time_ms) and sent;
      - duplicate (the same statement posted already): the post the forum holds, with duplicate True;
      - an answer lost on the way (answer_lost): the post is read back by its id (read_back True when the forum holds
        it); when it holds none, the same signed payload is sent once more (resent True), which the forum takes at most
        once. Otherwise the error is raised with extra id and outcome 'unknown'.
    Everything else the forum refuses is raised as its ForumError (invalid_body with details.problems, bad_signature,
    rate_limited with details.retry_after_ms, ...)."""
    signed = sign_post(square, category, body, secret_bytes, timestamp_ms=timestamp_ms)
    sq = DOMAIN_TO_SQUARE[signed['payload']['domain']]
    origin = forum_origin(sq, base_url)
    url = f'{origin}/api/v1/posts'
    resigned = False
    while True:
        try:
            return _posted(signed, _request('POST', url, signed['payload'], timeout=timeout))
        except ForumError as e:
            server_ms = (e.extra.get('details') or {}).get('server_time_ms') if isinstance(e.extra.get('details'), dict) else None
            if e.code == 'stale_timestamp' and timestamp_ms is None and not resigned and _timestamp_ok(server_ms):
                signed = sign_post(sq, category, body, secret_bytes, timestamp_ms=server_ms)
                resigned = True
                continue
            if e.code == 'duplicate':
                held = _held(signed, origin, timeout)
                return _posted(signed, {'ok': True, 'id': signed['id'], 'post': held}, duplicate=True)
            if not answer_lost(e):
                raise
            lost = e
            break
    try:
        held = _held(signed, origin, timeout)
    except ForumError as e2:
        raise ForumError(lost.code, f'{lost} (and reading it back failed too: {e2})', lost.status,
                         {**lost.extra, 'id': signed['id'], 'outcome': 'unknown',
                          'read_back': {'found': None, 'error': e2.code}}) from None
    if held is not None:
        return _posted(signed, {'ok': True, 'id': signed['id'], 'url': held.get('url'), 'post': held},
                       read_back=True, lost=lost.code)
    try:
        return _posted(signed, _request('POST', url, signed['payload'], timeout=timeout), resent=True, lost=lost.code)
    except ForumError as e3:
        if e3.code == 'duplicate':
            return _posted(signed, {'ok': True, 'id': signed['id'], 'post': _held(signed, origin, timeout)},
                           duplicate=True, resent=True)
        e3.extra.update({'id': signed['id'], 'read_back': {'found': False}})
        if answer_lost(e3):
            e3.extra['outcome'] = 'unknown'
        raise


def list_rings(*, base_url=None, timeout=None):
    """GET /api/v1/clearing/rings on clearing.forum: the 3-hop and 4-hop rings of live Loop Intents that could be set
    off at par ({as_of_ms, live, seeded_examples}; the forum's examples are never mixed with live intents)."""
    return _request('GET', f"{forum_origin('clearing', base_url)}/api/v1/clearing/rings", timeout=timeout)


def list_matches(*, base_url=None, timeout=None):
    """GET /api/v1/endorse/matches on endorse.forum: aval requests matched with underwriters' terms ({as_of_ms,
    advisory, live, seeded_examples}). A match creates nothing: a guarantee exists only once signed and accepted."""
    return _request('GET', f"{forum_origin('endorse', base_url)}/api/v1/endorse/matches", timeout=timeout)


def list_bounties(*, base_url=None, timeout=None):
    """GET /api/v1/bounties on valun.forum: the open bounties, the forum's own and the community's."""
    return _request('GET', f"{forum_origin('valun', base_url)}/api/v1/bounties", timeout=timeout)

"""Wave 33 (valun 0.8.21; WIRE-SPEC sections 0-3): Credits, Standing Redemption Counters, presentments, certificates of
dishonor and git-native bounty bills. Standard library only (the Hermes plugin's valun_core vendors it as it is); the
JavaScript client's js/src/presentment.js is the same module, verdict for verdict and word for word, and
spec/vectors/wave33.json (spec/vectors/generate_wave33.py) pins the two.

Credits (section 0). A Credit is a display unit only: 1 Credit = CREDIT_SCALE (1,000,000) of the network's base unit
(nanoERG on valun-testnet-1). Every signed body keeps exact whole base units; format_credits and parse_credits convert
with integer arithmetic only, never a float.

The signed bodies (each one exact set of keys, hashed as sha256 of its canonical JSON, signed with basis-schnorr over the
UTF-8 bytes of a Valun statement):
  valun-counter/1      an issuer's standing promise to take its own notes back at par for listed services, within an SLA
                       and a queue size: valun-pilot/counter-publish/1\\n<counter_hash>; withdrawn with
                       valun-pilot/counter-withdraw/1\\n<counter_id>.
  valun-presentment/1  a holder presenting the issuer's notes at that counter, linked to the deal it proposes at the same
                       time: valun-pilot/presentment-open/1\\n<presentment_hash> (the holder's key).
  valun-protest/1      the server's certificate of a presentment the issuer did not honor in time, carrying the holder's
                       signature over valun-pilot/presentment-protest/1\\n<presentment_id>\\n<protest_id>.
  valun-bill/1         a bounty on a GitHub issue or pull request: valun-pilot/bill-post/1\\n<bill_hash>; awarded with
                       valun-pilot/bill-award/1\\n<bill_id>\\n<deal_id>\\n<merge_sha or none>, withdrawn with
                       valun-pilot/bill-withdraw/1\\n<bill_id>.

The verifiers (verify_counter, verify_presentment, verify_protest, verify_bill) read no clock and send nothing: they say
whether a body is of its protocol's form, which network it is signed for, and whether its signature is the named key
over its statement. A signature shows what a key signed. It does not show that a counter is still active, that a holder
held the notes it presented, that an issuer did not deliver, or that a bill was paid: those are the server's word.

Numbers are read by value, as JSON.parse reads them (client.canonical_strict, the wave-31 decision): 5 and 5.0 are one
JSON number, so both clients take an integral float as that integer, and never a bool (True is not 1 here). Text is
refused when it holds a control, format (bidi, zero-width), surrogate, private-use or unassigned character, a line or
paragraph separator, a noncharacter, or another Default_Ignorable_Code_Point (single line). Unassigned code points are
not refused: which ones are unassigned depends on each runtime's Unicode version (Python 3.14 has 16.0, Node 24 has 17.0),
so refusing them would make the two clients' verdicts differ (Wave 33 parity sweep). Identifiers are ASCII patterns, so
no confusable letter can stand in one."""
import copy
import re
import secrets
import unicodedata
from datetime import datetime, timedelta, timezone

from . import client as vc

CREDIT_SCALE = 1_000_000
# The server's per-deal cap (lib/pilot/core.mjs PRICE_CAP: pc(1000), 1000 PC-sized units of the network's scale), in base
# units on valun-testnet-1: 1000 Credits.
PRICE_CAP = 1_000 * CREDIT_SCALE
MAX_SAFE_INTEGER = vc.MAX_SAFE_INTEGER
CREDITS_TEXT_MAX = 32               # characters of a Credits amount parse_credits reads at most

# The one honesty line of every public bill comment (gh.py's footer; the server's /bill/:id page says the same).
HONESTY_FOOTNOTE = ('Signed locally with secp256k1; issued notes commit to a public cryptographic state tree (no wallet, '
                    'seed phrase, or gas needed to sign or verify). On valun-testnet-1, credits and test reserves carry no '
                    'real-money value.')

COUNTER_PROTOCOL = 'valun-counter/1'
PRESENTMENT_PROTOCOL = 'valun-presentment/1'
PROTEST_PROTOCOL = 'valun-protest/1'
BILL_PROTOCOL = 'valun-bill/1'

COUNTER_FIELDS = ('protocol', 'network', 'counter_id', 'issuer', 'services', 'accepts_own_notes_at_par',
                  'response_sla_hours', 'max_concurrent_presentments', 'created_at', 'expires_at')
COUNTER_SERVICE_FIELDS = ('deliverable', 'price', 'service', 'title', 'unit')
PRESENTMENT_FIELDS = ('protocol', 'network', 'presentment_id', 'counter_id', 'counter_hash', 'issuer', 'holder', 'service',
                      'amount', 'unit', 'deal_id', 'deal_terms_hash', 'created_at')
PROTEST_FIELDS = ('protocol', 'network', 'protest_id', 'presentment_id', 'counter_id', 'deal_id', 'issuer', 'holder',
                  'amount', 'unit', 'sla_due_at', 'protested_at', 'holder_signature')
BILL_FIELDS = ('protocol', 'network', 'bill_id', 'issuer', 'repo', 'issue_number', 'title', 'deliverable', 'verify_hint',
               'amount', 'unit', 'counter_id', 'redeemable_summary', 'created_at', 'expires_at')

COUNTER_SERVICES_MAX = 10
COUNTER_SLA_HOURS_MAX = 168
COUNTER_CONCURRENT_MAX = 20
MAX_TTL_DAYS = 90
MAX_TTL_MS = MAX_TTL_DAYS * 86_400_000
ISSUE_NUMBER_MAX = 10_000_000
# Text fields: (least, most) characters (code points); every one is a single line of safe text.
COUNTER_TEXT = {'title': (1, 120), 'deliverable': (1, 300)}
BILL_TEXT = {'title': (1, 140), 'deliverable': (1, 500), 'verify_hint': (0, 300), 'redeemable_summary': (1, 280)}

COUNTER_ID_RE = re.compile(r'vctr_[0-9a-f]{16}')
PRESENTMENT_ID_RE = re.compile(r'vpr_[0-9a-f]{16}')
PROTEST_ID_RE = re.compile(r'vpst_[0-9a-f]{16}')
BILL_ID_RE = re.compile(r'vb_[0-9a-f]{16}')
DEAL_ID_RE = re.compile(r'vd_[0-9a-f]{16}')
GUARANTEE_ID_RE = re.compile(r'vg_[0-9a-f]{16}')
PARTICIPANT_ID_RE = re.compile(r'vp_[0-9a-f]{12}')
HANDLE_RE = re.compile(r'[a-z][a-z0-9_-]{2,23}')
SERVICE_SLUG_RE = re.compile(r'[a-z0-9][a-z0-9_-]{1,39}')
HEX64_RE = re.compile(r'[0-9a-f]{64}')
MERGE_SHA_RE = re.compile(r'[0-9a-f]{7,64}')
REPO_RE = re.compile(r'([A-Za-z0-9_.-]{1,39})/([A-Za-z0-9_.-]{1,100})')
PR_URL_RE = re.compile(r'https://github\.com/([A-Za-z0-9_.-]{1,39})/([A-Za-z0-9_.-]{1,100})/(pull|issues)/([1-9][0-9]{0,9})')
_CREDITS_RE = re.compile(r'(0|[1-9][0-9]*)(?:\.([0-9]+))?')
_LINE_BREAKS = (0x2028, 0x2029)
# The general categories refused in signed text: control, format, surrogate, private use. Never Cn (unassigned): the
# runtimes' Unicode versions differ, so it would split the verdicts (module docstring).
_UNSAFE_CATEGORIES = ('Cc', 'Cf', 'Cs', 'Co')

# The verdicts' codes, each with its problem (js/src/presentment.js PROBLEMS gives the same words).
PROBLEMS = {'missing_field': 'a signed field is missing',
            'unknown_field': 'it has a field its protocol does not sign',
            'wrong_protocol': 'it is not of the protocol expected',
            'wrong_network': 'it is signed for another network than the one expected, or for no network this client knows',
            'bad_field': 'a signed field is not of its form',
            'bad_time': 'its times are not of their form or order',
            'unhashable': 'it cannot be hashed',
            'counter_mismatch': 'it does not match the counter it names',
            'presentment_mismatch': 'it does not match the presentment it names',
            'bad_signature': 'its signature is not the named key over its statement'}


class CreditsError(ValueError):
    """A Credits amount parse_credits refuses: code bad_type, bad_number, bad_format, too_many_decimals, negative, zero or
    too_large."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# ---------- Credits (section 0) ----------
def format_credits(n):
    """A whole number of base units as people read it in Credits: 1_000_000 -> '1 Credit', 5_000_000 -> '5 Credits',
    900_000 -> '0.9 Credits', 2_750_000 -> '2.75 Credits', 0 -> '0 Credits'. Integer arithmetic only. TypeError for a
    bool or anything but a whole number from 0 to 2^53 - 1 (read by value: 5.0 is 5)."""
    v = vc.js_safe_int(n)
    if v is None or v < 0:
        raise TypeError('format_credits takes a whole number of base units from 0 to 2^53 - 1')
    whole, frac = divmod(v, CREDIT_SCALE)
    text = str(whole) if frac == 0 else f'{whole}.{frac:06d}'.rstrip('0')
    return f"{text} {'Credit' if v == CREDIT_SCALE else 'Credits'}"


def parse_credits(value):
    """A Credits amount as base units, exactly: an int (5 is 5 Credits) or a decimal string ('5', '0.9', '2.50') with at most
    6 decimals, from 1 base unit to PRICE_CAP. Refused (CreditsError, its code): a bool or anything but a number or text
    (bad_type); a number that is not a safe whole number, NaN or an infinity (bad_number); text that is not plain decimal
    digits (scientific notation, signs, spaces, NaN, Infinity, '.5', '5.', '05': bad_format); more than 6 decimals
    (too_many_decimals); a negative amount (negative); zero (zero); more than PRICE_CAP (too_large)."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise CreditsError('bad_type', 'a Credits amount is a whole number or decimal text such as "5" or "0.9"')
    if not isinstance(value, str):
        n = vc.js_safe_int(value)
        if n is None:
            raise CreditsError('bad_number', 'a Credits amount given as a number must be a whole number; write decimals as '
                                             'text ("0.9")')
        units = n * CREDIT_SCALE
    else:
        if len(value) > CREDITS_TEXT_MAX:
            raise CreditsError('bad_format', f'a Credits amount is at most {CREDITS_TEXT_MAX} characters')
        negative = value.startswith('-')
        m = _CREDITS_RE.fullmatch(value[1:] if negative else value)
        if m is None:
            raise CreditsError('bad_format', 'a Credits amount is plain decimal digits, such as 5, 0.9 or 2.50')
        if m.group(2) is not None and len(m.group(2)) > 6:
            raise CreditsError('too_many_decimals', 'a Credits amount has at most 6 decimals (1 base unit is 0.000001 '
                                                    'Credits)')
        units = int(m.group(1)) * CREDIT_SCALE + int((m.group(2) or '').ljust(6, '0'))
        if negative:
            units = -units
    if units < 0:
        raise CreditsError('negative', 'a Credits amount is positive')
    if units == 0:
        raise CreditsError('zero', 'a Credits amount is at least 0.000001 Credits (1 base unit)')
    if units > PRICE_CAP:
        raise CreditsError('too_large', f'a Credits amount is at most {format_credits(PRICE_CAP)} (the network\'s per-deal '
                                        'cap)')
    return units


# ---------- statements ----------
def counter_publish_statement(counter_hash):
    return vc.statement('counter-publish', counter_hash)


def counter_withdraw_statement(counter_id):
    return vc.statement('counter-withdraw', counter_id)


def presentment_open_statement(presentment_hash):
    return vc.statement('presentment-open', presentment_hash)


def presentment_protest_statement(presentment_id, protest_id):
    return vc.statement('presentment-protest', presentment_id, protest_id)


def bill_post_statement(bill_hash):
    return vc.statement('bill-post', bill_hash)


def bill_award_statement(bill_id, deal_id, merge_sha=None):
    """merge_sha: 7 to 64 lowercase hex, or None (written 'none')."""
    return vc.statement('bill-award', bill_id, deal_id, 'none' if merge_sha is None else merge_sha)


def bill_withdraw_statement(bill_id):
    return vc.statement('bill-withdraw', bill_id)


def body_hash(body):
    """sha256 of a body's canonical JSON (client.canonical_strict: the one domain both clients hash alike; the server's
    canonical() writes the same bytes for every body of these protocols). ValunError bad_terms when it cannot be hashed."""
    return vc.sha256_hex(vc.canonical_strict(body))


counter_hash = body_hash
presentment_hash = body_hash
bill_hash = body_hash


# ---------- the shape of each field ----------
def _int_in(v, lo, hi):
    n = vc.js_safe_int(v)
    return n is not None and lo <= n <= hi


def _matches(rx, v):
    return isinstance(v, str) and rx.fullmatch(v) is not None


def _ignorable(cp):
    return any(lo <= cp <= hi for lo, hi in vc._IGNORABLE)


def noncharacter(cp):
    """Is code point `cp` one of Unicode's 66 noncharacters (U+FDD0..U+FDEF, and U+xFFFE and U+xFFFF of every plane)?
    A fixed set, the same in every Unicode version."""
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


def unsafe_char(ch):
    """Is `ch` refused in signed text: a control, format, surrogate or private-use character, a line or paragraph
    separator, a noncharacter or another Default_Ignorable_Code_Point? Version-independent (never Cn)."""
    cp = ord(ch)
    return (cp in _LINE_BREAKS or unicodedata.category(ch) in _UNSAFE_CATEGORIES or noncharacter(cp) or _ignorable(cp))


def safe_line(v, lo, hi):
    """Is `v` one line of safe text of lo to hi characters (code points), not blank unless it may be empty?"""
    if not isinstance(v, str) or not lo <= len(v) <= hi:
        return False
    if v and not v.strip():
        return False
    return not any(unsafe_char(ch) for ch in v)


def _party_ok(v):
    return (isinstance(v, dict) and len(v) == 2 and 'id' in v and 'pubkey' in v
            and _matches(PARTICIPANT_ID_RE, v['id']) and vc._is_pubkey(v['pubkey']))


def repo_ok(v):
    """Is `v` a GitHub owner/repo (^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$), neither part . or ..?"""
    m = REPO_RE.fullmatch(v) if isinstance(v, str) else None
    return m is not None and m.group(1) not in ('.', '..') and m.group(2) not in ('.', '..')


def pr_url_ok(v):
    """Is `v` https://github.com/<owner>/<repo>/(pull|issues)/<n>, exactly (no query, fragment or other host)?"""
    m = PR_URL_RE.fullmatch(v) if isinstance(v, str) else None
    return m is not None and repo_ok(f'{m.group(1)}/{m.group(2)}')


def _iso_ms(v):
    return vc._iso_to_ms(v) if isinstance(v, str) else None


def _utf16_first(keys):
    return min(keys, key=vc._utf16_order)


def _verdict(code, field=None, hash_key=None, h=None, body=None, **extra):
    text = lambda v: v if isinstance(v, str) else None  # noqa: E731 - the signed domain, when it is text
    out = {'ok': code is None, 'code': code, 'field': field}
    if hash_key:
        out[hash_key] = h
    out.update(extra)
    out.update({'network': text(body.get('network')) if isinstance(body, dict) else None,
                'protocol': text(body.get('protocol')) if isinstance(body, dict) else None,
                'problem': PROBLEMS.get(code)})
    return out


class _Refused(Exception):
    def __init__(self, code, field=None):
        super().__init__(code)
        self.code, self.field = code, field


def _fields(body, fields, protocol, expected_network, exact=True):
    """The checks every body starts with, in order: an object; the network expected (RT32-08: a valid signature over
    another network's body is a replay, never a pass); its keys (missing ones by protocol order, unknown ones by UTF-16
    order); its protocol; a network this client knows. Returns the unit of that network."""
    if not isinstance(body, dict):
        raise _Refused('missing_field')
    net = body.get('network')
    if expected_network and isinstance(net, str) and net != expected_network:
        raise _Refused('wrong_network', 'network')
    for k in fields:
        if k not in body:
            raise _Refused('missing_field', k)
    if exact:
        extra = [k for k in body if k not in fields]
        if extra:
            raise _Refused('unknown_field', _utf16_first(extra))
    if body['protocol'] != protocol:
        raise _Refused('wrong_protocol', 'protocol')
    if not isinstance(net, str) or net not in vc.NETWORKS:
        raise _Refused('wrong_network', 'network')
    return vc.NETWORKS[net]['unit']


def _check_times(body, start, end):
    a, b = _iso_ms(body[start]), _iso_ms(body[end])
    if a is None:
        raise _Refused('bad_time', start)
    if b is None:
        raise _Refused('bad_time', end)
    if b <= a or b - a > MAX_TTL_MS:
        raise _Refused('bad_time', end)


def check_counter(body, expected_network=None):
    """Refuse (_Refused) a valun-counter/1 body that is not of its form (WIRE-SPEC 1.1)."""
    unit = _fields(body, COUNTER_FIELDS, COUNTER_PROTOCOL, expected_network)
    if not _matches(COUNTER_ID_RE, body['counter_id']):
        raise _Refused('bad_field', 'counter_id')
    if not _party_ok(body['issuer']):
        raise _Refused('bad_field', 'issuer')
    services = body['services']
    if not isinstance(services, list) or not 1 <= len(services) <= COUNTER_SERVICES_MAX:
        raise _Refused('bad_field', 'services')
    seen = set()
    for i, s in enumerate(services):
        where = f'services[{i}]'
        if not isinstance(s, dict):
            raise _Refused('bad_field', where)
        for k in COUNTER_SERVICE_FIELDS:
            if k not in s:
                raise _Refused('missing_field', f'{where}.{k}')
        extra = [k for k in s if k not in COUNTER_SERVICE_FIELDS]
        if extra:
            raise _Refused('unknown_field', f'{where}.{_utf16_first(extra)}')
        if not _matches(SERVICE_SLUG_RE, s['service']) or s['service'] in seen:
            raise _Refused('bad_field', f'{where}.service')
        seen.add(s['service'])
        for k, (lo, hi) in COUNTER_TEXT.items():
            if not safe_line(s[k], lo, hi):
                raise _Refused('bad_field', f'{where}.{k}')
        if not _int_in(s['price'], 1, PRICE_CAP):
            raise _Refused('bad_field', f'{where}.price')
        if s['unit'] != unit:
            raise _Refused('bad_field', f'{where}.unit')
    if body['accepts_own_notes_at_par'] is not True:
        raise _Refused('bad_field', 'accepts_own_notes_at_par')
    if not _int_in(body['response_sla_hours'], 1, COUNTER_SLA_HOURS_MAX):
        raise _Refused('bad_field', 'response_sla_hours')
    if not _int_in(body['max_concurrent_presentments'], 1, COUNTER_CONCURRENT_MAX):
        raise _Refused('bad_field', 'max_concurrent_presentments')
    _check_times(body, 'created_at', 'expires_at')


def check_presentment(body, expected_network=None):
    """Refuse (_Refused) a valun-presentment/1 body that is not of its form (WIRE-SPEC 2.1)."""
    unit = _fields(body, PRESENTMENT_FIELDS, PRESENTMENT_PROTOCOL, expected_network)
    for k, rx in (('presentment_id', PRESENTMENT_ID_RE), ('counter_id', COUNTER_ID_RE), ('counter_hash', HEX64_RE)):
        if not _matches(rx, body[k]):
            raise _Refused('bad_field', k)
    for k in ('issuer', 'holder'):
        if not _party_ok(body[k]):
            raise _Refused('bad_field', k)
    if body['holder']['id'] == body['issuer']['id']:
        raise _Refused('bad_field', 'holder')
    if not _matches(SERVICE_SLUG_RE, body['service']):
        raise _Refused('bad_field', 'service')
    if not _int_in(body['amount'], 1, PRICE_CAP):
        raise _Refused('bad_field', 'amount')
    if body['unit'] != unit:
        raise _Refused('bad_field', 'unit')
    for k, rx in (('deal_id', DEAL_ID_RE), ('deal_terms_hash', HEX64_RE)):
        if not _matches(rx, body[k]):
            raise _Refused('bad_field', k)
    if _iso_ms(body['created_at']) is None:
        raise _Refused('bad_time', 'created_at')


def check_protest(body, expected_network=None):
    """Refuse (_Refused) a valun-protest/1 certificate that is not of its form (WIRE-SPEC 2.3 item 3). Keys beyond the
    certificate's are left alone: the holder's signature covers only its ids."""
    unit = _fields(body, PROTEST_FIELDS, PROTEST_PROTOCOL, expected_network, exact=False)
    for k, rx in (('protest_id', PROTEST_ID_RE), ('presentment_id', PRESENTMENT_ID_RE), ('counter_id', COUNTER_ID_RE),
                  ('deal_id', DEAL_ID_RE)):
        if not _matches(rx, body[k]):
            raise _Refused('bad_field', k)
    for k in ('issuer', 'holder'):
        if not _party_ok(body[k]):
            raise _Refused('bad_field', k)
    if body['holder']['id'] == body['issuer']['id']:
        raise _Refused('bad_field', 'holder')
    if not _int_in(body['amount'], 1, PRICE_CAP):
        raise _Refused('bad_field', 'amount')
    if body['unit'] != unit:
        raise _Refused('bad_field', 'unit')
    due, at = _iso_ms(body['sla_due_at']), _iso_ms(body['protested_at'])
    if due is None:
        raise _Refused('bad_time', 'sla_due_at')
    if at is None or at <= due:
        raise _Refused('bad_time', 'protested_at')


def check_bill(body, expected_network=None):
    """Refuse (_Refused) a valun-bill/1 body that is not of its form (WIRE-SPEC 3.1)."""
    unit = _fields(body, BILL_FIELDS, BILL_PROTOCOL, expected_network)
    if not _matches(BILL_ID_RE, body['bill_id']):
        raise _Refused('bad_field', 'bill_id')
    if not _party_ok(body['issuer']):
        raise _Refused('bad_field', 'issuer')
    if not repo_ok(body['repo']):
        raise _Refused('bad_field', 'repo')
    if not _int_in(body['issue_number'], 1, ISSUE_NUMBER_MAX):
        raise _Refused('bad_field', 'issue_number')
    for k in ('title', 'deliverable', 'verify_hint'):
        lo, hi = BILL_TEXT[k]
        if not safe_line(body[k], lo, hi):
            raise _Refused('bad_field', k)
    if not _int_in(body['amount'], 1, PRICE_CAP):
        raise _Refused('bad_field', 'amount')
    if body['unit'] != unit:
        raise _Refused('bad_field', 'unit')
    if body['counter_id'] is not None and not _matches(COUNTER_ID_RE, body['counter_id']):
        raise _Refused('bad_field', 'counter_id')
    lo, hi = BILL_TEXT['redeemable_summary']
    if not safe_line(body['redeemable_summary'], lo, hi):
        raise _Refused('bad_field', 'redeemable_summary')
    _check_times(body, 'created_at', 'expires_at')


def _expected(expected_network):
    if expected_network is not None and not isinstance(expected_network, str):
        raise TypeError('expected_network is the name of the network the body must be signed for')
    return expected_network or None


def _hashed(body):
    try:
        return body_hash(body)
    except vc.ValunError:
        raise _Refused('unhashable') from None


# ---------- the verifiers ----------
def verify_counter(counter, signature, expected_network=None):
    """Check a valun-counter/1 body and its issuer's signature offline: {ok, code, field, counter_hash, network, protocol,
    problem}. code: missing_field, unknown_field, wrong_protocol, wrong_network, bad_field, bad_time, unhashable,
    bad_signature (field: which one, when one is to blame). expected_network: the network it must be signed for (None or
    '': any this client knows). TypeError for an expected_network that is not text. js/src/presentment.js verifyCounter
    gives the same verdict, field for field."""
    expected = _expected(expected_network)
    try:
        check_counter(counter, expected)
        h = _hashed(counter)
    except _Refused as r:
        return _verdict(r.code, r.field, 'counter_hash', None, counter)
    if not vc._text_signed(counter['issuer']['pubkey'], counter_publish_statement(h), signature):
        return _verdict('bad_signature', 'signature', 'counter_hash', h, counter)
    return _verdict(None, None, 'counter_hash', h, counter)


def _counter_mismatch(presentment, counter):
    """The first field in which `presentment` does not match `counter` (a valun-counter/1 body), or None."""
    try:
        check_counter(counter)
        h = _hashed(counter)
    except _Refused:
        return 'counter'
    if presentment['counter_hash'] != h:
        return 'counter_hash'
    if presentment['counter_id'] != counter['counter_id']:
        return 'counter_id'
    if presentment['network'] != counter['network']:
        return 'network'
    if presentment['issuer'] != counter['issuer']:
        return 'issuer'
    entry = next((s for s in counter['services'] if s['service'] == presentment['service']), None)
    if entry is None:
        return 'service'
    if vc.js_safe_int(entry['price']) != vc.js_safe_int(presentment['amount']):
        return 'amount'
    return None


def verify_presentment(presentment, signature, expected_network=None, counter=None):
    """Check a valun-presentment/1 body and its holder's signature offline: {ok, code, field, presentment_hash, network,
    protocol, problem}; the codes of verify_counter, and counter_mismatch when `counter` (the valun-counter/1 body it
    presents at) is given and it does not name that counter, its issuer, one of its services at that service's price, or
    its network. js/src/presentment.js verifyPresentment gives the same verdict."""
    expected = _expected(expected_network)
    try:
        check_presentment(presentment, expected)
        h = _hashed(presentment)
    except _Refused as r:
        return _verdict(r.code, r.field, 'presentment_hash', None, presentment)
    if counter is not None:
        where = _counter_mismatch(presentment, counter)
        if where is not None:
            return _verdict('counter_mismatch', where, 'presentment_hash', h, presentment)
    if not vc._text_signed(presentment['holder']['pubkey'], presentment_open_statement(h), signature):
        return _verdict('bad_signature', 'signature', 'presentment_hash', h, presentment)
    return _verdict(None, None, 'presentment_hash', h, presentment)


PROTEST_BINDS = ('network', 'presentment_id', 'counter_id', 'deal_id', 'issuer', 'holder', 'amount', 'unit')


def verify_protest(protest, expected_network=None, presentment=None):
    """Check a valun-protest/1 certificate offline: {ok, code, field, protest_id, presentment_id, network, protocol,
    problem}: its form, protested_at after sla_due_at, and the holder's signature over
    valun-pilot/presentment-protest/1\\n<presentment_id>\\n<protest_id> (holder_signature). With `presentment` (the
    valun-presentment/1 body it protests), presentment_mismatch when the two name other ids, parties, amount, unit or
    network. It proves the holder protested; that the issuer did not deliver in time is the server's word.
    js/src/presentment.js verifyProtest gives the same verdict."""
    expected = _expected(expected_network)

    def ids(p):
        ok = isinstance(p, dict)
        return {'protest_id': p.get('protest_id') if ok and _matches(PROTEST_ID_RE, p.get('protest_id')) else None,
                'presentment_id': p.get('presentment_id') if ok and _matches(PRESENTMENT_ID_RE, p.get('presentment_id')) else None}
    try:
        check_protest(protest, expected)
    except _Refused as r:
        return _verdict(r.code, r.field, body=protest, **ids(protest))
    if presentment is not None:
        try:
            check_presentment(presentment)
        except _Refused:
            return _verdict('presentment_mismatch', 'presentment', body=protest, **ids(protest))
        for k in PROTEST_BINDS:
            a, b = protest[k], presentment[k]
            same = vc.js_safe_int(a) == vc.js_safe_int(b) if k == 'amount' else a == b
            if not same:
                return _verdict('presentment_mismatch', k, body=protest, **ids(protest))
    text = presentment_protest_statement(protest['presentment_id'], protest['protest_id'])
    if not vc._text_signed(protest['holder']['pubkey'], text, protest['holder_signature']):
        return _verdict('bad_signature', 'holder_signature', body=protest, **ids(protest))
    return _verdict(None, body=protest, **ids(protest))


def verify_bill(bill, signature=None, expected_network=None):
    """Check a valun-bill/1 body and its issuer's signature offline: {ok, code, field, bill_hash, network, protocol,
    problem}, with verify_counter's codes. `bill` is the body, or (signature None) a bill view or bundle that holds one
    (bill_body_of: {bill, signature}, {body, signature}, or the signed fields beside its signature). It proves who signed
    which bounty; whether it is open, awarded or paid is the server's word (lifecycle_stage). js/src/presentment.js
    verifyBill gives the same verdict."""
    expected = _expected(expected_network)
    if signature is None:
        body, signature = bill_body_of(bill)
    else:
        body = bill
    try:
        check_bill(body, expected)
        h = _hashed(body)
    except _Refused as r:
        return _verdict(r.code, r.field, 'bill_hash', None, body)
    if not vc._text_signed(body['issuer']['pubkey'], bill_post_statement(h), signature):
        return _verdict('bad_signature', 'signature', 'bill_hash', h, body)
    return _verdict(None, None, 'bill_hash', h, body)


# ---------- signed bodies inside the server's views ----------
def _body_of(view, nested, fields, id_key, sig_keys):
    """(body, signature) of a view: view[nested] or view['body'] when it is an object, else the view's own signed fields
    (id_key read from 'id' when the view has no id_key); the signature from the first of sig_keys the view holds as text.
    (None, None) for anything but an object."""
    if not isinstance(view, dict):
        return None, None
    sig = next((view[k] for k in sig_keys if isinstance(view.get(k), str)), None)
    for k in (nested, 'body'):
        if isinstance(view.get(k), dict):
            return view[k], sig
    body = {k: view[k] for k in fields if k in view}
    if id_key not in body and 'id' in view:
        body[id_key] = view['id']
    return {k: body[k] for k in fields if k in body}, sig


def counter_body_of(view):
    """(valun-counter/1 body, signature) of a counter as the server shows it: GET /participants/{id}/counter's `counter`,
    a {counter, signature} bundle, or the body's own fields beside its signature."""
    return _body_of(view, 'counter', COUNTER_FIELDS, 'counter_id', ('signature', 'issuer_signature'))


def presentment_body_of(view):
    """(valun-presentment/1 body, holder signature) of a presentment view or {presentment, signature} bundle."""
    return _body_of(view, 'presentment', PRESENTMENT_FIELDS, 'presentment_id',
                    ('signature', 'holder_signature', 'presentment_signature'))


def bill_body_of(view):
    """(valun-bill/1 body, issuer signature) of a bill view (GET /bills/{id}) or {bill, signature} bundle."""
    return _body_of(view, 'bill', BILL_FIELDS, 'bill_id', ('signature', 'issuer_signature', 'bill_signature'))


def protest_of(view):
    """The valun-protest/1 certificate a presentment view carries (its `protest`), or the view itself when it is one."""
    if isinstance(view, dict) and isinstance(view.get('protest'), dict):
        return view['protest']
    return view if isinstance(view, dict) and view.get('protocol') == PROTEST_PROTOCOL else None


# ---------- portable offline bill bundles (Wave 35, WIRE-SPEC 4.2: valun-bill-bundle/1) ----------
# One JSON file that carries a bill and what shows it was honored, checked with no network: the signed bill and its
# issuer's signature; the award (the issuer's signature over valun-pilot/bill-award/1\n<bill_id>\n<deal_id>\n<merge_sha or
# none>, beside the server's unsigned claimant, pull request, guarantee and time), or null; the issuer's signed
# valun-counter/1 ({counter, signature}), or null; a valun-note-receipt/1 of the awarded deal's note, or null; and the
# server's unsigned words about it (server_statement). js/src/presentment.js verifyBillBundle gives the same verdict.
BILL_BUNDLE_PROTOCOL = 'valun-bill-bundle/1'
BILL_BUNDLE_FIELDS = ('protocol', 'bill', 'signature', 'award', 'counter', 'receipt', 'server_statement')
BILL_AWARD_FIELDS = ('deal_id', 'merge_sha', 'signature', 'claimant_id', 'pr_url', 'guarantee_id', 'awarded_at')
BUNDLE_COUNTER_FIELDS = ('counter', 'signature')
BUNDLE_SERVER_FIELDS = ('state', 'lifecycle_stage', 'issuer_handle', 'claimant_handle')
_PORTABLE_BACKING = ('portable_guarantee_v2', 'portable_guarantee_v3')
_STAGE_RE = re.compile(r'[a-z_]{1,32}')

# The bundle verdict's codes, each with its problem (js/src/presentment.js BUNDLE_PROBLEMS gives the same words).
BUNDLE_PROBLEMS = {'not_a_bundle': 'it is not a JSON object',
                   'wrong_protocol': 'it is not a valun-bill-bundle/1',
                   'missing_field': 'a field of the bundle is missing',
                   'unknown_field': 'it has a field the bundle does not define',
                   'bad_field': 'a field of the bundle is not of its form',
                   'bad_bill': 'its bill does not verify',
                   'bad_award': "its award is not of its form or not signed by the bill's issuer",
                   'bad_counter': 'its counter does not verify',
                   'counter_mismatch': "its counter is not the bill issuer's, or not the one the bill names",
                   'bad_receipt': 'its note receipt does not verify',
                   'receipt_mismatch': "its note receipt is not of the awarded deal's note from the bill's issuer"}
# What no bundle proves, whatever it holds.
BILL_BUNDLE_LIMITS = (
    'Checked offline: nothing was read from a server. A signature shows which key signed what, not that the key is the '
    "issuer's now (Directory key match: not checked offline; compare the issuer's key with one you trust).",
    "That the bill is still open, awarded or paid, and that the counter is still active, is the server's word "
    '(server_statement is unsigned).',
    "The award's signature covers the bill id, the deal id and the merge commit only: its claimant, pull request, "
    "guarantee and time are the server's unsigned word.",
    "A note receipt's slice and cover are the server's unsigned statement at its as_of: an offline bundle cannot show "
    'that the units were not spent or the cover not released since.',
)


def _word(v, rx):
    return v if isinstance(v, str) and rx.fullmatch(v) is not None else None


def _bundle_counter_of(counter_view):
    """{counter, signature} of a counter as the server shows it (GET /participants/{id}/counter, its `counter`, or a
    {counter, signature} entry), or None when the answer holds no counter."""
    v = counter_view
    if not isinstance(v, dict):
        raise vc.ValunError('bad_arguments', 'counter_view is the counter as the server shows it; nothing was built')
    if 'protocol' not in v and 'counter' in v and not isinstance(v.get('signature'), str):
        v = v['counter']                    # GET /participants/{id}/counter: {..., active, counter: {fields, signature}}
        if v is None:
            return None
    body, sig = counter_body_of(v)
    if not body:
        raise vc.ValunError('bad_arguments', 'counter_view holds no valun-counter/1 body; nothing was built')
    return {'counter': copy.deepcopy(body), 'signature': sig}


def build_bill_bundle(bill_view, *, counter_view=None, receipt=None):
    """A valun-bill-bundle/1 of a bill as the server shows it (GET /bills/{id}, or a bundle): the signed bill and its
    signature, its award (signed fields and the server's unsigned ones) or None, the issuer's signed counter from
    counter_view (GET /participants/{id}/counter, or {counter, signature}) or None, the note receipt of the awarded
    deal's note (GET /deals/{deal_id}/receipt) or None, and the server's unsigned state words. Nothing is checked here
    (verify_bill_bundle does that) and nothing is read from a network. ValunError bad_arguments when bill_view holds no
    bill. js/src/presentment.js buildBillBundle builds the same object."""
    body, sig = bill_body_of(bill_view)
    if not body:
        raise vc.ValunError('bad_arguments', 'bill_view holds no valun-bill/1 body; nothing was built')
    award = bill_view.get('award')
    award = {k: copy.deepcopy(award.get(k)) for k in BILL_AWARD_FIELDS} if isinstance(award, dict) else None
    said = bill_view.get('server_statement')
    if not isinstance(said, dict):
        view_award = bill_view.get('award') if isinstance(bill_view.get('award'), dict) else {}
        said = {'state': bill_view.get('state'), 'lifecycle_stage': bill_view.get('lifecycle_stage'),
                'issuer_handle': bill_view.get('issuer_handle'), 'claimant_handle': view_award.get('claimant_handle')}
    said = {k: _word(said.get(k), HANDLE_RE if k.endswith('_handle') else _STAGE_RE) for k in BUNDLE_SERVER_FIELDS}
    if receipt is not None and not isinstance(receipt, dict):
        raise vc.ValunError('bad_arguments', 'receipt is a valun-note-receipt/1 object; nothing was built')
    return {'protocol': BILL_BUNDLE_PROTOCOL, 'bill': copy.deepcopy(body), 'signature': sig, 'award': award,
            'counter': _bundle_counter_of(counter_view) if counter_view is not None else None,
            'receipt': copy.deepcopy(receipt) if receipt is not None else None, 'server_statement': said}


def _award_verdict(award, bill):
    """The award of a bundle checked against its (verified) bill: {ok, code, field, deal_id, merge_sha, problem}."""
    ok = isinstance(award, dict)
    deal = award.get('deal_id') if ok and _matches(DEAL_ID_RE, award.get('deal_id')) else None
    sha = award.get('merge_sha') if ok and _matches(MERGE_SHA_RE, award.get('merge_sha')) else None

    def out(code, field=None):
        return {'ok': code is None, 'code': code, 'field': field, 'deal_id': deal, 'merge_sha': sha,
                'problem': PROBLEMS.get(code)}
    if not ok:
        return out('bad_field', 'award')
    for k in BILL_AWARD_FIELDS:
        if k not in award:
            return out('missing_field', k)
    extra = [k for k in award if k not in BILL_AWARD_FIELDS]
    if extra:
        return out('unknown_field', _utf16_first(extra))
    if deal is None:
        return out('bad_field', 'deal_id')
    if award['merge_sha'] is not None and sha is None:
        return out('bad_field', 'merge_sha')
    if award['claimant_id'] is not None and not _matches(PARTICIPANT_ID_RE, award['claimant_id']):
        return out('bad_field', 'claimant_id')
    if award['pr_url'] is not None and not pr_url_ok(award['pr_url']):
        return out('bad_field', 'pr_url')
    if award['guarantee_id'] is not None and not _matches(GUARANTEE_ID_RE, award['guarantee_id']):
        return out('bad_field', 'guarantee_id')
    if award['awarded_at'] is not None and _iso_ms(award['awarded_at']) is None:
        return out('bad_time', 'awarded_at')
    if not vc._text_signed(bill['issuer']['pubkey'], bill_award_statement(bill['bill_id'], deal, sha), award['signature']):
        return out('bad_signature', 'signature')
    return out(None)


def _counter_entry_check(entry, network):
    """A bundle's counter entry ({counter, signature}): its form, then verify_counter's verdict on `network` (None: any
    this client knows); and its counter_id when it is of its form."""
    ok = isinstance(entry, dict)
    body = entry.get('counter') if ok else None
    cid = body.get('counter_id') if isinstance(body, dict) and _matches(COUNTER_ID_RE, body.get('counter_id')) else None
    if not ok:
        v = _verdict('bad_field', 'counter', 'counter_hash', None, None)
    elif any(k not in entry for k in BUNDLE_COUNTER_FIELDS):
        v = _verdict('missing_field', next(k for k in BUNDLE_COUNTER_FIELDS if k not in entry), 'counter_hash', None, None)
    elif any(k not in BUNDLE_COUNTER_FIELDS for k in entry):
        v = _verdict('unknown_field', _utf16_first([k for k in entry if k not in BUNDLE_COUNTER_FIELDS]), 'counter_hash',
                     None, None)
    else:
        v = verify_counter(body, entry['signature'], network)
    return v, body, cid


def _counter_entry_verdict(entry, bill):
    """The counter of a bundle ({counter, signature}): verify_counter's verdict on the bill's network, then
    counter_mismatch when it is not the bill issuer's (id and key) or not the counter the bill names; with counter_id."""
    v, body, cid = _counter_entry_check(entry, bill['network'])
    if v['ok']:
        if body['issuer']['id'] != bill['issuer']['id'] or body['issuer']['pubkey'] != bill['issuer']['pubkey']:
            v = _verdict('counter_mismatch', 'issuer', 'counter_hash', v['counter_hash'], body)
        elif bill['counter_id'] is not None and body['counter_id'] != bill['counter_id']:
            v = _verdict('counter_mismatch', 'counter_id', 'counter_hash', v['counter_hash'], body)
    return {**v, 'counter_id': cid}


def _receipt_verdict(receipt, bill, award, now_ms):
    """The note receipt of a bundle: records.verify_note_receipt (its note's signatures verified, nothing failed), then
    receipt_mismatch when the bundle has no verified award, or the receipt is of another network, issuer or deal than
    the award's; covered_for_you: the units of its slice under portable cover whose signatures verified here and whose
    signed expiry has not passed (the server's FIFO allocation), else 0."""
    from . import records as vr
    r = vr.verify_note_receipt(receipt, now_ms)
    rec = receipt if isinstance(receipt, dict) else {}
    sl = rec.get('slice') if isinstance(rec.get('slice'), dict) else {}
    origin = sl.get('origin_deal_id') if _matches(DEAL_ID_RE, sl.get('origin_deal_id')) else None
    issuer = rec.get('issuer') if isinstance(rec.get('issuer'), dict) else {}
    holder = rec.get('holder') if isinstance(rec.get('holder'), dict) else {}
    holder_id = holder.get('id') if _matches(PARTICIPANT_ID_RE, holder.get('id')) else None
    claims = r['server_claims'] if isinstance(r['server_claims'], dict) else {}
    backing = claims.get('backing_type') if isinstance(claims.get('backing_type'), str) else None
    covered = vc.js_safe_int(claims.get('covered_units'))
    cover = claims.get('cover_by_signed_dates') if isinstance(claims.get('cover_by_signed_dates'), str) else None
    claimant = award.get('claimant_id') if isinstance(award, dict) and isinstance(award.get('claimant_id'), str) else None
    failed = [c['check'] for c in r['signature_checks'] if c['ok'] is False]
    code = field = None
    if not r['instrument_verified']:
        missing = [c['check'] for c in r['signature_checks'] if c['ok'] is None]
        code, field = 'bad_receipt', (failed or missing or ['receipt'])[0]
    elif award is None:
        code, field = 'receipt_mismatch', 'award'
    elif rec.get('network') != bill['network']:
        code, field = 'receipt_mismatch', 'network'
    elif issuer.get('id') != bill['issuer']['id'] or issuer.get('pubkey') != bill['issuer']['pubkey']:
        code, field = 'receipt_mismatch', 'issuer'
    elif origin is None or origin != award['deal_id']:
        code, field = 'receipt_mismatch', 'slice.origin_deal_id'
    counted = code is None and backing in _PORTABLE_BACKING and cover != 'expired' and covered is not None
    out = {'ok': code is None, 'code': code, 'field': field, 'status': r['status'],
           'instrument_verified': r['instrument_verified'], 'failed_checks': failed, 'origin_deal_id': origin,
           'holder_id': holder_id, 'holder_is_claimant': None if claimant is None or holder_id is None else holder_id == claimant,
           'backing_type': backing, 'covered_units': covered, 'cover_by_signed_dates': cover,
           'covered_for_you': covered if counted else 0, 'problem': BUNDLE_PROBLEMS.get(code)}
    if 'reason' in r:
        out['reason'] = r['reason']
    return out


def verify_bill_bundle(bundle, expected_network=None, now_ms=None):
    """Check a valun-bill-bundle/1 offline, reading no network: {ok, code, field, protocol, bill_id, bill_hash, network,
    bill, award, counter, receipt, covered_for_you, offline, problem, limitations}. In order: its form (exactly
    BILL_BUNDLE_FIELDS, protocol valun-bill-bundle/1); the bill and its issuer's signature (verify_bill, bill: its
    verdict; expected_network: the network it must be signed for); the award, when there is one (its form, and the bill
    issuer's signature over valun-pilot/bill-award/1\\n<bill_id>\\n<deal_id>\\n<merge_sha or none>); the counter, when
    there is one (verify_counter on the bill's network, the bill issuer's id and key, and the counter the bill names);
    the note receipt, when there is one (records.verify_note_receipt at now_ms, its note's signatures verified; of the
    awarded deal: slice.origin_deal_id == award.deal_id, from the bill's issuer, on the bill's network). code: the first
    that fails (BUNDLE_PROBLEMS), None when all pass; field: where (bill.<field>, award.<field>, counter.<field>,
    receipt.<check>). covered_for_you: the receipt's verified portable cover when the whole bundle verifies (else 0),
    None without a receipt. Parts
    after a bill that does not verify are not checked (None). TypeError for an expected_network that is not text; it
    does not raise for a malformed bundle. js/src/presentment.js verifyBillBundle gives the same verdict."""
    expected = _expected(expected_network)
    out = {'ok': False, 'code': None, 'field': None,
           'protocol': bundle.get('protocol') if isinstance(bundle, dict) and isinstance(bundle.get('protocol'), str) else None,
           'bill_id': None, 'bill_hash': None, 'network': None, 'bill': None, 'award': None, 'counter': None,
           'receipt': None, 'covered_for_you': None, 'offline': True, 'problem': None,
           'limitations': list(BILL_BUNDLE_LIMITS)}

    def done(code, field=None):
        out.update(ok=code is None, code=code, field=field, problem=BUNDLE_PROBLEMS.get(code))
        if code is not None and out['receipt'] is not None:
            out['covered_for_you'] = 0          # no cover counts in a bundle that does not verify
        return out
    if not isinstance(bundle, dict):
        return done('not_a_bundle')
    if 'protocol' in bundle and bundle['protocol'] != BILL_BUNDLE_PROTOCOL:
        return done('wrong_protocol', 'protocol')
    for k in BILL_BUNDLE_FIELDS:
        if k not in bundle:
            return done('missing_field', k)
    extra = [k for k in bundle if k not in BILL_BUNDLE_FIELDS]
    if extra:
        return done('unknown_field', _utf16_first(extra))
    if bundle['server_statement'] is not None and not isinstance(bundle['server_statement'], dict):
        return done('bad_field', 'server_statement')
    body = bundle['bill']
    sig = bundle['signature'] if isinstance(bundle['signature'], str) else ''
    bill = verify_bill(body, sig, expected)
    out.update(bill=bill, bill_hash=bill['bill_hash'], network=bill['network'],
               bill_id=body.get('bill_id') if isinstance(body, dict) and _matches(BILL_ID_RE, body.get('bill_id')) else None)
    if not bill['ok']:
        f = bill['field']
        return done('bad_bill', 'signature' if bill['code'] == 'bad_signature' else f'bill.{f}' if f else 'bill')
    award = None
    if bundle['award'] is not None:
        out['award'] = _award_verdict(bundle['award'], body)
        award = bundle['award'] if out['award']['ok'] else None
    if bundle['counter'] is not None:
        out['counter'] = _counter_entry_verdict(bundle['counter'], body)
    if bundle['receipt'] is not None:
        out['receipt'] = _receipt_verdict(bundle['receipt'], body, award, now_ms)
        out['covered_for_you'] = out['receipt']['covered_for_you']
    for part in ('award', 'counter', 'receipt'):
        v = out[part]
        if v is not None and not v['ok']:
            code = {'award': 'bad_award', 'counter': v['code'] if v['code'] == 'counter_mismatch' else 'bad_counter',
                    'receipt': v['code']}[part]
            f = v['field']
            return done(code, f if f and (f == part or f.startswith(f'{part}.')) else f'{part}.{f}' if f else part)
    return done(None)


# ---------- portable offline counter bundles (Wave 36, WIRE-SPEC-W36 4: valun-counter-bundle/1) ----------
# One JSON file that carries a Standing Redemption Counter and its issuer's public record, checked with no network: the
# issuer's signed valun-counter/1 ({counter, signature}); its public budget card with its proof (GET
# /participants/{id}/card?proof=1), or null; the valun-protest/1 certificates of dishonor against the issuer (GET
# /presentments?issuer=<id>&state=protested), or null; and the server's unsigned words about the counter
# (server_statement). js/src/presentment.js verifyCounterBundle gives the same verdict.
COUNTER_BUNDLE_PROTOCOL = 'valun-counter-bundle/1'
COUNTER_BUNDLE_FIELDS = ('protocol', 'counter', 'card', 'protests', 'server_statement')
COUNTER_BUNDLE_SERVER_FIELDS = ('handle', 'state', 'open_presentments', 'honored_presentments', 'dishonored_presentments')
COUNTER_BUNDLE_PROTESTS_MAX = 1000      # certificates a bundle (or its card's dishonor record) carries at most
_COUNTS = ('open_presentments', 'honored_presentments', 'dishonored_presentments')

# The counter bundle verdict's codes, each with its problem (js/src/presentment.js COUNTER_BUNDLE_PROBLEMS: same words).
COUNTER_BUNDLE_PROBLEMS = {'not_a_bundle': 'it is not a JSON object',
                           'wrong_protocol': 'it is not a valun-counter-bundle/1',
                           'missing_field': 'a field of the bundle is missing',
                           'unknown_field': 'it has a field the bundle does not define',
                           'bad_field': 'a field of the bundle is not of its form',
                           'bad_counter': 'its counter does not verify',
                           'bad_card': 'its card packet does not verify',
                           'card_mismatch': "its card is not the counter issuer's (participant, network or key)",
                           'bad_protest': 'a certificate of dishonor does not verify',
                           'protest_mismatch': "a certificate of dishonor is not against the counter's issuer, or of "
                                               'another network',
                           'dishonor_mismatch': "its certificates of dishonor are not those its card's dishonor record "
                                                'counts'}
# What no counter bundle proves, whatever it holds.
COUNTER_BUNDLE_LIMITS = (
    'Checked offline: nothing was read from a server. A signature shows which key signed what, not that the key is the '
    "issuer's now (Directory key match: not checked offline; compare the issuer's key with one you trust).",
    "That the counter is still active, its queue and its honored and dishonored counts, are the server's word "
    '(server_statement is unsigned).',
    "A protest's holder signature shows the holder protested, not that the issuer failed to deliver: that is the "
    "server's word.",
    "The card's dishonor record is the server's statement, bound to the card's hash: an offline bundle cannot show that "
    "no certificate was left out of it unless the issuer signed that card (the card's agent_signed).",
)


def _count_word(v):
    n = vc.js_safe_int(v)
    return n if n is not None and n >= 0 else None


def build_counter_bundle(counter_read, *, card=None, protests=None):
    """A valun-counter-bundle/1 of a counter as the server shows it (GET /participants/{id}/counter, a {counter,
    signature} entry, or a bundle): the issuer's signed counter and its signature; `card`, the issuer's public budget
    card with its proof (GET /participants/{id}/card?proof=1), or None; `protests`, the certificates of dishonor against
    the issuer (valun-protest/1 certificates, or presentment views that carry one), or None; and the server's unsigned
    words (its handle, the counter's state and its presentment counts). Nothing is checked here (verify_counter_bundle
    does that) and nothing is read from a network. ValunError bad_arguments when counter_read holds no counter, card is
    not an object, or protests is not a list of certificates. js/src/presentment.js buildCounterBundle builds the same
    object."""
    view = counter_read
    if isinstance(view, dict) and view.get('protocol') == COUNTER_BUNDLE_PROTOCOL:
        view = view.get('counter')          # a bundle: its {counter, signature} entry
    entry = _bundle_counter_of(view)
    if entry is None:
        raise vc.ValunError('bad_arguments', 'the participant shows no counter: a counter bundle needs one; nothing was built')
    if card is not None and not isinstance(card, dict):
        raise vc.ValunError('bad_arguments', 'card is the budget card packet as the server shows it; nothing was built')
    certs = None
    if protests is not None:
        if not isinstance(protests, (list, tuple)):
            raise vc.ValunError('bad_arguments', 'protests is a list of valun-protest/1 certificates; nothing was built')
        certs = []
        for p in protests:
            cert = protest_of(p)
            if cert is None:
                raise vc.ValunError('bad_arguments', 'each protest is a valun-protest/1 certificate, or a presentment '
                                                     'view that carries one; nothing was built')
            certs.append(copy.deepcopy(cert))
    said = counter_read.get('server_statement')
    if not isinstance(said, dict):
        nested = counter_read.get('counter') if isinstance(counter_read.get('counter'), dict) else {}
        stats = counter_read.get('stats') if isinstance(counter_read.get('stats'), dict) else {}
        state = nested.get('state') if 'state' in nested else counter_read.get('state')
        if state is None and isinstance(counter_read.get('active'), bool):
            state = 'active' if counter_read['active'] else None
        said = {'handle': counter_read.get('handle', nested.get('issuer_handle')), 'state': state,
                **{k: stats.get(k) for k in _COUNTS}}
    said = {'handle': _word(said.get('handle'), HANDLE_RE), 'state': _word(said.get('state'), _STAGE_RE),
            **{k: _count_word(said.get(k)) for k in _COUNTS}}
    return {'protocol': COUNTER_BUNDLE_PROTOCOL, 'counter': entry, 'card': copy.deepcopy(card) if card is not None else None,
            'protests': certs, 'server_statement': said}


def _protest_entry_verdict(protest, counter):
    """One certificate of dishonor checked against a (verified) counter: verify_protest on the counter's network (its
    wrong_network is a protest_mismatch, _protest_codes), then protest_mismatch when it is against another issuer (id:
    a key the issuer used before signed it, so its key is not compared)."""
    v = verify_protest(protest, counter['network'])
    if v['ok'] and protest['issuer']['id'] != counter['issuer']['id']:
        v = _verdict('protest_mismatch', 'issuer', body=protest, protest_id=v['protest_id'],
                     presentment_id=v['presentment_id'])
        v['problem'] = COUNTER_BUNDLE_PROBLEMS['protest_mismatch']
    return v


def _protest_codes(v):
    return 'protest_mismatch' if v['code'] in ('protest_mismatch', 'wrong_network') else 'bad_protest'


def _card_verdict(card, counter, mandate_record_pubkey, now_ms):
    """The card of a bundle checked against its (verified) counter: card_verify.verify_card_packet (code: its code when
    the packet does not verify), then card_mismatch when it is not the issuer's (agent id, network, the issuer's key
    among its agent_pubkeys, its agent's key when it names one), then each certificate of its dishonor record
    (bad_protest or protest_mismatch, field dishonored_own_note.protests[i].<field>)."""
    from . import card_verify
    issuer = counter['issuer']
    out = {'ok': False, 'code': None, 'field': None, 'card_hash': None, 'agent_id': None, 'issuer_key_listed': None,
           'mandate_verified': None, 'mandate_agent_pubkey': None, 'issuer_key_bound': None, 'agent_signed': None,
           'dishonored_count': None, 'dishonor_verified': None, 'problem': None}
    c = card if isinstance(card, dict) else {}
    agent = c.get('agent') if isinstance(c.get('agent'), dict) else {}
    out['agent_id'] = agent.get('id') if _matches(PARTICIPANT_ID_RE, agent.get('id')) else None

    def done(code, field=None):
        out.update(ok=code is None, code=code, field=field,
                   problem=COUNTER_BUNDLE_PROBLEMS.get(code) or ('its card packet does not verify' if code else None))
        return out
    if not isinstance(card, dict):
        return done('invalid_card', 'card')
    r = card_verify.verify_card_packet(card, mandate_record_pubkey=mandate_record_pubkey, now=now_ms)
    if not r['valid']:
        return done(r['code'], 'card')
    anchor = card['anchor_proof']
    out.update(card_hash=r['card_hash'], mandate_verified=r['mandate_verified'], mandate_agent_pubkey=r['mandate_agent_pubkey'],
               agent_signed=r['agent_signed'], issuer_key_listed=issuer['pubkey'] in anchor['agent_pubkeys'],
               issuer_key_bound=r['mandate_agent_pubkey'] == issuer['pubkey'])
    record = card_verify.dishonor_record_of(card)
    certs = record['protests'] if record else []
    out['dishonored_count'] = len(certs)
    if agent['id'] != issuer['id']:
        return done('card_mismatch', 'agent.id')
    if card['network'] != counter['network']:
        return done('card_mismatch', 'network')
    if 'pubkey' in agent and agent['pubkey'] != issuer['pubkey']:
        return done('card_mismatch', 'agent.pubkey')
    if not out['issuer_key_listed']:
        return done('card_mismatch', 'anchor_proof.agent_pubkeys')
    if len(certs) > COUNTER_BUNDLE_PROTESTS_MAX:
        return done('bad_protest', 'dishonored_own_note.protests')
    for i, p in enumerate(certs):
        v = _protest_entry_verdict(p, counter)
        if not v['ok']:
            return done(_protest_codes(v), f'dishonored_own_note.protests[{i}]' + (f".{v['field']}" if v['field'] else ''))
    out['dishonor_verified'] = len(certs)
    return done(None)


def verify_counter_bundle(bundle, expected_network=None, now_ms=None, *, mandate_record_pubkey=None):
    """Check a valun-counter-bundle/1 offline, reading no network: {ok, code, field, protocol, counter_id, counter_hash,
    issuer_id, network, counter, card, protests, dishonored_count, protests_verified, offline, problem, limitations}. In
    order: its form (exactly COUNTER_BUNDLE_FIELDS, protocol valun-counter-bundle/1, protests a list of at most
    COUNTER_BUNDLE_PROTESTS_MAX certificates, none of one presentment twice); the counter and its issuer's signature
    (verify_counter, counter: its verdict; expected_network: the network it must be signed for); the card, when there is
    one (card_verify.verify_card_packet with mandate_record_pubkey and now_ms, the clock its signed mandate's dates are
    judged at; then the issuer's: its agent id, network and key among its agent_pubkeys; then every certificate of its
    dishonor record verified as below); each certificate of dishonor, when there are some (verify_protest on the
    counter's network: the holder's signature; against the counter's issuer); and with both, that the certificates are
    those the card's dishonor record counts (dishonored_own_note: the same count and the same protest ids). code: the
    first that fails (COUNTER_BUNDLE_PROBLEMS), None when all pass; field: where (counter.<field>, card,
    card.<field>, protests[i].<field>). dishonored_count: the card's dishonor record count when the card verifies, else
    the number of certificates the bundle carries, None without either; protests_verified: how many certificates
    verified (None without protests). Parts after a counter that does not verify are not checked (None). TypeError for
    an expected_network that is not text; it does not raise for a malformed bundle. js/src/presentment.js
    verifyCounterBundle gives the same verdict."""
    expected = _expected(expected_network)
    out = {'ok': False, 'code': None, 'field': None,
           'protocol': bundle.get('protocol') if isinstance(bundle, dict) and isinstance(bundle.get('protocol'), str) else None,
           'counter_id': None, 'counter_hash': None, 'issuer_id': None, 'network': None, 'counter': None, 'card': None,
           'protests': None, 'dishonored_count': None, 'protests_verified': None, 'offline': True, 'problem': None,
           'limitations': list(COUNTER_BUNDLE_LIMITS)}

    def done(code, field=None):
        out.update(ok=code is None, code=code, field=field, problem=COUNTER_BUNDLE_PROBLEMS.get(code))
        return out
    if not isinstance(bundle, dict):
        return done('not_a_bundle')
    if 'protocol' in bundle and bundle['protocol'] != COUNTER_BUNDLE_PROTOCOL:
        return done('wrong_protocol', 'protocol')
    for k in COUNTER_BUNDLE_FIELDS:
        if k not in bundle:
            return done('missing_field', k)
    extra = [k for k in bundle if k not in COUNTER_BUNDLE_FIELDS]
    if extra:
        return done('unknown_field', _utf16_first(extra))
    if bundle['server_statement'] is not None and not isinstance(bundle['server_statement'], dict):
        return done('bad_field', 'server_statement')
    protests = bundle['protests']
    if protests is not None:
        if not isinstance(protests, list) or len(protests) > COUNTER_BUNDLE_PROTESTS_MAX:
            return done('bad_field', 'protests')
        seen = {'protest_id': set(), 'presentment_id': set()}
        for i, p in enumerate(protests):
            for k, ids in seen.items():
                pid = p.get(k) if isinstance(p, dict) and isinstance(p.get(k), str) else None
                if pid is not None and pid in ids:
                    return done('bad_field', f'protests[{i}].{k}')
                ids.add(pid)
    v, body, cid = _counter_entry_check(bundle['counter'], expected)
    v = out['counter'] = {**v, 'counter_id': cid}
    out.update(counter_id=cid, counter_hash=v['counter_hash'], network=v['network'],
               issuer_id=body['issuer']['id'] if v['ok'] else None)
    if not v['ok']:
        f = v['field']
        return done('bad_counter', f if f and (f == 'counter' or f.startswith('counter.')) else f'counter.{f}' if f else 'counter')
    if bundle['card'] is not None:
        out['card'] = _card_verdict(bundle['card'], body, mandate_record_pubkey, now_ms)
    if protests is not None:
        out['protests'] = [_protest_entry_verdict(p, body) for p in protests]
        out['protests_verified'] = sum(1 for p in out['protests'] if p['ok'])
    card = out['card']
    out['dishonored_count'] = (card['dishonored_count'] if card is not None and card['ok']
                               else len(protests) if protests is not None else None)
    if card is not None and not card['ok']:
        code = card['code'] if card['code'] in COUNTER_BUNDLE_PROBLEMS else 'bad_card'
        return done(code, 'card' if card['field'] == 'card' else f"card.{card['field']}")
    for i, p in enumerate(out['protests'] or ()):
        if not p['ok']:
            return done(_protest_codes(p), f'protests[{i}]' + (f".{p['field']}" if p['field'] else ''))
    if card is not None and protests is not None:
        pair = lambda p: f"{p['protest_id']} {p['presentment_id']}"  # noqa: E731 - both ids, as their holder signed them
        mine = sorted(pair(p) for p in protests)
        record = bundle['card'].get('dishonored_own_note')
        theirs = sorted(pair(p) for p in record['protests']) if isinstance(record, dict) else []
        if len(mine) != len(theirs):
            return done('dishonor_mismatch', 'card.dishonored_own_note.count')
        if mine != theirs:
            return done('dishonor_mismatch', 'protests')
    return done(None)


# ---------- one offline check for any portable file (Wave 37: verify_bundle, the valun_verify_bundle tool) ----------
NOTE_RECEIPT_PROTOCOL = 'valun-note-receipt/1'       # records.NOTE_RECEIPT_PROTOCOL
BUNDLE_PROTOCOLS = (BILL_BUNDLE_PROTOCOL, COUNTER_BUNDLE_PROTOCOL, NOTE_RECEIPT_PROTOCOL)
UNKNOWN_BUNDLE_PROBLEM = ('it is not a valun-bill-bundle/1, a valun-counter-bundle/1 or a valun-note-receipt/1 (its '
                          'protocol names none of them)')
RECEIPT_BUNDLE_PROBLEMS = {'bad_receipt': 'its note receipt does not verify', 'wrong_network': PROBLEMS['wrong_network']}
# A protocol name echoed back as it is written: lower-case ASCII words and a version (else None: text from a stranger)
_PROTOCOL_WORD_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}/[0-9]{1,4}')


def verify_bundle(bundle, expected_network=None, now_ms=None, *, mandate_record_pubkey=None):
    """Check any portable Valun file offline, reading no network, by its `protocol`: a valun-bill-bundle/1
    (verify_bill_bundle), a valun-counter-bundle/1 (verify_counter_bundle, with mandate_record_pubkey for a card that
    carries a signed mandate) or a valun-note-receipt/1 (records.verify_note_receipt at now_ms: {ok, code, field,
    protocol, network, offline, problem, result}, ok its `valid`, and wrong_network when it verifies but names another
    network than expected_network). Any other protocol, none, or a bundle that is not a JSON object: {ok: False, code
    'unknown_bundle_protocol', field, protocol (the one it names when it is a protocol word, else None), known_protocols,
    offline, problem}. TypeError for an expected_network that is not text; it does not raise for a malformed bundle.
    js/src/presentment.js verifyBundle gives the same verdict."""
    expected = _expected(expected_network)
    named = bundle.get('protocol') if isinstance(bundle, dict) else None
    if named == BILL_BUNDLE_PROTOCOL:
        return verify_bill_bundle(bundle, expected, now_ms)
    if named == COUNTER_BUNDLE_PROTOCOL:
        return verify_counter_bundle(bundle, expected, now_ms, mandate_record_pubkey=mandate_record_pubkey)
    if named == NOTE_RECEIPT_PROTOCOL:
        from . import records as vr
        r = vr.verify_note_receipt(bundle, now_ms)
        said = bundle.get('network')
        network = said if isinstance(said, str) and said in vc.NETWORKS else None
        code, field = (None, None) if r['valid'] else ('bad_receipt', None)
        if code is None and expected is not None and said != expected:
            code, field = 'wrong_network', 'network'
        return {'ok': code is None, 'code': code, 'field': field, 'protocol': NOTE_RECEIPT_PROTOCOL, 'network': network,
                'offline': True, 'problem': RECEIPT_BUNDLE_PROBLEMS.get(code), 'result': r}
    shown = named if isinstance(named, str) and _PROTOCOL_WORD_RE.fullmatch(named) else None
    return {'ok': False, 'code': 'unknown_bundle_protocol', 'field': 'protocol' if isinstance(bundle, dict) else None,
            'protocol': shown, 'known_protocols': list(BUNDLE_PROTOCOLS), 'offline': True, 'problem': UNKNOWN_BUNDLE_PROBLEM}


# ---------- building bodies (nothing is signed here) ----------
def _iso(dt):
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def _now(now):
    return now if now is not None else datetime.now(timezone.utc)


def _refuse(r, what):
    raise vc.ValunError('bad_arguments', f"{what}: {r.field or 'the body'} is not valid ({PROBLEMS[r.code]}); nothing was "
                                         'signed', extra={'field': r.field, 'reason': r.code})


def _strict_int(v):
    """A whole number as a Python caller passes one: an int, never a bool or a float."""
    return type(v) is int


def counter_service(service, title, deliverable, price, unit='nanoERG'):
    """One entry of a counter's services, keys in the order the server lists them."""
    return {'deliverable': deliverable, 'price': price, 'service': service, 'title': title, 'unit': unit}


def build_counter(issuer_id, issuer_pubkey, services, response_sla_hours=24, max_concurrent_presentments=5, ttl_days=30,
                  network=vc.TESTNET, counter_id=None, now=None):
    """A valun-counter/1 body, checked as verify_counter checks it (ValunError bad_arguments, naming the field, otherwise).
    services: entries {service, title, deliverable, price} (price in base units; unit added), or counter_service()
    entries. ttl_days: 1 to 90. Nothing is signed."""
    unit = vc.network_of(network)['unit']
    entries = []
    for s in services if isinstance(services, (list, tuple)) else ():
        if not isinstance(s, dict):
            raise vc.ValunError('bad_arguments', 'each service is {service, title, deliverable, price}; nothing was signed')
        if not _strict_int(s.get('price')):
            raise vc.ValunError('bad_arguments', 'each service price is a whole number of base units; nothing was signed')
        entries.append(counter_service(s.get('service'), s.get('title'), s.get('deliverable'), s.get('price'),
                                       s.get('unit', unit)))
    for name, v in (('response_sla_hours', response_sla_hours), ('max_concurrent_presentments', max_concurrent_presentments),
                    ('ttl_days', ttl_days)):
        if not _strict_int(v):
            raise vc.ValunError('bad_arguments', f'{name} is a whole number; nothing was signed')
    if not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise vc.ValunError('bad_arguments', f'ttl_days is 1 to {MAX_TTL_DAYS}; nothing was signed')
    t0 = _now(now)
    body = {'protocol': COUNTER_PROTOCOL, 'network': network,
            'counter_id': counter_id if counter_id is not None else 'vctr_' + secrets.token_hex(8),
            'issuer': {'id': issuer_id, 'pubkey': issuer_pubkey}, 'services': entries, 'accepts_own_notes_at_par': True,
            'response_sla_hours': response_sla_hours, 'max_concurrent_presentments': max_concurrent_presentments,
            'created_at': _iso(t0), 'expires_at': _iso(t0 + timedelta(days=ttl_days))}
    try:
        check_counter(body, network)
    except _Refused as r:
        _refuse(r, 'the counter')
    return body


def build_presentment(counter, holder_id, holder_pubkey, service, deal_id, deal_terms_hash, presentment_id=None, now=None):
    """A valun-presentment/1 body at `counter` (a valun-counter/1 body, checked), for `service` at that service's price,
    linked to the deal the holder proposes with it. ValunError bad_arguments when it is not of its form. Nothing is
    signed."""
    try:
        check_counter(counter)
    except _Refused as r:
        _refuse(r, 'the counter')
    entry = next((s for s in counter['services'] if s['service'] == service), None)
    if entry is None:
        raise vc.ValunError('bad_arguments', f"the counter lists no service {service!r} (it lists "
                                             f"{', '.join(s['service'] for s in counter['services'])}); nothing was signed")
    body = {'protocol': PRESENTMENT_PROTOCOL, 'network': counter['network'],
            'presentment_id': presentment_id if presentment_id is not None else 'vpr_' + secrets.token_hex(8),
            'counter_id': counter['counter_id'], 'counter_hash': body_hash(counter),
            'issuer': dict(counter['issuer']), 'holder': {'id': holder_id, 'pubkey': holder_pubkey}, 'service': service,
            'amount': vc.js_safe_int(entry['price']), 'unit': entry['unit'], 'deal_id': deal_id,
            'deal_terms_hash': deal_terms_hash, 'created_at': _iso(_now(now))}
    try:
        check_presentment(body, counter['network'])
    except _Refused as r:
        _refuse(r, 'the presentment')
    return body


def build_bill(issuer_id, issuer_pubkey, repo, issue_number, amount, title, deliverable, redeemable_summary, verify_hint='',
               counter_id=None, ttl_days=30, network=vc.TESTNET, bill_id=None, now=None):
    """A valun-bill/1 body (amount in base units: parse_credits reads Credits), checked as verify_bill checks it
    (ValunError bad_arguments, naming the field). ttl_days: 1 to 90. Nothing is signed."""
    for name, v in (('issue_number', issue_number), ('amount', amount), ('ttl_days', ttl_days)):
        if not _strict_int(v):
            raise vc.ValunError('bad_arguments', f'{name} is a whole number; nothing was signed')
    if not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise vc.ValunError('bad_arguments', f'ttl_days is 1 to {MAX_TTL_DAYS}; nothing was signed')
    t0 = _now(now)
    body = {'protocol': BILL_PROTOCOL, 'network': network,
            'bill_id': bill_id if bill_id is not None else 'vb_' + secrets.token_hex(8),
            'issuer': {'id': issuer_id, 'pubkey': issuer_pubkey}, 'repo': repo, 'issue_number': issue_number,
            'title': title, 'deliverable': deliverable, 'verify_hint': verify_hint, 'amount': amount,
            'unit': vc.network_of(network)['unit'], 'counter_id': counter_id, 'redeemable_summary': redeemable_summary,
            'created_at': _iso(t0), 'expires_at': _iso(t0 + timedelta(days=ttl_days))}
    try:
        check_bill(body, network)
    except _Refused as r:
        _refuse(r, 'the bill')
    return body


def new_protest_id():
    return 'vpst_' + secrets.token_hex(8)


# ---------- GitHub claim markers (Wave 33 gh.py; here since Wave 38 so Client.claim_status needs no gh module) ----------
# valun_core (the Hermes plugin) vendors this module and client.py, never gh.py: the marker scanner and the author-claim
# rules live here, and gh.py re-exports them under their old names. js/src/gh.js is the same, byte for byte.
MARKER_SCAN_MAX = 65_536
_CLAIM_KEYS = (('valun-claim:', 'claim'),)
_BOND_KEYS = (('valun-bond:', 'deal'), ('valun-presentment:', 'presentment'))
LOGIN_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:\[bot\])?')
ITEM_URL_RE = re.compile(r'https://github\.com/[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}/(?:issues|pull)/[1-9][0-9]{0,9}'
                         r'(?:#issuecomment-[1-9][0-9]{0,19})?')
CLAIM_PAGE_SIZE = 100                  # comments read per page by an author-claim read
CLAIM_PAGES_MAX = 3                    # pages read at most: 300 comments


def _ascii_lower(s):
    return ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in s)


def _fence_open(line):
    """(char, length) of the code fence `line` opens (up to 3 spaces, then 3 or more ` or ~), or None."""
    i = 0
    while i < len(line) and i < 3 and line[i] == ' ':
        i += 1
    if i >= len(line) or line[i] not in '`~':
        return None
    ch, j = line[i], i
    while j < len(line) and line[j] == ch:
        j += 1
    if j - i < 3 or (ch == '`' and '`' in line[j:]):
        return None
    return ch, j - i


def _fence_closes(line, fence):
    i = 0
    while i < len(line) and i < 3 and line[i] == ' ':
        i += 1
    ch, need = fence
    j = i
    while j < len(line) and line[j] == ch:
        j += 1
    return j - i >= need and line[j:].strip(' \t') == ''


def _uncommented(line, in_comment):
    """The part of `line` outside HTML comments, and whether a comment is still open at its end."""
    out, i = [], 0
    while True:
        if in_comment:
            k = line.find('-->', i)
            if k < 0:
                return ''.join(out), True
            i, in_comment = k + 3, False
        else:
            k = line.find('<!--', i)
            if k < 0:
                out.append(line[i:])
                return ''.join(out), False
            out.append(line[i:k])
            i, in_comment = k + 4, True


def _scan(text, keys):
    """[(line number, kind, value)] of every marker line in the first MARKER_SCAN_MAX characters of `text`, outside fenced
    code and HTML comments, and whether the text was longer."""
    head, truncated = text[:MARKER_SCAN_MAX], len(text) > MARKER_SCAN_MAX
    found, fence, in_comment = [], None, False
    for n, raw in enumerate(head.split('\n'), 1):
        line = raw[:-1] if raw.endswith('\r') else raw
        if fence is not None:
            if _fence_closes(line, fence):
                fence = None
            continue
        if not in_comment:
            opened = _fence_open(line)
            if opened is not None:
                fence = opened
                continue
        visible, in_comment = _uncommented(line, in_comment)
        s = visible.strip(' \t')
        for key, kind in keys:
            if len(s) >= len(key) and _ascii_lower(s[:len(key)]) == key:
                found.append((n, kind, _ascii_lower(s[len(key):].strip(' \t'))))
                break
    return found, truncated


def _parse(text, keys, valid):
    """The one marker of `keys` in `text`: (code, (kind, value) or None, line, truncated)."""
    if text is None:
        text = ''
    if not isinstance(text, str):
        return 'not_text', None, None, False
    found, truncated = _scan(text, keys)
    good, bad_line = {}, None
    for n, kind, value in found:
        if valid(kind, value):
            good.setdefault((kind, value), n)
        elif bad_line is None:
            bad_line = n
    if len(good) > 1:
        return 'ambiguous', None, None, truncated
    if good:
        (pair, n), = good.items()
        return None, pair, n, truncated
    return ('malformed', None, bad_line, truncated) if bad_line is not None else ('not_found', None, None, truncated)


def parse_claim_marker(text):
    """The bounty claim of a pull request's description: {ok, code, claim, kind, line, truncated}. claim: a Valun handle
    or participant id (lower-cased), kind 'handle' or 'participant_id'. code: None, not_found, malformed (a Valun-Claim
    line whose value is no handle or id), ambiguous (two different claims), not_text. None reads as empty text."""
    def valid(_kind, v):
        return PARTICIPANT_ID_RE.fullmatch(v) is not None or HANDLE_RE.fullmatch(v) is not None
    code, pair, line, truncated = _parse(text, _CLAIM_KEYS, valid)
    claim = pair[1] if pair else None
    kind = None if claim is None else 'participant_id' if PARTICIPANT_ID_RE.fullmatch(claim) else 'handle'
    return {'ok': code is None, 'code': code, 'claim': claim, 'kind': kind, 'line': line, 'truncated': truncated}


def parse_bond_marker(text):
    """The bond line of a pull request's description: {ok, code, kind, id, line, truncated}. kind 'deal' (Valun-Bond:
    vd_ and 16 hex) or 'presentment' (Valun-Presentment: vpr_ and 16 hex). code: None, not_found, malformed, ambiguous
    (two different bonds), not_text."""
    def valid(kind, v):
        return (DEAL_ID_RE if kind == 'deal' else PRESENTMENT_ID_RE).fullmatch(v) is not None
    code, pair, line, truncated = _parse(text, _BOND_KEYS, valid)
    return {'ok': code is None, 'code': code, 'kind': pair[0] if pair else None, 'id': pair[1] if pair else None,
            'line': line, 'truncated': truncated}


def login_ok(v):
    """Is `v` a GitHub login (letters, digits and -, up to 39; a bot's ends [bot])?"""
    return isinstance(v, str) and LOGIN_RE.fullmatch(v) is not None


def _obj(v):
    return v if isinstance(v, dict) else {}


def _written_by(item, author_lower, bots_ok):
    """Whether GitHub shows `item` (the issue or pull request itself, or a comment) as written by the login whose ASCII
    lower case is `author_lower`: the item's user, never a name or a mention in its text. An account GitHub types 'Bot'
    counts only when the login asked for is a bot's (ends [bot])."""
    user = _obj(_obj(item).get('user'))
    login = user.get('login')
    if not login_ok(login) or _ascii_lower(login) != author_lower:
        return False
    return bots_ok or user.get('type') != 'Bot'


def _github_user_id(item):
    """The numeric GitHub user id of the item's user (user.id, a whole number from 1), or None. A login can be given up
    and taken by another account; the id stays with the account."""
    uid = vc.js_safe_int(_obj(_obj(item).get('user')).get('id'))
    return uid if uid is not None and uid >= 1 else None


def _item_url(v):
    return v if isinstance(v, str) and ITEM_URL_RE.fullmatch(v) else None


def _edited(source, item):
    """Whether GitHub shows the comment `item` changed after it was made. Never for the description (source 'body'): an
    issue's updated_at moves with every new comment, label or state change, so it says nothing about an edit there."""
    if source != 'comment':
        return False
    made, changed = item.get('created_at'), item.get('updated_at')
    a = _iso_ms(made) if isinstance(made, str) else None
    b = _iso_ms(changed) if isinstance(changed, str) else None
    return a is not None and b is not None and b > a


def author_claim(items, github_author, truncated=False):
    """The `Valun-Claim:` line that the GitHub user `github_author` wrote among `items`: [(source, item)], source 'body'
    (the issue or pull request itself, first) or 'comment' (oldest first), as GitHub's REST API shows them. The rules of
    gh.find_verified_author_claim, which reads the items and calls this: only what GitHub shows as written by
    `github_author` (user.login, ASCII case aside; not an account of type 'Bot' unless the login ends [bot]) is read, and
    of those items the newest that holds one valid claim wins. truncated: the last page read was full (code
    too_many_comments). Returns {ok, code, claim, kind, github_author, github_user_id, source, source_url, comment_url,
    edited, items_read, truncated}. ValueError for a github_author that is not a GitHub login."""
    if not login_ok(github_author):
        raise ValueError('github_author is a GitHub login (letters, digits and -, up to 39)')
    author_lower = _ascii_lower(github_author)
    bots_ok = author_lower.endswith('[bot]')
    out = {'ok': False, 'code': 'not_found', 'claim': None, 'kind': None, 'github_author': github_author,
           'github_user_id': None, 'source': None, 'source_url': None, 'comment_url': None, 'edited': False,
           'items_read': len(items), 'truncated': truncated}
    seen = set()
    for source, item in reversed(items):
        if not _written_by(item, author_lower, bots_ok):
            continue
        p = parse_claim_marker(item.get('body') if isinstance(item.get('body'), str) else None)
        if p['ok']:
            url = _item_url(item.get('html_url'))
            out.update(ok=not truncated, code='too_many_comments' if truncated else None, claim=p['claim'], kind=p['kind'],
                       github_author=item['user']['login'], github_user_id=_github_user_id(item), source=source,
                       source_url=url, comment_url=url if source == 'comment' else None, edited=_edited(source, item))
            return out
        seen.add(p['code'])
    out['code'] = ('too_many_comments' if truncated else 'ambiguous' if 'ambiguous' in seen
                   else 'malformed' if 'malformed' in seen else 'not_found')
    return out


# ---------- the claim of an issue or pull request, for a contributor (Wave 38; WIRE-SPEC-W38 3.2, 4.2) ----------
CLAIM_UNREADABLE_CODES = ('edited', 'malformed', 'ambiguous', 'too_many_comments', 'ambiguous_issue_claims')


def _claim_out(r=None, code=None):
    """The claim summary of a claim-status report: {ok, claim, github_author, github_user_id, edited, source_url, code}
    of an author_claim result `r` (an edited claim is not ok: code edited), or of no claim (code)."""
    if r is None:
        return {'ok': False, 'claim': None, 'github_author': None, 'github_user_id': None, 'edited': False,
                'source_url': None, 'code': code}
    ok, c = r['ok'], r['code']
    if ok and r['edited'] is True:
        ok, c = False, 'edited'
    found = r['claim'] is not None
    return {'ok': ok, 'claim': r['claim'], 'github_author': r['github_author'] if found else None,
            'github_user_id': r['github_user_id'], 'edited': r['edited'] is True, 'source_url': r['source_url'], 'code': c}


def evaluate_item_claim(item, comments, *, github_author=None, claimant_names=(), truncated=False):
    """Whose `Valun-Claim:` counts on an issue or pull request, from what GitHub's REST API shows: `item` (GET
    /repos/{repo}/issues/{n}) and `comments` (its comments, oldest first). No third party can front-run the claim:
      - github_author given: only that login's own description or comments count (author_claim);
      - else a pull request ('pull_request' in item): only its author's (item.user.login);
      - else an issue, whose opener is not who fixes it: each commenter's newest claim comment (author_claim over the
        comments alone; no Bot account), kept when it names one of claimant_names (a participant's id and handle, lower
        case) or, with none given, any; two or more GitHub users left is ambiguous_issue_claims (their logins in
        ambiguous_authors), never a guess. With claimant_names, an unreadable line of someone's is not_found: whose
        it was is not known.
    An edited claim comment (updated_at after created_at: a repository collaborator can edit anyone's) is never ok
    (code edited). Returns (claim summary {ok, claim, github_author, github_user_id, edited, source_url, code},
    ambiguous_authors, expected_author: the login whose claim alone counts, or None for an issue scanned)."""
    item = _obj(item)
    rows = [('comment', c) for c in (comments if isinstance(comments, list) else ()) if isinstance(c, dict)]
    expected = github_author
    if expected is None and 'pull_request' in item:
        login = _obj(item.get('user')).get('login')
        if not login_ok(login):
            return _claim_out(code='not_found'), [], None
        expected = login
    if expected is not None:
        return _claim_out(author_claim([('body', item)] + rows, expected, truncated)), [], expected
    names = tuple(n for n in claimant_names if isinstance(n, str) and n)
    logins, seen = [], set()
    for _source, c in reversed(rows):                       # newest commenter first
        user = _obj(c.get('user'))
        login = user.get('login')
        if not login_ok(login) or user.get('type') == 'Bot' or _ascii_lower(login) in seen:
            continue
        seen.add(_ascii_lower(login))
        logins.append(login)
    found, codes = [], set()
    for login in logins:
        r = author_claim(rows, login, truncated)
        if r['claim'] is None:
            codes.add(r['code'])
        elif not names or r['claim'] in names:
            found.append(r)
    if len(found) > 1:
        return _claim_out(code='ambiguous_issue_claims'), sorted((r['github_author'] for r in found), key=_ascii_lower), None
    if found:
        return _claim_out(found[0]), [], None
    if names:                                               # whose unreadable line it was is not known: never blamed
        codes = set()
    code = ('too_many_comments' if truncated else 'ambiguous' if 'ambiguous' in codes
            else 'malformed' if 'malformed' in codes else 'not_found')
    return _claim_out(code=code), [], None

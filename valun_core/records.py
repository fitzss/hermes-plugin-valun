"""A participant's own record of the credit edges it is party to, and the offline verifier of a note receipt.

Standard library only (it is vendored into the Hermes plugin). The record functions import nothing else from this
package; verify_note_receipt (below) imports, when called, the package's Basis signer and its canonical JSON.

    records = {pair: {'confirmed': EdgeState or None, 'pending': [entry, ...]}, 'paid_deals': {...}}
    pair    = '<issuer_pubkey>><recipient_pubkey>' (hex keys)

records['paid_deals'] (the one key that is not a pair; novation.PAID_DEALS_KEY) = {deal_id: {route ('note' or
           'transfer'), edge, total, timestamp}}: the deals a payment of this client is known to have paid, never paid
           again (decision D-1 item 5; written by novation.mark_paid and apply_findings). The functions here never read
           or write it: no pair key can equal 'paid_deals'.
EdgeState  {'total', 'timestamp', 'signature'}: the edge's note as last confirmed applied on the Basis tracker. The
           signature is the issuer's: the tracker stores the issuer's new signature for notes, transfers and set-offs.
           The latest confirmed state and states seen anchored retain their issuer signatures for the own-edge
           monitor. Superseded states live in the edge's history; only unanchored historical signatures expire.
entry      {'total', 'timestamp', 'kind', 'ref', 'direction', 'signed_at'}: something this client signed for the edge
           whose outcome is not known yet. kind: 'note' (a credit note) or a novation kind such as 'transfer' or
           'setoff'; ref: the deal, transfer or set-off id; direction: 'out' when this client is the edge's issuer,
           'in' when it is the creditor; signed_at: when it was signed (ISO 8601, UTC), as the caller gives it. Since
           valun 0.7.2 a consent's entry may also hold 'signature' (note_signature): the signature this client made
           over that edge state (on an edge it issues, the issuer's own; on one it is the creditor of, its consent),
           which the audit of this profile (valun audit --mine) verifies (fix inbox #86).

Rules
- A pending entry becomes confirmed only when a recorded outcome or the edge's current state shows it applied
  (confirm, sync_edge). Nothing is confirmed just because it was signed: an owner can still reject a held credit note,
  and a held note can go stale (OQ-23).
- A tracker edge's timestamps strictly increase. Once a state at timestamp T is confirmed, a pending entry at or before
  T can never apply, so it is dropped; and the confirmed state never moves back to an older timestamp.
- accept_prior: a prior note shown by the server is acceptable when it is the issuer's own signature (checked by the
  caller's verifier) and is not older than the confirmed state. The tracker enforces the rest (bound notes).
"""
import datetime
import math
import re
import time
import copy
import json
import secrets

MAX_U64 = 2 ** 64

MANDATE_PROTOCOL = 'valun-mandate/1'
MANDATE_ID_RE = re.compile(r'vm_[0-9a-f]{64}\Z')


def _json_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _json_eq(a, b):
    """Strict RFC 8259 JSON value equality without Python bool == int coercion. Numbers compare by value, int or float
    alike (1.0 is 1: JSON.parse cannot tell them apart; Wave 33 parity sweep), never with a bool."""
    if _json_num(a) and _json_num(b):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_eq(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_eq(a[k], b[k]) for k in a)
    return a == b
MANDATE_CATEGORY_RE = re.compile(r'[a-z0-9][a-z0-9_-]{0,31}\Z')
# ASCII digits only, as the JavaScript client reads a date (in a str pattern, Python's \d also matches other scripts' digits).
_MANDATE_DATE_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\Z')
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_MS = datetime.timedelta(milliseconds=1)

# Every refusal of a mandate below (validate_mandate_body, parse_mandate_envelope, verify_mandate_offline and the strict
# JSON reader) is checked in the same order and worded word for word as js/src/records.js words it, so a failed check's
# detail is the same text in both clients (js/test/mandates.test.js replays js/test/fixtures/mandate-parity-python.json).


def _mandate_keys(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys.split()):
        raise ValueError(f'{label} must contain exactly: {keys}')


def _mandate_date(value):
    if not isinstance(value, str) or not _MANDATE_DATE_RE.match(value):
        raise ValueError('mandate dates must be YYYY-MM-DDTHH:mm:ss.sssZ')
    try:
        at = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        at = None
    # Only the canonical writing of a real instant, as JavaScript's toISOString() writes it back: CPython 3.14 also reads
    # hour 24 as the next midnight (3.10 to 3.13 and JavaScript refuse it).
    if at is None or at.isoformat(timespec='milliseconds').replace('+00:00', 'Z') != value:
        raise ValueError('invalid mandate date')
    return at


def _mandate_ms(value):
    """A mandate date as whole milliseconds since the epoch (what JavaScript's Date.parse gives for it)."""
    return (_mandate_date(value) - _EPOCH) // _MS


def _mandate_integer(value, name, nullable=False):
    if nullable and value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 1 <= value <= 2 ** 53 - 1 or int(value) != value:
        raise ValueError(f'{name} must be a positive safe integer' + (' or null' if nullable else ''))


def validate_mandate_body(body):
    """Validate the exact signed /1 shape without silently changing any signed value."""
    _mandate_keys(body, 'protocol network tracker_nft_id unit owner agent caps scope backing valid_from expires_at nonce', 'body')
    if body['protocol'] != MANDATE_PROTOCOL:
        raise ValueError('unsupported mandate protocol')
    if not isinstance(body['network'], str) or not body['network'] or not isinstance(body['unit'], str) or not body['unit']:
        raise ValueError('mandate network and unit must be nonempty text')
    if not _match(r'[0-9a-f]{64}', body['tracker_nft_id']) or not _match(r'[0-9a-f]{32}', body['nonce']):
        raise ValueError('mandate tracker or nonce is malformed')
    for role in ('owner', 'agent'):
        party = body[role]
        _mandate_keys(party, 'participant_id pubkey', role)
        if not _match(r'vp_[0-9a-f]{12}', party['participant_id']) or not _pubkey_text(party['pubkey']):
            raise ValueError(f'{role} must name a participant id and compressed public key')
        from .basis import validate_public_key
        validate_public_key(bytes.fromhex(party['pubkey']))
    if body['owner']['participant_id'] == body['agent']['participant_id'] or body['owner']['pubkey'] == body['agent']['pubkey']:
        raise ValueError('owner and agent must be distinct')
    caps = body['caps']
    _mandate_keys(caps, 'per_deal outstanding per_period period_seconds lifetime', 'caps')
    for name in caps:
        _mandate_integer(caps[name], 'caps.' + name, nullable=name in ('per_period', 'period_seconds', 'lifetime'))
    if (caps['per_period'] is None) != (caps['period_seconds'] is None):
        raise ValueError('per_period and period_seconds must both be set or both null')
    scope = body['scope']
    _mandate_keys(scope, 'categories counterparties only_own_proposals max_offer_ttl_seconds', 'scope')
    for name, pattern in (('categories', r'[a-z0-9][a-z0-9_-]{0,31}'), ('counterparties', r'vp_[0-9a-f]{12}')):
        value = scope[name]
        if value == 'any':
            continue
        if not isinstance(value, list) or any(not _match(pattern, x) for x in value) or value != sorted(set(value)):
            raise ValueError(f'scope.{name} must be any or a sorted, deduplicated array')
    if type(scope['only_own_proposals']) is not bool:
        raise ValueError('only_own_proposals must be a boolean')
    _mandate_integer(scope['max_offer_ttl_seconds'], 'max_offer_ttl_seconds')
    _mandate_keys(body['backing'], 'owner_cover', 'backing')
    start, end = _mandate_date(body['valid_from']), _mandate_date(body['expires_at'])
    if end <= start:
        raise ValueError('expires_at must be after valid_from')
    cover = body['backing']['owner_cover']
    if cover is not None:
        _mandate_keys(cover, 'cap_total call_after_hours honor_within_hours expires_at', 'owner_cover')
        for name in ('cap_total', 'call_after_hours', 'honor_within_hours'):
            _mandate_integer(cover[name], 'owner_cover.' + name)
        if _mandate_date(cover['expires_at']) < end:
            raise ValueError('owner cover must not expire before the mandate')
    # Also reject lone surrogates and values canonical JSON cannot represent. Only the network and the unit are free text
    # here; a lone surrogate there is refused in the JavaScript client's words, not the UTF-8 codec's.
    try:
        return _signed_value(body)
    except UnicodeEncodeError:
        raise ValueError('a lone surrogate') from None


def build_mandate_body(*, owner, agent, network, tracker_nft_id, unit, per_deal, outstanding,
                       expires_at, valid_from=None, per_period=None, period_seconds=None, lifetime=None,
                       categories='any', counterparties='any', only_own_proposals=True,
                       max_offer_ttl_seconds=7200, owner_cover=None, cap_total=None,
                       call_after_hours=24, honor_within_hours=72, cover_expires_at=None, nonce=None):
    """Build canonical /1 terms; optional signed fields are explicit nulls."""
    def date(value):
        if isinstance(value, datetime.datetime):
            if value.tzinfo is None:
                raise ValueError('mandate dates require a timezone')
            return value.astimezone(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        return value
    def party(value):
        return {'participant_id': value.get('participant_id', value.get('id')), 'pubkey': value.get('pubkey')} if isinstance(value, dict) else value
    if owner_cover is not None and cap_total is not None:
        raise ValueError('give owner_cover or cap_total, not both')
    if cap_total is not None:
        owner_cover = {'cap_total': cap_total, 'call_after_hours': call_after_hours,
                       'honor_within_hours': honor_within_hours, 'expires_at': date(cover_expires_at or expires_at)}
    elif isinstance(owner_cover, dict):
        owner_cover = {'call_after_hours': call_after_hours, 'honor_within_hours': honor_within_hours,
                       'expires_at': date(cover_expires_at or expires_at), **owner_cover}
        owner_cover['expires_at'] = date(owner_cover['expires_at'])
    body = {'protocol': MANDATE_PROTOCOL, 'network': network, 'tracker_nft_id': tracker_nft_id, 'unit': unit,
            'owner': party(owner), 'agent': party(agent),
            'caps': {'per_deal': per_deal, 'outstanding': outstanding, 'per_period': per_period,
                     'period_seconds': period_seconds, 'lifetime': lifetime},
            'scope': {'categories': sorted(set(categories)) if isinstance(categories, list) else categories,
                      'counterparties': sorted(set(counterparties)) if isinstance(counterparties, list) else counterparties,
                      'only_own_proposals': only_own_proposals, 'max_offer_ttl_seconds': max_offer_ttl_seconds},
            'backing': {'owner_cover': owner_cover},
            'valid_from': date(valid_from or datetime.datetime.now(datetime.timezone.utc)),
            'expires_at': date(expires_at), 'nonce': nonce if nonce is not None else secrets.token_hex(16)}
    return validate_mandate_body(body)


def mandate_hash(body):
    from .client import canonical, sha256_hex
    return sha256_hex(canonical(validate_mandate_body(body)))


def mandate_id_of(body):
    return 'vm_' + mandate_hash(body)


def mandate_statements(body_or_hash, *, recorded_at=None, revoked_at=None, deal_id=None, call_id=None, amount=None):
    """The six exact UTF-8 statement strings (optional statements appear when their arguments are supplied)."""
    h = mandate_hash(body_or_hash) if isinstance(body_or_hash, dict) else body_or_hash
    if not _match(r'[0-9a-f]{64}', h):
        raise ValueError('mandate hash must be 64 lowercase hex digits')
    out = {kind: f'valun-pilot/mandate-{kind}/1\n{h}' for kind in ('grant', 'ack')}
    for kind, at in (('record', recorded_at), ('revoke', revoked_at)):
        if at is not None:
            _mandate_date(at)
            out[kind] = f'valun-pilot/mandate-{kind}/1\n{h}\n{at}'
    if call_id is not None or amount is not None or deal_id is not None:
        if not _match(r'vmc_[0-9a-f]{16}', call_id):
            raise ValueError('call_id must be vmc_ and 16 lowercase hex digits')
        _mandate_integer(amount, 'amount')
        amount = int(amount)
        out['honor'] = f'valun-pilot/mandate-honor/1\n{h}\n{call_id}\n{amount}'
        if deal_id is not None:
            if not _match(r'vd_[0-9a-f]{16}', deal_id):
                raise ValueError('deal_id must be vd_ and 16 lowercase hex digits')
            out['call'] = f'valun-pilot/mandate-call/1\n{h}\n{deal_id}\n{call_id}\n{amount}'
    return out


_MANDATE_JSON_DEPTH = 24            # the JavaScript client's strict JSON reader refuses anything nested deeper
_JSON_SCALAR_RE = re.compile(r'null|true|false|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
_JSON_WORDS = {'null': None, 'true': True, 'false': False}


def _json_text(value):
    """JSON text as a str: bytes are read by their encoding (UTF-8, with or without a BOM, or UTF-16/32), as json.loads
    reads bytes."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode(json.detect_encoding(value))
    return value


def _strict_json(text):
    """The value of JSON text, read exactly as the JavaScript client's strictJson (js/src/records.js) reads it, refusing
    in its words (ValueError): a key given twice in one object (escaped spellings included), NaN and Infinity, a number
    beyond the range of a double ('JSON number out of range': JavaScript would read it as Infinity), a malformed string,
    nesting deeper than _MANDATE_JSON_DEPTH, and anything after the value."""
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        raise ValueError('invalid JSON string')
    pos, end_of_text = 0, len(text)

    def at():
        return text[pos] if pos < end_of_text else None

    def skip_space():
        nonlocal pos
        while pos < end_of_text and text[pos] in ' \t\n\r':
            pos += 1

    def string():
        nonlocal pos
        start = pos
        pos += 1
        while pos < end_of_text:
            if text[pos] == '\\':
                pos += 2
                continue
            pos += 1
            if text[pos - 1] == '"':
                try:
                    return json.loads(text[start:pos])
                except ValueError:
                    raise ValueError('invalid JSON string') from None
        raise ValueError('unterminated JSON string')

    def value(depth):
        nonlocal pos
        if depth > _MANDATE_JSON_DEPTH:
            raise ValueError('mandate JSON is too deeply nested')
        skip_space()
        if at() == '"':
            return string()
        if at() in ('{', '['):
            is_object = at() == '{'
            close = '}' if is_object else ']'
            pos += 1
            out, seen = ({} if is_object else []), set()
            skip_space()
            if at() == close:
                pos += 1
                return out
            while True:
                skip_space()
                if is_object:
                    if at() != '"':
                        raise ValueError('expected JSON key')
                    key = string()
                    if key in seen:
                        raise ValueError(f'duplicate JSON key: {key}')
                    seen.add(key)
                    skip_space()
                    colon = at()
                    pos += 1
                    if colon != ':':
                        raise ValueError('expected JSON colon')
                item = value(depth + 1)
                if is_object:
                    out[key] = item
                else:
                    out.append(item)
                skip_space()
                after = at()
                pos += 1
                if after == close:
                    return out
                if after != ',':
                    raise ValueError('expected JSON comma')
        match = _JSON_SCALAR_RE.match(text, pos)
        if not match:
            raise ValueError('invalid JSON value')
        pos = match.end()
        token = match.group()
        if token in _JSON_WORDS:
            return _JSON_WORDS[token]
        if math.isinf(float(token)):
            raise ValueError('JSON number out of range')
        return float(token) if any(c in token for c in '.eE') else int(token)

    result = value(0)
    skip_space()
    if pos != end_of_text:
        raise ValueError('trailing JSON content')
    return result


def parse_mandate_envelope(envelope):
    """Read a mandate JSON envelope (an object, or its JSON text read by _strict_json), rejecting duplicate and unknown
    keys at every signed level."""
    if isinstance(envelope, (str, bytes, bytearray)):
        envelope = _strict_json(_json_text(envelope))
    _mandate_keys(envelope, 'mandate_id body signatures revocation', 'mandate envelope')
    validate_mandate_body(envelope['body'])
    if not isinstance(envelope['mandate_id'], str) or not MANDATE_ID_RE.fullmatch(envelope['mandate_id']):
        raise ValueError('malformed mandate_id')
    sigs = envelope['signatures']
    if not isinstance(sigs, dict) or not {'grant'} <= set(sigs) <= {'grant', 'ack', 'record'}:
        raise ValueError('signatures must contain grant and optional ack and record')
    for kind in ('grant', 'ack'):
        if kind in sigs and not _match(r'0[23][0-9a-f]{128}', sigs[kind]):
            raise ValueError(f'malformed {kind} signature')
    if 'record' in sigs:
        record = sigs['record']
        _mandate_keys(record, 'recorded_at server_pubkey signature', 'record')
        _mandate_date(record['recorded_at'])
        if not _pubkey_text(record['server_pubkey']) or not _match(r'0[23][0-9a-f]{128}', record['signature']):
            raise ValueError('malformed record key or signature')
    if envelope['revocation'] is not None:
        revocation = envelope['revocation']
        _mandate_keys(revocation, 'revoked_at signature', 'revocation')
        _mandate_date(revocation['revoked_at'])
        if not _match(r'0[23][0-9a-f]{128}', revocation['signature']):
            raise ValueError('malformed revocation signature')
    return copy.deepcopy(envelope)


def _verification_ms(now):
    """The time a mandate's dates are judged at, as milliseconds since the epoch, taken as the JavaScript client takes it:
    None (this computer's clock), a canonical date, a finite number of epoch milliseconds, or a timezone-aware datetime.
    Milliseconds, not a datetime, so any finite number is judged (a datetime holds years 1 to 9999 only)."""
    if now is None:
        return time.time() * 1000
    if isinstance(now, datetime.datetime):
        if now.tzinfo is None:
            raise ValueError('now must have a timezone')
        return (now - _EPOCH) // _MS
    if isinstance(now, str):
        try:
            return _mandate_ms(now)
        except ValueError:
            raise ValueError('now must be a canonical date') from None
    if isinstance(now, (int, float)) and not isinstance(now, bool):
        try:
            finite = math.isfinite(now)
        except OverflowError:               # an int beyond a double's range: JavaScript holds it as Infinity
            finite = False
        if finite:
            return now
    raise ValueError('invalid verification time')


def verify_mandate_offline(envelope, server_pubkey=None, now=None):
    """Verify owner, agent and server statements offline; current usage and undisclosed revocations are not proved.
    now: when the validity dates are judged (see _verification_ms). The report is the JavaScript client's
    verifyMandateOffline report, word for word."""
    from .client import _text_signed
    out = {'protocol': MANDATE_PROTOCOL, 'ok': False, 'status': 'invalid', 'in_force': False,
           'mandate_id': None, 'mandate_hash': None, 'revoked': False, 'revoked_at': None, 'checks': [],
           'what_this_means': ['Signatures prove the statements signed by these keys, not participant identity or solvency.',
                               'An offline envelope does not prove remaining room or the absence of a later revocation.']}
    def check(name, ok, detail):
        out['checks'].append({'name': name, 'ok': ok, 'detail': detail})
        return ok
    try:
        env = parse_mandate_envelope(envelope)
        body, sigs = env['body'], env['signatures']
        check('body', True, 'Exact valun-mandate/1 body and canonical dates')
        h = mandate_hash(body)
        out.update(mandate_id=env['mandate_id'], mandate_hash=h)
        check('mandate_id', env['mandate_id'] == 'vm_' + h, 'SHA-256 of canonical body')
        statements = mandate_statements(h)
        for kind, role in (('grant', 'owner'), ('ack', 'agent')):
            check(kind, _text_signed(body[role]['pubkey'], statements[kind], sigs.get(kind)), f'{role} signature')
        record = sigs.get('record') or {}
        at = record.get('recorded_at')
        check('record', bool(at) and _text_signed(record.get('server_pubkey'), mandate_statements(h, recorded_at=at)['record'], record.get('signature')),
              'Server signature over the mandate hash and recorded time')
        check('server_key', _pubkey_text(server_pubkey) and server_pubkey == record.get('server_pubkey'),
              'Record key matches the independently supplied server key')
        revocation = env['revocation']
        if revocation is not None:
            revoked_at = revocation['revoked_at']
            valid = _text_signed(body['owner']['pubkey'], mandate_statements(h, revoked_at=revoked_at)['revoke'], revocation['signature'])
            check('revocation', valid, 'Owner signature over the mandate hash and revoked time')
            if valid:
                out.update(revoked=True, revoked_at=revoked_at)
        instant = _verification_ms(now)
        out['ok'] = all(item['ok'] is True for item in out['checks'])
        if out['ok']:
            out['status'] = ('revoked' if out['revoked'] else 'not_yet_valid' if instant < _mandate_ms(body['valid_from'])
                             else 'expired' if instant >= _mandate_ms(body['expires_at']) else 'active')
            out['in_force'] = out['status'] == 'active'
    except Exception as error:  # malformed untrusted input never escapes the verifier
        check('envelope', False, str(error))
    return out


# M-137: what verify_mandate_answer adds to its report when it read the envelope out of a saved mandate answer.
MANDATE_ANSWER_WORDS = ('Read from the "mandate" field of a saved mandate answer (what valun mandate show and valun_mandate '
                        "show print): the answer's other fields (answer_fields_not_checked) are the server's unsigned "
                        'claims, not checked here.')


def _mandate_answer(value):
    """(envelope, answer_fields): the envelope in the "mandate" field of a saved mandate answer ({"mandate": envelope,
    "status": ..., "room": ...}: a JSON object, or its text, with a "mandate" object and no "body"), and the answer's
    other keys, sorted; otherwise (value, None), value as it was given. Text is read by _strict_json, exactly as the
    JavaScript client reads it: with a key given twice at any level (the answer's own included), NaN, Infinity, a number
    beyond a double's range, or nesting deeper than _MANDATE_JSON_DEPTH it is no answer, and the verifier then says why
    it is no envelope either."""
    parsed = value
    if isinstance(value, (str, bytes, bytearray)):
        try:
            parsed = _strict_json(_json_text(value))
        except ValueError:
            return value, None
    if isinstance(parsed, dict) and 'body' not in parsed and isinstance(parsed.get('mandate'), dict):
        return parsed['mandate'], sorted(str(k) for k in parsed if k != 'mandate')
    return value, None


def verify_mandate_answer(value, server_pubkey=None, now=None):
    """verify_mandate_offline of a mandate envelope, or (M-137) of the envelope a saved mandate answer holds: the JSON that
    `valun mandate show`, valun_mandate show and GET /pilot/v1/mandates/{id} give, {"mandate": envelope, "status",
    "room", ...}. Only the envelope is verified, as strictly as verify_mandate_offline verifies it: the answer's other
    fields are the server's unsigned claims, named in the report's answer_fields_not_checked (and its what_this_means).
    Anything that is not such an answer is verified exactly as verify_mandate_offline verifies it."""
    envelope, fields = _mandate_answer(value)
    out = verify_mandate_offline(envelope, server_pubkey=server_pubkey, now=now)
    if fields is not None:
        out['answer_fields_not_checked'] = fields
        out['what_this_means'].append(MANDATE_ANSWER_WORDS)
    return out


def pair_key(issuer_pubkey, recipient_pubkey):
    return f'{issuer_pubkey}>{recipient_pubkey}'


def _nat(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < MAX_U64


def edge_state(s):
    """A checked copy of an EdgeState {total, timestamp, signature}; ValueError when `s` is not one."""
    if not isinstance(s, dict) or not _nat(s.get('total')) or not _nat(s.get('timestamp')) \
            or not isinstance(s.get('signature'), str) or not s['signature']:
        raise ValueError('an edge state is {total, timestamp, signature}: two whole numbers and a signature')
    out = {'total': s['total'], 'timestamp': s['timestamp'], 'signature': s['signature']}
    a = s.get('anchored')
    if isinstance(a, dict) and isinstance(a.get('box_id'), str) and re.fullmatch('[0-9a-f]{64}', a['box_id']) \
            and _nat(a.get('height')):
        out['anchored'] = dict(a)
    return out


def get(recs, pair):
    """One edge's record, without adding it: {'confirmed': EdgeState or None, 'pending': [entries]}."""
    e = (recs or {}).get(pair)
    e = e if isinstance(e, dict) else {}
    c = e.get('confirmed')
    return {'confirmed': c if isinstance(c, dict) else None,
            'pending': list(e.get('pending') or []) if isinstance(e.get('pending'), list) else []}


def confirmed_total(recs, pair):
    """The confirmed total of one edge, or None when nothing on it is confirmed."""
    c = get(recs, pair)['confirmed']
    return c.get('total') if c else None


def _entry(recs, pair):
    e = recs.get(pair)
    if not isinstance(e, dict):
        e = recs[pair] = {}
    if not isinstance(e.get('confirmed'), dict):
        e['confirmed'] = None
    if not isinstance(e.get('pending'), list):
        e['pending'] = []
    return e


def add_pending(recs, pair, total, timestamp, kind, ref=None, direction='out', signed_at=None):
    """Record something just signed for `pair` whose outcome is not known yet. Returns the entry (an identical entry
    already recorded is returned instead of a second copy)."""
    if not (_nat(total) and _nat(timestamp)):
        raise ValueError('a pending entry needs a whole-number total and timestamp')
    if direction not in ('out', 'in'):
        raise ValueError("direction is 'out' (I am the issuer) or 'in' (I am the creditor)")
    e = _entry(recs, pair)
    for p in e['pending']:
        if isinstance(p, dict) and (p.get('total'), p.get('timestamp'), p.get('kind'), p.get('ref')) == (total, timestamp, kind, ref):
            return p
    p = {'total': total, 'timestamp': timestamp, 'kind': kind, 'ref': ref, 'direction': direction, 'signed_at': signed_at}
    e['pending'].append(p)
    return p


def note_signature(recs, pair, total, timestamp, ref, signature):
    """Keep on the pending entry of `pair` at (total, timestamp) for `ref` the signature this client made over that edge
    state (a hex string): on an edge it issues, the issuer's own signature of the state the tracker records once it
    applies; on one it is the creditor of, its consent to it. Returns how many entries got it (0: none is pending)."""
    if not (isinstance(signature, str) and signature):
        raise ValueError('a signature is a non-empty hex string')
    e = recs.get(pair) if isinstance(recs, dict) else None
    n = 0
    for p in (e.get('pending') if isinstance(e, dict) and isinstance(e.get('pending'), list) else []):
        if isinstance(p, dict) and (p.get('total'), p.get('timestamp'), p.get('ref')) == (total, timestamp, ref):
            p['signature'] = signature
            n += 1
    return n


def remove_pending(recs, pair, total, timestamp, ref=None):
    """Forget a pending entry that can never apply (for example the server refused it). Returns how many were removed."""
    e = recs.get(pair) if isinstance(recs, dict) else None
    if not isinstance(e, dict) or not isinstance(e.get('pending'), list):
        return 0
    keep = [p for p in e['pending'] if not (isinstance(p, dict) and p.get('total') == total and p.get('timestamp') == timestamp
                                            and (ref is None or p.get('ref') == ref))]
    removed = len(e['pending']) - len(keep)
    e['pending'] = keep
    return removed


def _apply(recs, pair, st):
    e = _entry(recs, pair)
    cur = e['confirmed']
    if cur is not None and _nat(cur.get('timestamp')) and st['timestamp'] < cur['timestamp']:
        return e, None, [], False               # older than what is confirmed: nothing changes
    if cur is not None:
        if (cur.get('total'), cur.get('timestamp')) == (st['total'], st['timestamp']):
            if 'anchored' in cur and 'anchored' not in st:
                st['anchored'] = dict(cur['anchored'])
        else:
            history = e.setdefault('history', [])
            if not isinstance(history, list):
                raise ValueError('an edge history is a list of confirmed states')
            if not any(isinstance(h, dict) and (h.get('total'), h.get('timestamp')) ==
                       (cur.get('total'), cur.get('timestamp')) for h in history):
                history.append(dict(cur))
    match = next((p for p in e['pending'] if isinstance(p, dict)
                  and p.get('total') == st['total'] and p.get('timestamp') == st['timestamp']), None)
    if match is not None and isinstance(match.get('anchored'), dict) and 'anchored' not in st:
        st['anchored'] = dict(match['anchored'])
    keep, dropped = [], []
    for p in e['pending']:
        if isinstance(p, dict) and _nat(p.get('timestamp')) and p['timestamp'] > st['timestamp']:
            keep.append(p)                      # may still apply later
        elif p is not match:
            if isinstance(p, dict) and isinstance(p.get('anchored'), dict) and _nat(p.get('total')) \
                    and _nat(p.get('timestamp')) and isinstance(p.get('signature'), str) and p['signature']:
                anchored = edge_state(p)
                if 'anchored' in anchored:
                    history = e.setdefault('history', [])
                    if not isinstance(history, list):
                        raise ValueError('an edge history is a list of confirmed states')
                    if not any(isinstance(h, dict) and (h.get('total'), h.get('timestamp')) ==
                               (p['total'], p['timestamp']) for h in history):
                        history.append(anchored)
            dropped.append(p)                   # at or before the confirmed state: it can never apply
    e['confirmed'], e['pending'] = st, keep
    return e, match, dropped, True


def confirm(recs, pair, state):
    """A recorded outcome shows `state` (an EdgeState) applied on `pair`: it becomes the confirmed state, a matching
    pending entry is promoted, and pending entries at or before its timestamp are dropped. A state older than the one
    already confirmed changes nothing. Returns the edge's record."""
    return _apply(recs, pair, edge_state(state))[0]


def sync_edge(recs, edge):
    """Apply one row of the edge's current state as the server shows it ({edge or issuer_pubkey and recipient_pubkey,
    total, timestamp, signature}; the caller verifies the signature first). Promotes a matching pending entry, drops
    pending entries older than the new confirmed timestamp, and never moves the confirmed state back in time.
    Returns {pair, changed, promoted (the pending entry that applied, or None), dropped [entries], confirmed}."""
    if not isinstance(edge, dict):
        raise ValueError('an edge row is a JSON object')
    pair = edge.get('edge')
    if pair is None and isinstance(edge.get('issuer_pubkey'), str) and isinstance(edge.get('recipient_pubkey'), str):
        pair = pair_key(edge['issuer_pubkey'], edge['recipient_pubkey'])
    issuer, sep, recipient = pair.partition('>') if isinstance(pair, str) else ('', '', '')
    if not (sep and issuer and recipient and '>' not in recipient):
        raise ValueError('an edge row names its edge as "<issuer_pubkey>><recipient_pubkey>"')
    e, match, dropped, changed = _apply(recs, pair, edge_state(edge))
    return {'pair': pair, 'changed': changed, 'promoted': match, 'dropped': dropped, 'confirmed': e['confirmed']}


def prior_problem(recs, pair, prior_note, my_pubkey, verify):
    """Why `prior_note` (the current note on my outgoing edge `pair`, as the server shows it) is not an acceptable
    prior, or None when it is. verify(issuer_pubkey, recipient_pubkey, total, timestamp, signature) -> bool checks the
    issuer's Basis note signature (the caller binds the tracker and unit).
      'bad_prior_signature'  it is not my own signature as the edge's issuer (or it is malformed)
      'stale_prior'          it is older than the state my records confirm (or contradicts it at the same timestamp)"""
    issuer, sep, recipient = str(pair).partition('>')
    if not sep or issuer != my_pubkey or not recipient or not isinstance(prior_note, dict):
        return 'bad_prior_signature'
    total, ts, sig = prior_note.get('total'), prior_note.get('timestamp'), prior_note.get('signature')
    if not (_nat(total) and _nat(ts) and isinstance(sig, str) and sig):
        return 'bad_prior_signature'
    try:
        ok = verify(issuer, recipient, total, ts, sig) is True
    except Exception:  # noqa: BLE001 - a verifier that fails accepts nothing
        ok = False
    if not ok:
        return 'bad_prior_signature'
    cur = get(recs, pair)['confirmed']
    if cur is not None and _nat(cur.get('timestamp')):
        if ts < cur['timestamp'] or (ts == cur['timestamp'] and total != cur.get('total')):
            return 'stale_prior'
    return None


def accept_prior(recs, pair, prior_note, my_pubkey, verify):
    """True when `prior_note` is a prior I signed as the edge's issuer and is not older than my confirmed state."""
    return prior_problem(recs, pair, prior_note, my_pubkey, verify) is None


# ---------- note receipts (#231, protocol valun-note-receipt/1): offline verification ----------
# A receipt is what someone offered a note as payment gets about one holder's slice of one deal's note (the server's
# GET /deals/{id}/receipt, or a holder passing its own on). verify_note_receipt checks every signature in it over a
# message it rebuilds itself, offline, and keeps apart what only the server says. It reads no network and does not raise
# for a malformed receipt. The JavaScript verifyNoteReceipt is the same, check for check (shared test vectors).
# M-124: the note a backer issued when it honored a guarantee call has no deal: its slice names the call (origin_deal_id
# null, origin_call_id vgc_...; GET /deals/{vgc_...}/receipt), and in place of a deal agreement its origin holds the call's
# honor record (origin.honor: the guarantee's signed terms, the caller's call and the backer's honor), or null when the
# guarantee's parties keep it private.

NOTE_RECEIPT_PROTOCOL = 'valun-note-receipt/1'
NOTE_RECEIPT_BACKING = ('none', 'creditor_bound_not_portable', 'portable_guarantee_v2', 'portable_guarantee_v3',
                        'ergo_reserve', 'sats_htlc_lock')
# The portable kinds and the terms protocol each proves (valun-guarantee/3: fix inbox #92, #105).
PORTABLE_BACKING = {'portable_guarantee_v2': 'valun-guarantee/2', 'portable_guarantee_v3': 'valun-guarantee/3'}
OBSERVATION_STATUSES = ('verified', 'unavailable', 'unconfirmed', 'unknown')
NOTE_RECEIPT_MAX_TRANSFERS = 64
NOTE_RECEIPT_STALE_MS = 300_000
GUARANTEE_STATES = ('awaiting_owner', 'offered', 'active', 'expired', 'released', 'declined', 'withdrawn',
                    'rejected_by_owner', 'offer_expired', 'void_key_revoked')
# The seven slots of a transfer, in the tracker's fields: (signature field, the signer's key field, edge, slot). A 'prior'
# slot signs the prior acknowledgment of that edge's state; a 'new' slot signs the edge's new note.
TRANSFER_SIGNATURES = (
    ('from_recipient_prior_signature', 'from_recipient_pubkey', 'from', 'prior'),
    ('from_recipient_signature', 'from_recipient_pubkey', 'from', 'new'),
    ('from_recipient_to_signature', 'from_recipient_pubkey', 'to', 'new'),
    ('issuer_from_signature', 'issuer_pubkey', 'from', 'new'),
    ('issuer_to_signature', 'issuer_pubkey', 'to', 'new'),
    ('to_recipient_prior_signature', 'to_recipient_pubkey', 'to', 'prior'),
    ('to_recipient_signature', 'to_recipient_pubkey', 'to', 'new'),
)
# What no receipt proves, whatever it holds; each verification puts what is particular to its receipt before these.
NOTE_RECEIPT_LIMITS = (
    "A signature proves that a key signed a statement. That the key belongs to the participant named, and that the "
    "handles are who you think, is the server's word: compare the keys with ones you trust (the directory, or the "
    "payment_issuer key of terms you were offered).",
    "The slice (its amount, that this holder holds it, what of it can move, its FIFO cover, releases and calls) is the "
    "server's unsigned statement. An offline receipt cannot show that the units were not spent since, and cannot "
    "prevent a double spend: read it again and check again when you are paid.",
    "The note signature covers the pair's cumulative total when the deal's note was recorded, not this slice, this "
    "deal, or what is still owed now.",
    "Whoever passed this receipt to you could have changed or left out its unsigned parts: read it from the server "
    "yourself.",
)
# A receipt without the origin agreement (its two parties keep their deal private: M-115).
NOTE_RECEIPT_NO_AGREEMENT = (
    "The origin deal's agreement is not in this receipt: its two parties keep their deal's terms private, so nothing "
    "here shows that deal's price or payee, or that the issuer agreed to it.")
# M-124: a receipt of a note a backer issued when it honored a guarantee call, without the call's honor record.
NOTE_RECEIPT_NO_HONOR = (
    "The guarantee call's honor record is not in this receipt: its parties keep it private, so nothing here shows which "
    "guarantee or call issued this note, or the call's amount.")
# The guarantee protocols whose calls a backer honors with its own note (M-124).
HONOR_GUARANTEE_PROTOCOLS = ('valun-guarantee/1', 'valun-guarantee/2', 'valun-guarantee/3')
_MAX_SAFE = 2 ** 53 - 1


def _match(pattern, v):
    return isinstance(v, str) and re.fullmatch(pattern, v) is not None


def _pubkey_text(v):
    return _match(r'0[23][0-9a-f]{64}', v)


def _safe_int(v):
    """v as an int when it is a whole number JavaScript reads the same (|v| <= 2^53 - 1, never a bool), else None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float) and not v.is_integer():
        return None
    return int(v) if -_MAX_SAFE <= v <= _MAX_SAFE else None


def _positive(v):
    n = _safe_int(v)
    return n if n is not None and n > 0 else None


def _natural(v):
    n = _safe_int(v)
    return n if n is not None and n >= 0 else None


def _signed_value(v, depth=0):
    """v as signed terms hold it, or ValueError: ASCII keys, text without lone surrogates, safe whole numbers. Then both
    clients write the same canonical JSON as the server."""
    if depth > 16:
        raise ValueError('too deeply nested')
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, str):
        v.encode('utf-8')                       # a lone surrogate raises
        return v
    if isinstance(v, (int, float)):
        n = _safe_int(v)
        if n is None:
            raise ValueError('a number that is not a safe whole number')
        return n
    if isinstance(v, list):
        return [_signed_value(x, depth + 1) for x in v]
    if isinstance(v, dict) and all(isinstance(k, str) and k.isascii() for k in v):
        return {k: _signed_value(x, depth + 1) for k, x in v.items()}
    raise ValueError('a value signed terms do not hold')


def _iso_ms(s):
    """The ms since the epoch of an ISO 8601 UTC time ('2026-11-28T12:00:00.000Z'), or None."""
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,3}))?Z', s) \
        if isinstance(s, str) else None
    if not m or int(m.group(1)) < 1970:
        return None
    try:
        at = datetime.datetime(*(int(m.group(i)) for i in range(1, 7)), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    return (at - epoch) // datetime.timedelta(milliseconds=1) + int((m.group(7) or '0').ljust(3, '0'))


class _Receipt:
    """One verification: its checks (ok True, False: invalid, or None: the evidence is not there) and what they read."""

    def __init__(self, vb, vc):
        self.vb, self.vc = vb, vc
        self.checks, self.errors, self.missing = [], [], []
        self.surety = None                      # a valun-guarantee/3 proof's terms, once its /3 fields check
        self.note_net = None                    # without the agreement: the tracker and unit the note names (M-115)
        self.is_honor = False                   # M-124: the slice is of a note a backer issued honoring a guarantee call

    def check(self, name, ok, detail):
        self.checks.append({'check': name, 'ok': ok, 'detail': detail})
        if ok is False:
            self.errors.append(f'{name}: {detail}')
        elif ok is None:
            self.missing.append(name)
        return ok is True

    def valid_key(self, pk):
        if not _pubkey_text(pk):
            return False
        try:
            self.vb.validate_public_key(bytes.fromhex(pk))
        except ValueError:
            return False
        return True

    def signature(self, name, sig, message, pubkey, detail):
        if sig is None:
            return self.check(name, None, 'missing')
        ok = False
        if _match(r'0[23][0-9a-f]{128}', sig) and _pubkey_text(pubkey):
            ok = self.vb.verify(bytes.fromhex(sig), message, bytes.fromhex(pubkey)) is True
        return self.check(name, ok, detail)

    def statement(self, name, sig, kind, terms_hash, pubkey, who):
        return self.signature(name, sig, self.vc.statement(kind, terms_hash).encode('utf-8'), pubkey,
                              f'valun-pilot/{kind}/1 over the terms hash, by {who}')

    def person(self, receipt, name):
        x = receipt.get(name)
        if not (isinstance(x, dict) and _match(r'vp_[0-9a-f]{12}', x.get('id')) and self.valid_key(x.get('pubkey'))):
            self.check(f'receipt.{name}', False, 'it must be {id: vp_ + 12 hex, handle, pubkey: a secp256k1 key}')
            return None
        handle = x.get('handle')
        return {'id': x['id'], 'handle': handle if _match(r'[a-z][a-z0-9_-]{2,23}', handle) else None, 'pubkey': x['pubkey']}

    def party(self, terms, role):
        x = terms.get(role)
        ok = isinstance(x, dict) and set(x) == {'id', 'pubkey'} and _match(r'vp_[0-9a-f]{12}', x['id']) and self.valid_key(x['pubkey'])
        return x if ok else None

    def signed_terms(self, obj, name):
        """(terms, their recomputed hash) of {terms, terms_hash, ...}; the hash None unless it is the one named."""
        try:
            terms = _signed_value(obj.get('terms'))
            if not isinstance(terms, dict):
                raise ValueError('terms must be an object')
            h = self.vc.terms_hash(terms)
        except (ValueError, TypeError, self.vc.ValunError):
            self.check(f'{name}.terms_hash', False, 'the terms are not a JSON object as Valun signs it')
            return None, None
        ok = self.check(f'{name}.terms_hash', obj.get('terms_hash') == h, 'SHA-256 of the canonical terms')
        return terms, h if ok else None

    def network_terms(self, terms, network):
        """Whether terms name a tracker and the network's denomination (testnet: erg; the pilot network: a token)."""
        d = terms.get('denomination')
        known = d == 'erg' if network == self.vc.TESTNET else _match(r'token:[0-9a-f]{64}', d)
        return _match(r'[0-9a-f]{64}', terms.get('tracker_nft_id')) and known

    def agreement(self, agreement):
        """The origin deal's agreement: its hash, both statements under the parties' keys, and that it is this slice's
        deal. Returns {terms, payer, payee, amount} when its parties could be read."""
        if agreement is None:
            self.check('origin.agreement', None, 'not in this receipt (not disclosed)')
            return None
        if not isinstance(agreement, dict):
            self.check('origin.agreement', False, 'it must be an object or null')
            return None
        terms, h = self.signed_terms(agreement, 'origin.agreement')
        if terms is None:
            return None
        issuer, holder, sl = self.issuer, self.holder, self.slice
        payer, payee = self.party(terms, 'payer'), self.party(terms, 'payee')
        price = terms.get('price') if isinstance(terms.get('price'), dict) else {}
        amount = _positive(price.get('amount'))
        problems = []
        if terms.get('protocol') != self.vc.PROTOCOL:
            problems.append('the terms are not valun-deal/1')
        if terms.get('network') != self.network:
            problems.append('the terms name another network')
        if terms.get('deal_id') != sl['origin_deal_id']:
            problems.append('the terms are of another deal')
        if not payer or not payee or payer['id'] == payee['id']:
            problems.append('payer and payee must be two participants {id, pubkey}')
        else:
            if payer['id'] != issuer['id']:
                problems.append("the deal's payer is not the receipt's issuer")
            elif payer['pubkey'] != issuer['pubkey']:
                problems.append("the issuer's key is not the one the agreement names (replaced before the note was issued, "
                                'or another note): nothing signed links them')
            if payee['id'] == holder['id'] and payee['pubkey'] != holder['pubkey']:
                problems.append("the holder is the deal's payee under another key than the agreement names")
        if amount is None or price.get('unit') != sl['unit']:
            problems.append("the price is not a positive amount of the slice's unit")
        elif sl['amount'] > amount:
            problems.append("the slice is larger than the deal's price")
        if not self.network_terms(terms, self.network):
            problems.append("the tracker or denomination is not this network's")
        parties = [x['id'] for x in (payer, payee) if x]
        if terms.get('proposer') not in parties:
            problems.append('the proposer is not a party')
        self.check('origin.agreement.parties_and_units', not problems,
                   '; '.join(problems) or "the issuer paid this deal, in the slice's unit, on this network")
        if not payer or not payee:
            return None
        if h is not None and terms.get('proposer') in parties:
            proposer, acceptor = (payer, payee) if terms['proposer'] == payer['id'] else (payee, payer)
            self.statement('origin.agreement.proposer_signature', agreement.get('proposer_signature'), 'propose', h,
                           proposer['pubkey'], proposer['id'])
            self.statement('origin.agreement.acceptor_signature', agreement.get('acceptor_signature'), 'accept', h,
                           acceptor['pubkey'], acceptor['id'])
        return {'terms': terms, 'payer': payer, 'payee': payee, 'amount': amount}

    def honor(self, honor):
        """M-124: the honor record of the guarantee call that issued this note (the backer's note to the caller): the
        guarantee's hash and both its statements, the caller's call and the backer's honor over the call id and amount, and
        that it is this slice's call. Returns {terms, payer (the backer), payee (the caller), amount (the call's)}, as the
        agreement of a deal's note, when its parties could be read."""
        if honor is None:
            self.check('origin.honor', None, 'not in this receipt (not disclosed)')
            return None
        if not isinstance(honor, dict):
            self.check('origin.honor', False, 'it must be an object or null')
            return None
        g = honor.get('guarantee')
        if not isinstance(g, dict) or any(g.get(k) is None for k in ('terms', 'terms_hash', 'offer_signature', 'accept_signature')):
            self.check('origin.honor.guarantee', False, 'it must be {terms, terms_hash, offer_signature, accept_signature}')
            return None
        terms, h = self.signed_terms(g, 'origin.honor.guarantee')
        if terms is None:
            return None
        issuer, holder, sl = self.issuer, self.holder, self.slice
        protocol = terms.get('protocol')
        backer, guaranteed, creditor = (self.party(terms, k) for k in ('backer', 'issuer', 'creditor'))
        caller = self.party(honor, 'caller')
        cap = terms.get('cap') if isinstance(terms.get('cap'), dict) else {}
        cap_amount, call_amount, call_id = _positive(cap.get('amount')), _positive(honor.get('amount')), honor.get('call_id')
        portable = terms.get('scope') == 'current_holder_of_deal'
        problems = []
        if protocol not in HONOR_GUARANTEE_PROTOCOLS:
            problems.append('the guarantee terms are not valun-guarantee/1, /2 or /3')
        if terms.get('network') != self.network:
            problems.append('the guarantee names another network')
        if call_id != sl['origin_call_id']:
            problems.append('the honor record is of another call')
        if not (backer and guaranteed and creditor) or len({x['id'] for x in (backer, guaranteed, creditor)}) != 3:
            problems.append('backer, issuer and creditor must be three participants {id, pubkey}')
        elif backer['id'] != issuer['id']:
            problems.append("the guarantee's backer is not the receipt's issuer")
        elif backer['pubkey'] != issuer['pubkey']:
            problems.append("the issuer's key is not the one the guarantee names (replaced before the honor note was issued, "
                            'or another note): nothing signed links them')
        if not caller:
            problems.append('caller must be {id, pubkey}')
        else:
            if backer and guaranteed and caller['id'] in (backer['id'], guaranteed['id']):
                problems.append('the caller cannot be the backer or the guaranteed issuer')
            if not portable and creditor and caller['id'] != creditor['id']:
                problems.append('on a creditor-bound guarantee the caller must be its creditor')
            if caller['id'] == holder['id'] and caller['pubkey'] != holder['pubkey']:
                problems.append("the holder is the call's caller under another key than the call names")
        if portable:
            if (protocol not in ('valun-guarantee/2', 'valun-guarantee/3') or terms.get('covers') != 'issuer_payment_for_deal'
                    or terms.get('allocation') != 'fifo' or not _match(r'vd_[0-9a-f]{16}', terms.get('origin_deal_id'))):
                problems.append('a portable guarantee must be valun-guarantee/2 or /3 covering issuer_payment_for_deal '
                                '(origin_deal_id vd_..., allocation fifo)')
        elif (terms.get('scope') not in (None, 'creditor')
              or terms.get('covers') not in ('issuer_debt_to_creditor', 'issuer_payment_for_deals')):
            problems.append('a creditor-bound guarantee must cover issuer_debt_to_creditor or issuer_payment_for_deals')
        if cap_amount is None or cap.get('unit') != sl['unit']:
            problems.append("the guarantee cap is not a positive amount of the slice's unit")
        if call_amount is None:
            problems.append('the call amount must be a positive whole number')
        elif cap_amount is not None and call_amount > cap_amount:
            problems.append('the call amount exceeds the guarantee cap')
        elif sl['amount'] > call_amount:
            problems.append('the slice is larger than the honored call amount')
        if not self.network_terms(terms, self.network):
            problems.append("the tracker or denomination is not this network's")
        self.check('origin.honor.parties_and_units', not problems,
                   '; '.join(problems) or "the backer honored this call, in the slice's unit, on this network")
        if protocol == 'valun-guarantee/3':
            surety = self.vc.surety_problems(terms, self.network, sl['unit'])
            self.check('origin.honor.surety_terms', not surety, '; '.join(surety) or 'the signed backing level, collateral reference and fee')
        if not (backer and creditor and caller and call_amount is not None and _match(r'vgc_[0-9a-f]{16}', call_id)):
            return None
        if h is not None:
            self.statement('origin.honor.guarantee.offer_signature', g.get('offer_signature'), 'guarantee-offer', h,
                           backer['pubkey'], backer['id'])
            self.statement('origin.honor.guarantee.accept_signature', g.get('accept_signature'), 'guarantee-accept', h,
                           creditor['pubkey'], creditor['id'])
            call = self.vc.statement('guarantee-call', h, call_id, str(call_amount)).encode('utf-8')
            self.signature('origin.honor.call_signature', honor.get('call_signature'), call, caller['pubkey'],
                           f'valun-pilot/guarantee-call/1 over the terms hash, call id and amount, by {caller["id"]}')
            honored = self.vc.statement('guarantee-honor', h, call_id, str(call_amount)).encode('utf-8')
            self.signature('origin.honor.honor_signature', honor.get('honor_signature'), honored, backer['pubkey'],
                           f'valun-pilot/guarantee-honor/1 over the terms hash, call id and amount, by {backer["id"]}')
        return {'terms': terms, 'payer': backer, 'payee': caller, 'amount': call_amount}

    def issuance(self, issuance, agreement):
        """The issuer's Basis note for the deal, over the message rebuilt with the agreement's tracker and unit; without the
        agreement, with the tracker and unit the note names (servers name them since M-115; they must be this network's).
        An older server's note names neither, and cannot be checked without the agreement. M-124: for a note a backer
        issued honoring a guarantee call, `agreement` is the call's honor record (honor), its guarantee naming the tracker
        and unit."""
        if issuance is None:
            self.check('origin.issuance', None, 'not in this receipt (not disclosed)')
            return
        if not isinstance(issuance, dict):
            self.check('origin.issuance', False, 'it must be an object or null')
            return
        i, r = issuance.get('issuer_pubkey'), issuance.get('recipient_pubkey')
        total, ts = _positive(issuance.get('total')), _natural(issuance.get('timestamp'))
        if not (self.valid_key(i) and self.valid_key(r)) or total is None or ts is None:
            self.check('origin.issuance.fields', False, 'two keys, a positive total and a timestamp')
            return
        named = 'tracker_nft_id' in issuance or 'denomination' in issuance
        net = {k: issuance.get(k) for k in ('tracker_nft_id', 'denomination')} if named else None
        honor = self.is_honor
        problems = []
        if i != self.issuer['pubkey']:
            problems.append("the note is not under the issuer's key")
        if net and not self.network_terms(net, self.network):
            problems.append("the tracker or denomination the note names is not this network's")
        if agreement:
            if i != agreement['payer']['pubkey'] or r != agreement['payee']['pubkey']:
                problems.append("the note's keys are not the honor record's backer and caller" if honor
                                else "the note's keys are not the agreement's payer and payee")
            if agreement['amount'] is not None and total < agreement['amount']:
                problems.append("the pair's total is less than the honored call's amount" if honor
                                else "the pair's total is less than the deal's price")
            if net and any(not _json_eq(net[k], agreement['terms'].get(k)) for k in net):
                problems.append('the note names another tracker or unit than the guarantee' if honor
                                else 'the note names another tracker or unit than the agreement')
        elif self.slice['amount'] > total:
            problems.append("the slice is larger than the pair's total the note signs")
        self.check('origin.issuance.parties_and_units', not problems, '; '.join(problems) or (
            ("the note of the guarantee's backer to the call's caller" if honor else "the note of the agreement's payer to its payee")
            if agreement else "the note of the receipt's issuer, at least the slice"))
        terms = agreement['terms'] if agreement else net
        if terms is None:
            self.check('origin.issuance.signature', None, 'the honor record that names its tracker and unit is missing' if honor
                       else 'the agreement that names its tracker and unit is missing')
            return
        if not self.network_terms(terms, self.network):
            self.check('origin.issuance.signature', False, 'no tracker and unit to rebuild the note message with')
            return
        if not agreement:
            self.note_net = {'tracker_nft_id': terms['tracker_nft_id'], 'denomination': terms['denomination']}
        message = self.vb.note_message(bytes.fromhex(i), bytes.fromhex(r), total, ts, bytes.fromhex(terms['tracker_nft_id']),
                                       terms['denomination'])
        self.signature('origin.issuance.signature', issuance.get('signature'), message, i,
                       "the issuer's Basis note over (issuer, recipient, total, timestamp)"
                       + ('' if agreement else ', on the tracker and unit the note names'))

    def guarantee(self, backing, agreement):
        """A portable guarantee: that it backs this deal's note, its hash and both signatures, and for valun-guarantee/3
        its signed backing level, collateral reference and fee. Returns its signed window {due_at, expires_at} in ms when
        the terms could be read."""
        sl, issuer = self.slice, self.issuer
        protocol = PORTABLE_BACKING[backing['type']]
        covered = _positive(backing.get('covered_units'))
        self.check('backing.covered_units', covered is not None and covered <= sl['amount'], 'a positive amount within the slice')
        if any(backing.get(k) is None for k in ('terms', 'terms_hash', 'offer_signature', 'accept_signature')):
            self.check('backing.guarantee', None, "the guarantee's signed terms are not in this receipt (not disclosed)")
            return None
        terms, h = self.signed_terms(backing, 'backing')
        if terms is None:
            return None
        backer, guaranteed, creditor = (self.party(terms, k) for k in ('backer', 'issuer', 'creditor'))
        cap = terms.get('cap') if isinstance(terms.get('cap'), dict) else {}
        cap_amount = _positive(cap.get('amount'))
        due, expires = _iso_ms(terms.get('due_at')), _iso_ms(terms.get('expires_at'))
        problems = []
        if terms.get('protocol') != protocol or terms.get('scope') != 'current_holder_of_deal':
            problems.append(f'not a portable {protocol} (scope current_holder_of_deal)')
        if terms.get('covers') != 'issuer_payment_for_deal' or terms.get('allocation') != 'fifo':
            problems.append('it must cover issuer_payment_for_deal, allocated fifo')
        if terms.get('origin_deal_id') != sl['origin_deal_id']:
            problems.append('it guarantees another deal')
        if terms.get('network') != self.network:
            problems.append('it names another network')
        if not (backer and guaranteed and creditor) or len({x['id'] for x in (backer, guaranteed, creditor)}) != 3:
            problems.append('backer, issuer and creditor must be three participants {id, pubkey}')
        else:
            keys = [issuer['pubkey']] + ([agreement['payer']['pubkey']] if agreement else [])
            if guaranteed['id'] != issuer['id'] or guaranteed['pubkey'] not in keys:
                problems.append('it guarantees another issuer')
            if agreement and creditor['id'] != agreement['payee']['id']:
                if self.is_honor:
                    problems.append("its creditor is not the call's caller")
                else:
                    self.later_creditor = True
        if cap_amount is None or cap.get('unit') != sl['unit']:
            problems.append("the cap is not a positive amount of the slice's unit")
        elif covered is not None and covered > min(sl['amount'], cap_amount):
            problems.append('covered_units exceeds the slice or the cap')
        if due is None or expires is None or not due < expires:
            problems.append('due_at and expires_at must be ISO 8601 UTC times, due before expiry')
        if agreement:
            if any(not _json_eq(terms.get(k), agreement['terms'].get(k)) for k in ('tracker_nft_id', 'denomination')):
                problems.append("another tracker or unit than the honored guarantee's" if self.is_honor
                                else "another tracker or unit than the deal's")
        elif self.note_net:
            if any(not _json_eq(terms.get(k), v) for k, v in self.note_net.items()):
                problems.append("another tracker or unit than the note's")
        # Unconditional (Wave 33, Bounty #3 follow-through): a guarantee that names another tracker than the deal's AND
        # one that is not this network's reports both, in both clients; neither problem masks the other.
        if not self.network_terms(terms, self.network):
            problems.append("the tracker or denomination is not this network's")
        self.check('backing.parties_and_units', not problems, '; '.join(problems) or 'its scope, deal, issuer, cap and unit')
        if protocol == 'valun-guarantee/3':
            surety = self.vc.surety_problems(terms, self.network, sl['unit'])
            self.check('backing.surety_terms', not surety, '; '.join(surety) or 'the signed backing level, collateral reference and fee')
            self.surety = None if surety else terms
        if h is not None and backer and creditor:
            self.statement('backing.offer_signature', backing['offer_signature'], 'guarantee-offer', h, backer['pubkey'], backer['id'])
            self.statement('backing.accept_signature', backing['accept_signature'], 'guarantee-accept', h, creditor['pubkey'], creditor['id'])
        return None if due is None or expires is None else {'due_at': due, 'expires_at': expires}

    def transfer(self, n, t, agreement):
        """One supplied transfer: each slot against its signer over its rebuilt message. Proves those signatures only."""
        name = f'transfer_chain[{n}]'
        if not isinstance(t, dict):
            self.check(name, False, 'it must be an object')
            return
        keys = [t.get(k) for k in ('issuer_pubkey', 'from_recipient_pubkey', 'to_recipient_pubkey')]
        amount, ts = _positive(t.get('amount')), _natural(t.get('timestamp'))
        x, y, px, py = (_natural(t.get(k)) for k in ('from_prior_total', 'to_prior_total', 'from_prior_timestamp', 'to_prior_timestamp'))
        if not all(self.valid_key(k) for k in keys) or len(set(keys)) != 3 or None in (amount, ts, x, y, px, py):
            self.check(f'{name}.fields', False, 'three keys, a positive amount, the timestamp and both prior states')
            return
        if keys[0] != self.issuer['pubkey'] or ts % 1000 != 999 or x < amount or px >= ts or py >= ts or y + amount > _MAX_SAFE:
            self.check(f'{name}.fields', False, "not a well-formed transfer of this issuer's note")
            return
        terms = agreement['terms'] if agreement and self.network_terms(agreement['terms'], self.network) else self.note_net
        if not terms:
            self.check(f'{name}.signatures', None, 'the honor record that names the tracker and unit is missing' if self.is_honor
                       else 'the agreement that names the tracker and unit is missing')
            return
        if t.get('denomination') != terms['denomination']:
            self.check(f'{name}.fields', False, ("another unit than the guarantee's" if self.is_honor else "another unit than the deal's")
                       if agreement else "another unit than the note's")
            return
        nft, denomination = bytes.fromhex(terms['tracker_nft_id']), terms['denomination']
        issuer = bytes.fromhex(keys[0])
        recipient = {'from': bytes.fromhex(keys[1]), 'to': bytes.fromhex(keys[2])}
        before, after, before_ts = {'from': x, 'to': y}, {'from': x - amount, 'to': y + amount}, {'from': px, 'to': py}
        for field, signer, edge, slot in TRANSFER_SIGNATURES:
            if slot == 'prior':
                message = self.vb.prior_ack_message(issuer, recipient[edge], before[edge], before_ts[edge], ts, nft, denomination)
            else:
                message = self.vb.note_message(issuer, recipient[edge], after[edge], ts, nft, denomination)
            self.signature(f'{name}.{field}', t.get(field), message, t[signer], 'prior acknowledgment' if slot == 'prior' else 'note')

    def observation(self, backing, contradictions):
        """The server's unsigned read of a shared reserve, strictly read: never an amount for one holder, nothing locked."""
        o = backing.get('collateral_observation')
        if o is None:
            return None
        terms = self.surety
        if not (isinstance(o, dict) and terms and terms.get('backing_level') == 'shared_reserve'):
            contradictions.append('a collateral observation without signed shared_reserve terms')
            return None
        status, tip, at = o.get('status'), _natural(o.get('tip_height')), _iso_ms(o.get('checked_at'))
        amounts = [o.get('available_amount'), o.get('exclusively_locked')]
        if status not in OBSERVATION_STATUSES or at is None:
            contradictions.append('the collateral observation has no known status and time')
        if o.get('box_id') != terms['collateral_ref']['box_id']:
            contradictions.append('the collateral observation is of another box than the signed one')
        if any(v is not None and _safe_int(v) != 0 for v in amounts):
            contradictions.append('a shared reserve has no amount available to one holder and nothing locked for it')
        return {'status': status if status in OBSERVATION_STATUSES else None, 'checked_at': o['checked_at'] if at is not None else None,
                'tip_height': tip, 'box_id': o.get('box_id') if _match(r'[0-9a-f]{64}', o.get('box_id')) else None,
                'reason': o.get('reason') if _match(r'[a-z_]{1,40}', o.get('reason')) else None, 'signed': False}

    def server_claims(self, attestation, backing, window, agreement, now_ms):
        """What only the server says, read strictly (no free text is passed on), and where it contradicts the receipt."""
        sl, holder = self.slice, self.holder
        movable, covered = _natural(attestation.get('movable_units')), _natural(attestation.get('covered_units'))
        state, as_of = attestation.get('guarantee_state'), _iso_ms(attestation.get('as_of'))
        journal_seq, tracker_state = _natural(attestation.get('journal_seq')), attestation.get('tracker_state')
        known_state = state if isinstance(state, str) and state in GUARANTEE_STATES else None
        problems = []
        if as_of is None:
            problems.append('as_of is not an ISO 8601 UTC time')
        if journal_seq is None:
            problems.append('journal_seq is not a whole number')
        if movable is None or covered is None:
            problems.append('movable_units and covered_units must be whole numbers')
        if state is not None and known_state is None:
            problems.append('guarantee_state is not a guarantee state')
        self.check('server_attestation', not problems, '; '.join(problems) or 'an unsigned server statement')
        portable = backing['type'] in PORTABLE_BACKING
        claimed = _positive(backing.get('covered_units')) if portable else 0
        contradictions = []
        if movable is not None and movable > sl['amount']:
            contradictions.append('more movable units than the slice holds')
        if covered is not None and covered > sl['amount']:
            contradictions.append('more covered units than the slice holds')
        if covered is not None and claimed is not None and covered != claimed:
            contradictions.append("the attested covered units are not the backing's")
        if portable and state != 'active':
            contradictions.append('portable cover under a guarantee the server does not call active')
        if not portable and state is not None:
            contradictions.append('a guarantee state without a portable guarantee')
        if window and as_of is not None and as_of >= window['expires_at']:
            contradictions.append('cover claimed as of a time after the signed expiry')
        original = attestation.get('holder_is_original_creditor')
        if agreement and isinstance(original, bool) and original != (holder['id'] == agreement['payee']['id']):
            contradictions.append('holder_is_original_creditor contradicts the honor record' if self.is_honor
                                  else 'holder_is_original_creditor contradicts the agreement')
        observed = self.observation(backing, contradictions) if backing['type'] == 'portable_guarantee_v3' else None
        self.check('server_claims.consistent', not contradictions, '; '.join(contradictions) or 'no contradiction within the receipt')
        cover = None
        if portable and window:
            cover = 'expired' if now_ms >= window['expires_at'] else 'before_due' if now_ms < window['due_at'] else 'within_window'
        age = None if as_of is None else (now_ms - as_of) // 1000
        return {
            'signed': False, 'issuer': self.issuer, 'holder': holder, 'slice': sl, 'backing_type': backing['type'],
            'as_of': attestation['as_of'] if as_of is not None else None, 'age_seconds': age,
            'stale': age is not None and age > NOTE_RECEIPT_STALE_MS // 1000, 'journal_seq': journal_seq,
            'tracker_state': tracker_state if _match(r'(?:ergo-box|tracker-digest):[0-9a-f]{2,80}', tracker_state) else None,
            'movable_units': movable, 'covered_units': covered, 'guarantee_state': known_state,
            'cover_by_signed_dates': cover, 'contradictions': contradictions,
            **({'collateral_observation': observed} if backing['type'] == 'portable_guarantee_v3' else {}),
        }

    def run(self, receipt, now_ms):
        """Every check; returns (server_claims or None, the limitations particular to this receipt)."""
        if not isinstance(receipt, dict):
            self.check('receipt', False, 'a receipt is a JSON object')
            return None, []
        if not self.check('receipt.protocol', receipt.get('protocol') == NOTE_RECEIPT_PROTOCOL, f'protocol {NOTE_RECEIPT_PROTOCOL}'):
            return None, []
        network = receipt.get('network')
        if not self.check('receipt.network', isinstance(network, str) and network in self.vc.NETWORKS, 'a Valun network this client knows'):
            return None, []
        self.network = network
        issuer, holder = self.person(receipt, 'issuer'), self.person(receipt, 'holder')
        sl = receipt.get('slice') if isinstance(receipt.get('slice'), dict) else {}
        amount, unit = _positive(sl.get('amount')), self.vc.NETWORKS[network]['unit']
        # The note of a deal (origin_deal_id vd_..., no call), or (M-124) the note a backer issued when it honored a
        # guarantee call (origin_deal_id null, origin_call_id vgc_...).
        called = sl.get('origin_deal_id') is None and sl.get('origin_call_id') is not None
        origin_ok = ((_match(r'vd_[0-9a-f]{16}', sl.get('origin_deal_id')) and sl.get('origin_call_id') is None)
                     or (sl.get('origin_deal_id') is None and _match(r'vgc_[0-9a-f]{16}', sl.get('origin_call_id'))))
        ok = self.check('receipt.slice', amount is not None and origin_ok
                        and _match(r'(?:vd|vgc)_[0-9a-f]{16}|(?:seq|tin)_[0-9]{1,16}', sl.get('lot_id')) and sl.get('unit') == unit,
                        f'a {"call" if called else "deal"} id, a lot id and a positive whole amount of {unit}')
        if not (issuer and holder and ok):
            return None, []
        if not self.check('receipt.issuer_is_not_holder', issuer['id'] != holder['id'] and issuer['pubkey'] != holder['pubkey'],
                          'nobody holds its own note'):
            return None, []
        self.issuer, self.holder, self.is_honor, self.later_creditor = issuer, holder, called, False
        self.slice = ({'lot_id': sl['lot_id'], 'origin_deal_id': None, 'origin_call_id': sl['origin_call_id'], 'amount': amount,
                       'unit': unit} if called else
                      {'lot_id': sl['lot_id'], 'origin_deal_id': sl['origin_deal_id'], 'amount': amount, 'unit': unit})
        origin, backing, attestation = receipt.get('origin'), receipt.get('backing'), receipt.get('server_attestation')
        chain = receipt.get('transfer_chain', [])
        if not self.check('receipt.shape', isinstance(origin, dict) and isinstance(backing, dict) and isinstance(attestation, dict)
                          and isinstance(chain, list), 'origin, backing and server_attestation objects, transfer_chain a list'):
            return None, []
        kind = backing.get('type')
        if not self.check('backing.type', isinstance(kind, str) and kind in NOTE_RECEIPT_BACKING, 'a known backing type'):
            return None, []
        if not self.check('transfer_chain.length', len(chain) <= NOTE_RECEIPT_MAX_TRANSFERS, f'at most {NOTE_RECEIPT_MAX_TRANSFERS} transfers'):
            return None, []
        if called:
            # M-124: an honor note has no deal agreement; its call's honor record stands in its place.
            if origin.get('agreement') is not None:
                self.check('origin.agreement', False, 'an honor receipt has no deal agreement (origin.agreement must be null)')
            agreement = self.honor(origin.get('honor'))
        else:
            agreement = self.agreement(origin.get('agreement'))
        self.issuance(origin.get('issuance'), agreement)
        window = self.guarantee(backing, agreement) if kind in PORTABLE_BACKING else None
        for n, t in enumerate(chain):
            self.transfer(n, t, agreement)
        claims = self.server_claims(attestation, backing, window, agreement, now_ms)
        limits = []
        if claims['cover_by_signed_dates'] == 'expired':
            limits.append("By your clock the guarantee's signed expires_at has passed: it takes no new call.")
        if claims['cover_by_signed_dates'] == 'before_due':
            limits.append('The guarantee can be called only from its signed due_at.')
        if kind in PORTABLE_BACKING:
            limits.append("covered_units is the server's FIFO allocation, not signed by the backer; calls, releases and "
                          "other holders' cover are not shown.")
            if self.later_creditor:
                limits.append("The guarantee names a later holder as creditor (not the origin deal's payee): that it held "
                              "unpaid units of this deal's note when the guarantee took effect is the server's lot-ledger "
                              "record, not proven by a signature in this receipt.")
        if self.surety and self.surety['backing_level'] == 'shared_reserve':
            limits.append(f"The signatures cover a shared reserve reference (box {self.surety['collateral_ref']['box_id']}), "
                          'which is not locked for this guarantee: every note of the backer\'s key can draw on it, and its owner '
                          'can start a refund. Nothing offline shows that the box exists, is a reserve, is unspent, confirmed, free '
                          'of a refund or collectible: on a trusted Ergo testnet node check its contract (contract_hash), that '
                          "its owner (R4) is the backer's key and that it is unspent, and read the tracker and the lots, before "
                          "relying on it. collateral_observation is the server's unsigned read.")
        if self.surety and self.surety['backing_level'] == 'promise_only':
            limits.append('Backing level promise_only: the signed terms name no collateral.')
        if self.surety:
            limits.append('The surety fee is a signed term: nothing here shows it was paid.')
        if kind == 'creditor_bound_not_portable':
            limits.append('Its backing stays with one creditor: it does not follow a transfer to you.')
        if kind in ('ergo_reserve', 'sats_htlc_lock'):
            limits.append('Reserve evidence has no verifier yet: it is unverified. Do not treat the note as funded.')
        if called:
            if origin.get('honor') is None:
                limits.append(NOTE_RECEIPT_NO_HONOR)
            if agreement and holder['id'] != agreement['payee']['id'] and not chain:
                limits.append("No signature in this receipt shows how the units reached this holder (it is not the call's caller).")
        else:
            if origin.get('agreement') is None:
                limits.append(NOTE_RECEIPT_NO_AGREEMENT)
            if agreement and holder['id'] != agreement['payee']['id'] and not chain:
                limits.append("No signature in this receipt shows how the units reached this holder (it is not the deal's payee).")
        if chain:
            limits.append('Transfer signatures prove those signatures, not that the tracker applied the transfers, nor that '
                          + ("they carried this call's units" if called else "they carried this deal's units")
                          + " (FIFO provenance is the server's record).")
        if attestation.get('signed') is not None and attestation.get('signed') is not False:
            limits.append("This version verifies no server signature: the server's statement counts as unsigned.")
        if claims['stale']:
            limits.append(f"The server's statement is {claims['age_seconds'] // 60} minutes old.")
        if claims['age_seconds'] is not None and claims['age_seconds'] < -(NOTE_RECEIPT_STALE_MS // 1000):
            limits.append("The server's statement is dated after your clock: one of the two clocks is wrong.")
        return claims, limits


# The clock a note receipt's signed dates are judged at: whole epoch milliseconds that a JavaScript Date can hold (its
# time value range, 8.64e15 ms either side of 1970, inside the safe integers, so every comparison and age is the same
# number in both clients). Anything else (a bool, text, NaN, an infinity, a fraction, a list or an object) is no clock:
# NaN compares false with every date, which would make an unusable clock read as within the guarantee's window.
NOTE_RECEIPT_CLOCK_LIMIT_MS = 8_640_000_000_000_000
INVALID_CLOCK = 'invalid_clock'
INVALID_CLOCK_DETAIL = ('invalid_clock: the clock must be whole epoch milliseconds that a JavaScript Date can hold (a '
                        'safe integer, at most 8.64e15 from 1970); nothing else was checked')


def note_receipt_clock(now_ms):
    """now_ms as the int epoch milliseconds verify_note_receipt judges dates at (None: this computer's clock), or None
    when it is no clock (see NOTE_RECEIPT_CLOCK_LIMIT_MS). An integral float is the int JSON.parse would read."""
    if now_ms is None:
        return int(time.time() * 1000)
    n = _safe_int(now_ms)
    return n if n is not None and -NOTE_RECEIPT_CLOCK_LIMIT_MS <= n <= NOTE_RECEIPT_CLOCK_LIMIT_MS else None


def verify_note_receipt(receipt, now_ms=None):
    """Check a valun-note-receipt/1 offline. Returns
      {'valid', 'status', 'instrument_verified', 'signature_checks', 'errors', 'server_claims', 'reserve_proof',
       'live_collateral_proven_offline', 'limitations'}
    status: 'verified' (every piece of evidence it claims is there and checks), 'incomplete' (some is not there: an absent
    proof is unavailable, never valid) or 'invalid' (something is malformed, mismatched or does not verify). valid is
    status == 'verified'. instrument_verified (M-115): the signatures of the note itself verified, nothing failed, and
    nothing is missing but the origin agreement (its two parties may keep their deal private) or, for the note a backer
    issued honoring a guarantee call (M-124: slice.origin_call_id), the call's honor record (origin.honor, its parties'
    to show): the issuer's note and, for portable cover, the guarantee's hash and both signatures. A disclosed honor
    record is checked like an agreement: the guarantee's hash and offer and acceptance, the caller's call and the backer's
    honor, each over the message rebuilt here. signature_checks: [{check, ok (True, False, or None:
    unavailable), detail}]. server_claims: what only the server says (None when the receipt cannot be read).
    reserve_proof: 'unavailable' (none in the receipt) or 'unverified' (reserve or HTLC evidence, or a signed shared
    reserve reference: no offline verifier). live_collateral_proven_offline is always False: signatures never show a
    box's state. now_ms: the time the signed dates are judged at (default: this computer's clock), whole epoch
    milliseconds (note_receipt_clock); any other value is refused before anything is read: status 'invalid', the one
    failed check 'clock' and reason 'invalid_clock' (the only result that carries a reason). It reads no network and
    does not raise for a malformed receipt or clock."""
    from . import basis as vb
    from . import client as vc
    now = note_receipt_clock(now_ms)
    report, claims, limits = _Receipt(vb, vc), None, []
    if now is None:
        report.check('clock', False, INVALID_CLOCK_DETAIL)
    else:
        try:
            claims, limits = report.run(receipt, now)
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
            report.check('receipt', False, 'it cannot be read')
    status = 'invalid' if report.errors else 'incomplete' if report.missing else 'verified'
    backing = receipt.get('backing') if isinstance(receipt, dict) and isinstance(receipt.get('backing'), dict) else {}
    terms = backing.get('terms') if isinstance(backing.get('terms'), dict) else {}
    referenced = (backing.get('type') in ('ergo_reserve', 'sats_htlc_lock')
                  or (backing.get('type') == 'portable_guarantee_v3' and terms.get('backing_level') == 'shared_reserve'))
    passed = {c['check'] for c in report.checks if c['ok'] is True}
    portable = isinstance(backing.get('type'), str) and backing['type'] in PORTABLE_BACKING
    instrument = (not report.errors and all(m.startswith('origin.agreement') or m.startswith('origin.honor') for m in report.missing)
                  and 'origin.issuance.signature' in passed
                  and (not portable or all(f'backing.{k}' in passed for k in ('terms_hash', 'offer_signature', 'accept_signature'))))
    return {
        'valid': status == 'verified',
        'status': status,
        'instrument_verified': instrument,
        'signature_checks': report.checks,
        'errors': report.errors,
        'server_claims': claims,
        'reserve_proof': 'unverified' if referenced else 'unavailable',
        'live_collateral_proven_offline': False,
        'limitations': [*limits, *NOTE_RECEIPT_LIMITS],
        **({'reason': INVALID_CLOCK} if now is None else {}),
    }

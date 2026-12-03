"""valun-private/1: end-to-end encrypted deal fields between the two parties of a valun-deal/1 deal.

Every Valun participant already holds a secp256k1 key pair (basis.py), registered under its participant id. Two
parties derive a shared key from their own keys alone (static ECDH), so the description and the deliverable of their
terms, and the text of a delivery, can travel through the coordinating server as ciphertext: the server stores, hashes
and relays envelopes it cannot read. Nothing else changes. terms_hash and the signatures over it, deliverable_sha256
(the hash of the envelope string exactly as delivered), mandates, guarantees and clearing all work on the envelope
strings as they are, so both parties sign a commitment to the exact authenticated ciphertext.

Envelope (ASCII; a JSON string with nothing to escape):
    valun-private/1:<network>:<sender_pubkey>:<recipient_pubkey>:<field_kind>:<nonce>:<ciphertext>:<tag>
  network            the Valun network (valun-testnet-1); bound into the tag, so it opens on no other network
  sender_pubkey      66 lowercase hex: the compressed key of the party that encrypted
  recipient_pubkey   66 lowercase hex: the other party's
  field_kind         description | deliverable_spec | deliverable (the terms' service.description and
                     service.deliverable, and a delivery's content); bound into the tag, so it opens as no other field
  nonce              48 lowercase hex: 24 fresh random bytes per envelope
  ciphertext         base64url without padding, canonical (exactly the encoding of its bytes)
  tag                64 lowercase hex: HMAC-SHA256

Construction (secp256k1 from basis.py, SHA-256 and HMAC from the standard library; nothing else):
    Z         = compress(secret * peer_pubkey)                                       static ECDH, 33 bytes
    lo, hi    = sorted([sender_pubkey_hex, recipient_pubkey_hex])                    both sides derive the same keys
    prk       = HMAC-SHA256(key=nonce, msg=Z || 0x00 || lo || 0x00 || hi)            HKDF-Extract (RFC 5869), salt=nonce
    enc_key   = HMAC-SHA256(prk, "valun-private/1/enc" || 0x01)                      HKDF-Expand, L = 32
    mac_key   = HMAC-SHA256(prk, "valun-private/1/mac" || 0x01)
    block_i   = HMAC-SHA256(enc_key, nonce || uint32_be(i)), i = 0, 1, ...           keystream: a PRF in counter mode
    ciphertext = UTF-8(plaintext) XOR keystream                                      at most 64 KiB
    aad       = "valun-private/1\\n" network "\\n" sender "\\n" recipient "\\n" field_kind "\\n" nonce_hex   (UTF-8)
    tag       = HMAC-SHA256(mac_key, aad || uint32_be(len(ciphertext)) || ciphertext)  encrypt-then-MAC

decrypt() checks, in this order, and refuses with PrivateEnvelopeError (its .code) at the first that fails: its own
arguments (bad_arguments, bad_key, no_key); the string's form (bad_envelope); the network and the field kind the caller
expects (wrong_network, wrong_field_kind); that the header names the caller's own key (not_a_party), the peer the
caller expects (wrong_peer) and, when the caller names it, the sender (wrong_sender); then the tag, compared in constant
time BEFORE a single byte is decrypted (bad_tag); then strict UTF-8 (bad_plaintext).

What it protects and what it does not (spec/PROTOCOL.md section 21):
- the server, or anyone who reads its storage, sees the header and the ciphertext's length, never the text; who deals
  with whom it knows anyway;
- integrity: a change to any part of the header or the ciphertext fails the tag; inside signed terms or a signed
  delivery the envelope string is also covered by the parties' Schnorr signatures (terms_hash, deliverable_sha256);
- membership, not direction: static-static ECDH gives both parties the same encryption and MAC keys, so a valid tag
  shows that one of the pair {sender, recipient} made the envelope (confidentiality and integrity against any third
  party, the coordinating server included), never which of the two. Either party can write the other's key as
  sender_pubkey, so the header's sender (and decrypt's expected_sender) is a routing assertion, not proof of origin:
  directional non-repudiation between the two comes only from the outer signed message that carries the envelope
  (the payer's and payee's signatures over terms_hash, the payee's signed delivery over deliverable_sha256);
- static-static ECDH has no forward secrecy: whoever later learns either party's secret key opens every envelope
  between the two that it holds, and a party that re-keys can no longer open envelopes sent to its old key;
- the peer key comes from terms both parties signed, or from the participant directory: a server that hands out a
  false key at first contact is caught when the counterparty checks the terms it is offered (wrong_key), but whatever
  was encrypted to the false key is readable to whoever holds it; and
- the key that signs Basis notes also derives these keys (no new key to keep or register). Points are fully validated
  (on the curve, never infinity; secp256k1 has prime order), and the ECDH output only ever enters HMAC under the
  valun-private/1 labels.
Not constant-time (big-integer arithmetic, as basis.py): a local key only, never a service. The JavaScript client's
twin is js/src/private_envelope.js; spec/vectors/private-envelope.json pins the two byte for byte.
"""
import base64
import binascii
import copy
import hashlib
import hmac
import re
import secrets

from . import basis as vb

PROTOCOL = 'valun-private/1'
PREFIX = PROTOCOL + ':'
# The fields an envelope can carry: service.description, service.deliverable (the agreed spec) and a delivery's content.
FIELD_KINDS = ('description', 'deliverable_spec', 'deliverable')
NONCE_BYTES = 24
TAG_BYTES = 32
MAX_PLAINTEXT_BYTES = 65536
ENC_INFO = b'valun-private/1/enc\x01'
MAC_INFO = b'valun-private/1/mac\x01'
NETWORK_MAX_CHARS = 64
# Every code a refusal of this module carries (the JavaScript client throws the same ones, for the same inputs).
CODES = ('bad_arguments', 'bad_key', 'no_key', 'bad_plaintext', 'too_large', 'bad_envelope', 'wrong_network',
         'wrong_field_kind', 'not_a_party', 'wrong_peer', 'wrong_sender', 'bad_tag')

_NETWORK = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
_PUBKEY = re.compile(r'0[23][0-9a-f]{64}')
_PUBKEY_ANY_CASE = re.compile(r'0[23][0-9a-fA-F]{64}')
_SECRET_HEX = re.compile(r'[0-9a-fA-F]{64}')
_NONCE = re.compile(r'[0-9a-f]{48}')
_TAG = re.compile(r'[0-9a-f]{64}')
_B64URL = re.compile(r'[A-Za-z0-9_-]*')


class PrivateEnvelopeError(ValueError):
    """A refusal of valun-private/1, with a stable code (CODES). Never carries a key or any plaintext."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def is_private_envelope(value):
    """Is `value` a valun-private/1 envelope: a string that starts with 'valun-private/1:'? Says nothing of its form
    (parse() checks that)."""
    return isinstance(value, str) and value.startswith(PREFIX)


def _b64_chars(n):
    return (4 * n + 2) // 3


def _safe_integer(value):
    # JSON 1 and 1.0 are the same JavaScript number; booleans are not byte/character counts.
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and -9007199254740991 <= value <= 9007199254740991 and value == int(value))


def envelope_chars(plaintext_bytes, network, field_kind):
    """The length of the envelope of `plaintext_bytes` bytes of UTF-8 for this network and field kind, in characters
    (an envelope is ASCII: as many bytes). Counts must be safe integers; names are validated as for encrypt()."""
    network, field_kind = _network(network), _field_kind(field_kind)
    if not _safe_integer(plaintext_bytes) or plaintext_bytes < 0:
        raise PrivateEnvelopeError('bad_arguments', 'plaintext_bytes must be a nonnegative safe integer')
    length = (len(PREFIX) + len(network) + 1 + 66 + 1 + 66 + 1 + len(field_kind) + 1 + 2 * NONCE_BYTES + 1
              + _b64_chars(int(plaintext_bytes)) + 1 + 2 * TAG_BYTES)
    if length > 9007199254740991:
        raise PrivateEnvelopeError('bad_arguments', 'the envelope length exceeds the safe integer range')
    return length


def max_plaintext_bytes(max_chars, network, field_kind):
    """The most UTF-8 bytes of text whose envelope is at most max_chars characters long (a server's limit on the field it
    travels in), at most MAX_PLAINTEXT_BYTES; -1 when not even an empty text fits. max_chars must be a safe integer."""
    empty = envelope_chars(0, network, field_kind)
    if not _safe_integer(max_chars):
        raise PrivateEnvelopeError('bad_arguments', 'max_chars must be a safe integer')
    room = int(max_chars) - empty
    return -1 if room < 0 else min(MAX_PLAINTEXT_BYTES, room * 3 // 4)


# ---- arguments ----
def _network(network):
    if not (isinstance(network, str) and _NETWORK.fullmatch(network)):
        raise PrivateEnvelopeError('bad_arguments', 'network must be a Valun network name, such as valun-testnet-1')
    return network


def _field_kind(field_kind):
    if not (isinstance(field_kind, str) and field_kind in FIELD_KINDS):
        raise PrivateEnvelopeError('bad_arguments', 'field_kind must be description, deliverable_spec or deliverable')
    return field_kind


MAX_ENVELOPE_CHARS = envelope_chars(MAX_PLAINTEXT_BYTES, 'n' * NETWORK_MAX_CHARS, 'deliverable_spec')


def _secret_bytes(secret):
    if secret is None:
        raise PrivateEnvelopeError('no_key', 'there is no secret key to open private fields with')
    if isinstance(secret, (bytes, bytearray)) and len(secret) == 32:
        return bytes(secret)
    if isinstance(secret, str) and _SECRET_HEX.fullmatch(secret):
        return bytes.fromhex(secret)
    raise PrivateEnvelopeError('bad_key', 'the secret key must be 32 bytes (64 hex characters)')


def _own_key(secret):
    try:
        return vb.public_key(secret).hex()
    except vb.SignatureError:
        raise PrivateEnvelopeError('bad_key', 'the secret key is out of range (it must be 1 to n-1)') from None


def _key_hex(value, what):
    """A compressed public key (66 hex, either case, or 33 bytes) checked to be a point on secp256k1, as lowercase hex."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).hex()
    if not (isinstance(value, str) and _PUBKEY_ANY_CASE.fullmatch(value)):
        raise PrivateEnvelopeError('bad_key', f'{what} must be a compressed secp256k1 public key (66 hex characters)')
    value = value.lower()
    try:
        vb.decompress(bytes.fromhex(value))
    except vb.SignatureError:
        raise PrivateEnvelopeError('bad_key', f'{what} is not a point on secp256k1') from None
    return value


def _plaintext_bytes(plaintext):
    if not isinstance(plaintext, str):
        raise PrivateEnvelopeError('bad_plaintext', 'the plaintext must be text (a string)')
    try:
        data = plaintext.encode('utf-8')
    except UnicodeEncodeError:
        raise PrivateEnvelopeError('bad_plaintext', 'the plaintext is not valid Unicode text (it holds a lone surrogate)') from None
    if len(data) > MAX_PLAINTEXT_BYTES:
        raise PrivateEnvelopeError('too_large', f'the plaintext is {len(data)} UTF-8 bytes; valun-private/1 holds at most '
                                                f'{MAX_PLAINTEXT_BYTES}')
    return data


def utf8_length(plaintext):
    """The UTF-8 length of a text as encrypt() would encrypt it; bad_plaintext for anything that is not valid text (a
    non-string, a lone surrogate). Never too_large: callers compare it with their own limit (max_plaintext_bytes)."""
    if not isinstance(plaintext, str):
        raise PrivateEnvelopeError('bad_plaintext', 'the plaintext must be text (a string)')
    try:
        return len(plaintext.encode('utf-8'))
    except UnicodeEncodeError:
        raise PrivateEnvelopeError('bad_plaintext', 'the plaintext is not valid Unicode text (it holds a lone surrogate)') from None


# ---- the construction ----
def shared_point(secret, peer_pubkey):
    """Z: the 33-byte compressed ECDH point of a secret key (32 bytes or 64 hex) and a peer's public key."""
    sk, peer = _secret_bytes(secret), _key_hex(peer_pubkey, 'the peer key')
    try:
        return vb.ecdh(sk, bytes.fromhex(peer))
    except vb.SignatureError:
        raise PrivateEnvelopeError('bad_key', 'the secret key is out of range (it must be 1 to n-1)') from None


def derive_keys(shared, pubkey_a, pubkey_b, nonce):
    """(prk, enc_key, mac_key) of the shared point Z, the two parties' keys (lowercase hex, either order) and the 24-byte
    nonce: HKDF-SHA256 (RFC 5869), salt = nonce, input Z || 0x00 || lo || 0x00 || hi (the keys sorted as hex), expanded
    once under each label."""
    lo, hi = sorted((pubkey_a, pubkey_b))
    prk = hmac.new(bytes(nonce), bytes(shared) + b'\x00' + lo.encode('ascii') + b'\x00' + hi.encode('ascii'),
                   hashlib.sha256).digest()
    return prk, hmac.new(prk, ENC_INFO, hashlib.sha256).digest(), hmac.new(prk, MAC_INFO, hashlib.sha256).digest()


def associated_data(network, sender, recipient, field_kind, nonce_hex):
    """The header as the tag authenticates it: the protocol, network, sender, recipient, field kind and nonce, one per
    line (none of them can hold a newline)."""
    return '\n'.join((PROTOCOL, network, sender, recipient, field_kind, nonce_hex)).encode('utf-8')


def keystream(enc_key, nonce, n):
    """The first n bytes of HMAC-SHA256(enc_key, nonce || uint32_be(i)), i = 0, 1, ..."""
    base, blocks = hmac.new(enc_key, digestmod=hashlib.sha256), []
    for i in range((n + 31) // 32):
        h = base.copy()
        h.update(bytes(nonce) + i.to_bytes(4, 'big'))
        blocks.append(h.digest())
    return b''.join(blocks)[:n]


def compute_tag(mac_key, aad, ciphertext):
    """HMAC-SHA256(mac_key, aad || uint32_be(len(ciphertext)) || ciphertext)."""
    return hmac.new(mac_key, aad + len(ciphertext).to_bytes(4, 'big') + ciphertext, hashlib.sha256).digest()


def _xor(data, stream):
    return (int.from_bytes(data, 'big') ^ int.from_bytes(stream, 'big')).to_bytes(len(data), 'big')


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _from_b64url(text):
    if not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise PrivateEnvelopeError('bad_envelope', 'the ciphertext is not base64url')
    try:
        data = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise PrivateEnvelopeError('bad_envelope', 'the ciphertext is not base64url') from None
    if _b64url(data) != text:
        raise PrivateEnvelopeError('bad_envelope', 'the ciphertext is not canonical base64url')
    return data


def parse(envelope):
    """The parts of an envelope: {network, sender, recipient, field_kind, nonce (hex), ciphertext (bytes), tag (hex)}.
    Strict: eight parts separated by ':', each in its one canonical form (lowercase hex, canonical unpadded base64url),
    two different keys, a field kind of FIELD_KINDS, at most MAX_PLAINTEXT_BYTES of ciphertext; bad_envelope otherwise.
    Checks neither the keys' points nor the tag (decrypt does)."""
    if not is_private_envelope(envelope):
        raise PrivateEnvelopeError('bad_envelope', 'not a valun-private/1 envelope')
    # Counted in UTF-16 code units, as the JavaScript client's envelope.length (Wave 33 parity sweep): both give the same
    # message for an envelope with characters above U+FFFF.
    if len(envelope.encode('utf-16-le', 'surrogatepass')) // 2 > MAX_ENVELOPE_CHARS:
        raise PrivateEnvelopeError('bad_envelope', 'the envelope is longer than any valun-private/1 envelope')
    parts = envelope.split(':')
    if len(parts) != 8:
        raise PrivateEnvelopeError('bad_envelope', 'a valun-private/1 envelope has 8 parts separated by ":"')
    _, network, sender, recipient, field_kind, nonce, ciphertext, tag = parts
    if not _NETWORK.fullmatch(network):
        raise PrivateEnvelopeError('bad_envelope', 'the envelope names no valid network')
    if not (_PUBKEY.fullmatch(sender) and _PUBKEY.fullmatch(recipient)):
        raise PrivateEnvelopeError('bad_envelope', 'the envelope keys are not 66 lowercase hex')
    if sender == recipient:
        raise PrivateEnvelopeError('bad_envelope', 'the envelope names the same key as sender and recipient')
    if field_kind not in FIELD_KINDS:
        raise PrivateEnvelopeError('bad_envelope', 'the envelope names no valid field kind')
    if not _NONCE.fullmatch(nonce):
        raise PrivateEnvelopeError('bad_envelope', 'the envelope nonce is not 48 lowercase hex')
    if not _TAG.fullmatch(tag):
        raise PrivateEnvelopeError('bad_envelope', 'the envelope tag is not 64 lowercase hex')
    data = _from_b64url(ciphertext)
    if len(data) > MAX_PLAINTEXT_BYTES:
        raise PrivateEnvelopeError('bad_envelope', 'the envelope ciphertext is longer than valun-private/1 allows')
    return {'network': network, 'sender': sender, 'recipient': recipient, 'field_kind': field_kind, 'nonce': nonce,
            'ciphertext': data, 'tag': tag}


def encrypt(plaintext, secret, recipient_pubkey, network, field_kind, nonce=None):
    """The valun-private/1 envelope of `plaintext` (text, at most MAX_PLAINTEXT_BYTES of UTF-8) from the key of `secret`
    (32 bytes or 64 hex) to recipient_pubkey, for field_kind on network. nonce: 24 bytes for test vectors only; by
    default 24 fresh bytes of the operating system's CSPRNG (secrets.token_bytes). Refuses with PrivateEnvelopeError:
    bad_arguments, bad_plaintext, too_large, no_key, bad_key (also for a recipient that is the sender's own key)."""
    network, field_kind = _network(network), _field_kind(field_kind)
    data = _plaintext_bytes(plaintext)
    sk = _secret_bytes(secret)
    sender = _own_key(sk)
    recipient = _key_hex(recipient_pubkey, 'the recipient key')
    if recipient == sender:
        raise PrivateEnvelopeError('bad_key', "the recipient key is the sender's own: an envelope is between two parties")
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_BYTES)
    elif not (isinstance(nonce, (bytes, bytearray)) and len(nonce) == NONCE_BYTES):
        raise PrivateEnvelopeError('bad_arguments', f'the nonce must be {NONCE_BYTES} bytes')
    nonce = bytes(nonce)
    _prk, enc_key, mac_key = derive_keys(vb.ecdh(sk, bytes.fromhex(recipient)), sender, recipient, nonce)
    ciphertext = _xor(data, keystream(enc_key, nonce, len(data)))
    tag = compute_tag(mac_key, associated_data(network, sender, recipient, field_kind, nonce.hex()), ciphertext)
    return ':'.join((PROTOCOL, network, sender, recipient, field_kind, nonce.hex(), _b64url(ciphertext), tag.hex()))


def decrypt(envelope, secret, network, field_kind, peer_pubkey, expected_sender=None):
    """The text of a valun-private/1 envelope, opened with the key of `secret`. The caller says what it expects: the
    network, the field kind, the other party's key (peer_pubkey) and, optionally, which of the two the header names as
    sender (expected_sender: a key, the caller's or the peer's). The header must name exactly these; the tag is then
    checked in constant time (hmac.compare_digest) before anything is decrypted. Refuses with PrivateEnvelopeError (the
    codes of the module docstring, in its order).

    What a successful decrypt proves: the envelope was made by one of the two parties, {sender, recipient}, and nobody
    else changed it (confidentiality and integrity against any third party, the server included). It does not prove
    which of the two made it: static-static ECDH gives both the same MAC key, so either can write either key as the
    header's sender, and expected_sender checks that header assertion only (the caller itself could have written it).
    Directional non-repudiation between the two endpoints comes from the outer signed message that carries the
    envelope (terms both signed; the payee's signed delivery statement over deliverable_sha256), never from this
    symmetric HMAC tag alone."""
    network, field_kind = _network(network), _field_kind(field_kind)
    sk = _secret_bytes(secret)
    me = _own_key(sk)
    peer = _key_hex(peer_pubkey, 'the peer key')
    if peer == me:
        raise PrivateEnvelopeError('bad_key', "the peer key is this party's own: an envelope is between two parties")
    sender = None if expected_sender is None else _key_hex(expected_sender, 'the expected sender key')
    if sender is not None and sender not in (me, peer):
        raise PrivateEnvelopeError('bad_arguments', 'the expected sender must be this party or the peer')
    p = parse(envelope)
    if p['network'] != network:
        raise PrivateEnvelopeError('wrong_network', f"the envelope is for the network {p['network']}, not {network}")
    if p['field_kind'] != field_kind:
        raise PrivateEnvelopeError('wrong_field_kind', f"the envelope holds a {p['field_kind']}, not a {field_kind}")
    if me not in (p['sender'], p['recipient']):
        raise PrivateEnvelopeError('not_a_party', "the envelope is not between this party's key and another")
    if (p['recipient'] if p['sender'] == me else p['sender']) != peer:
        raise PrivateEnvelopeError('wrong_peer', 'the envelope is not between this party and the expected peer')
    if sender is not None and p['sender'] != sender:
        raise PrivateEnvelopeError('wrong_sender', 'the envelope was not sent by the expected party')
    nonce = bytes.fromhex(p['nonce'])
    _prk, enc_key, mac_key = derive_keys(vb.ecdh(sk, bytes.fromhex(peer)), me, peer, nonce)
    want = compute_tag(mac_key, associated_data(p['network'], p['sender'], p['recipient'], p['field_kind'], p['nonce']),
                       p['ciphertext'])
    if not hmac.compare_digest(want, bytes.fromhex(p['tag'])):
        raise PrivateEnvelopeError('bad_tag', 'the envelope does not authenticate: it was changed, or not made by these '
                                              'two parties')
    data = _xor(p['ciphertext'], keystream(enc_key, nonce, len(p['ciphertext'])))
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise PrivateEnvelopeError('bad_plaintext', 'the envelope authenticates but its text is not UTF-8') from None


# ---- deals ----
# Where each field kind travels in a deal view (GET /deals/{id}): the current terms' service, and the delivery.
DEAL_FIELDS = (('description', ('service', 'description')), ('deliverable_spec', ('service', 'deliverable')),
               ('deliverable', ('delivery', 'content')))


def _deal_parts(deal):
    cur = deal.get('current') if isinstance(deal, dict) else None
    terms = cur.get('terms') if isinstance(cur, dict) else None
    terms = terms if isinstance(terms, dict) else {}
    service = terms.get('service') if isinstance(terms.get('service'), dict) else {}
    delivery = deal.get('delivery') if isinstance(deal, dict) and isinstance(deal.get('delivery'), dict) else {}
    return terms, {'service': service, 'delivery': delivery}


def private_texts(deal):
    """{field kind: envelope} for each field of a deal view that is a valun-private/1 envelope ({} when none is)."""
    _terms, where = _deal_parts(deal)
    return {kind: where[part][key] for kind, (part, key) in DEAL_FIELDS if is_private_envelope(where[part].get(key))}


def terms_are_private(terms):
    """Do valun-deal/1 terms carry a private service text (description or deliverable)?"""
    service = terms.get('service') if isinstance(terms, dict) else None
    return isinstance(service, dict) and any(is_private_envelope(service.get(k)) for k in ('description', 'deliverable'))


def decrypt_deal_fields(deal, secret, my_pubkey, network):
    """The private fields of a deal view, opened with this party's key: None when the view holds no valun-private/1
    envelope, else {'encrypted': True, 'decrypted': (every private field opened), 'protocol': 'valun-private/1', and
    for each private field its text (None where it could not be opened): 'description', 'deliverable_spec' (the agreed
    deliverable), 'deliverable' (the delivery)}, with 'errors' {field: {code, message}} for those not opened.

    The parties are the ones the current terms name (payer and payee pubkey, which both signed): this party's key
    (my_pubkey, the key of `secret`) must be one of them and the envelope must be between the two; a delivery's header
    must name the payee as its sender. That is a check of the header, not proof that the payee wrote the text: the
    tag authenticates membership in the {payer, payee} pair (nobody else, the server included, can make or change
    the envelope), but both parties hold the same MAC key, so the payer could write an envelope naming the payee as
    sender. That the payee delivered this envelope is shown by the payee's signed delivery statement over
    deliverable_sha256 (the hash of the envelope exactly as delivered), which this function does not verify. The
    terms and the delivery are never changed: their hashes and signatures still cover the envelopes exactly as they
    are. A view that is not shaped as a deal is read as having no private fields."""
    found = private_texts(deal)
    if not found:
        return None
    terms, _where = _deal_parts(deal)
    keys = {r: terms[r].get('pubkey') if isinstance(terms.get(r), dict) else None for r in ('payer', 'payee')}
    out, errors = {'encrypted': True, 'decrypted': False, 'protocol': PROTOCOL}, {}
    for kind, envelope in found.items():
        try:
            if not (isinstance(my_pubkey, str) and my_pubkey and my_pubkey in keys.values()):
                raise PrivateEnvelopeError('not_a_party', "this agent's key is not a party key of these terms")
            peer = keys['payee'] if my_pubkey == keys['payer'] else keys['payer']
            # The header of a delivery must name the payee. A header check only: either party can name either key as
            # sender (static-static ECDH), so the payee's signed delivery, not this, proves who delivered it.
            out[kind] = decrypt(envelope, secret, network, kind, peer,
                                expected_sender=keys['payee'] if kind == 'deliverable' else None)
        except PrivateEnvelopeError as e:
            out[kind] = None
            errors[kind] = {'code': e.code, 'message': str(e)}
    out['decrypted'] = not errors
    if errors:
        out['errors'] = errors
    return out


def plaintext_view(deal, fields):
    """A copy of a deal view with each private field that decrypt_deal_fields opened replaced by its text, to measure
    and to show; never to hash, verify or sign (the envelopes are what was signed). The view itself when nothing was
    opened."""
    opened = {k: v for k, v in (fields if isinstance(fields, dict) else {}).items()
              if k in dict(DEAL_FIELDS) and isinstance(v, str)}
    if not opened:
        return deal
    view = copy.deepcopy(deal)
    _terms, where = _deal_parts(view)
    for kind, (part, key) in DEAL_FIELDS:
        if kind in opened and is_private_envelope(where[part].get(key)):
            where[part][key] = opened[kind]
    return view

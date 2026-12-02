"""The skill.md this client release pins, and its check (`valun verify-skill`, `valun doctor --verify-skill`).

An agent learns Valun from the server's skill.md (GET <server>/skill.md). A server, or anything between it and the
agent, that serves other words can tell the agent to run other commands, so each client release pins the SHA-256 of
the skill.md it was published with: valun-app's public/skill-testnet.md, which valun.tech serves as /skill.md byte for
byte. valun-app's scripts/ops/sync-open.py rewrites the two constants below (here and in js/src/skill_pin.js) whenever
it syncs that file; keep each on one line, as written. Pure: hashing and comparing only (the CLI fetches).

The server also publishes GET /.well-known/valun-release.json: {network, client_pin, client_version, skill_sha256,
llms_sha256, build_sha} (and on staging staging_skill_sha256, the digest of its origin-rewritten copy, beside
testnet_skill_sha256): judge_skill reads it to say why a digest differs (another release, or staging's copy), never to
accept one that differs from the pin. The release.json comes from the same server as the skill.md, so it is no
independent witness: whatever it says, bytes whose digest is not the pin are never ok (Wave 32 red team, RT32-02).

Text is hashed as JavaScript hashes it (RT32-18): as UTF-8 of its Unicode scalar values, and text with a lone surrogate
(which UTF-8 cannot carry: JavaScript would write U+FFFD for it, Python its raw half) is refused (ValueError), in both
clients alike; fetched bytes are hashed as they are. A release.json text field is counted in code points in both clients.
"""
import hashlib
import re

PINNED_CLIENT_VERSION = '0.8.20'
PINNED_SKILL_SHA256 = 'f23361dec3d5ba6cc8c8aa4dd6e4bae5b7e45ae8623c6774da61fe8dceb9e058'
PINNED_SKILL_SOURCE = 'valun-app public/skill-testnet.md (served as /skill.md)'
RELEASE_PATH = '/.well-known/valun-release.json'
SKILL_PATH = '/skill.md'
_HEX64 = re.compile(r'[0-9a-f]{64}')
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')        # a release.json text field holds none (a line break, an escape)
RELEASE_TEXT_MAX = 200                          # code points of a release.json text field, at most
VERDICTS = ('match', 'staging_unpinned', 'other_release', 'mismatch')


def _scalar_text(text):
    """`text` as the Unicode scalar values JavaScript reads in the same string (a surrogate pair held as two code
    points is the one character it encodes), or None when it holds a lone surrogate."""
    try:
        return text.encode('utf-16-le', 'surrogatepass').decode('utf-16-le')
    except UnicodeDecodeError:
        return None


def _raw(raw):
    """The bytes of `raw`: bytes as they are, text as UTF-8. TypeError for anything else; ValueError for text with a
    lone surrogate (UTF-8 cannot carry it, and the JavaScript client refuses it too)."""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    if isinstance(raw, str):
        text = _scalar_text(raw)
        if text is None:
            raise ValueError('the skill text holds a lone surrogate, which is not Unicode text: pass its bytes')
        return text.encode('utf-8')
    raise TypeError('the skill is bytes or text')


def skill_sha256(raw):
    """The SHA-256 (64 lowercase hex) of a skill.md's bytes."""
    return hashlib.sha256(_raw(raw)).hexdigest()


def verify_skill_bytes(raw_bytes, expected_sha256=None):
    """{ok, sha256, expected_sha256, bytes}: whether `raw_bytes` (bytes, or text as UTF-8) hash to expected_sha256
    (default PINNED_SKILL_SHA256), byte for byte. ValueError for an expected digest that is not 64 lowercase hex."""
    expected = PINNED_SKILL_SHA256 if expected_sha256 is None else expected_sha256
    if not (isinstance(expected, str) and _HEX64.fullmatch(expected)):
        raise ValueError('expected_sha256 is a SHA-256: 64 lowercase hex characters')
    raw = _raw(raw_bytes)
    actual = hashlib.sha256(raw).hexdigest()
    return {'ok': actual == expected, 'sha256': actual, 'expected_sha256': expected, 'bytes': len(raw)}


def _hex_or_none(v):
    return v if isinstance(v, str) and _HEX64.fullmatch(v) else None


def _release_text(v):
    """A release.json text field as it is read: 1 to RELEASE_TEXT_MAX code points (as JavaScript's [...v].length counts
    them), no control character (a line break or an escape would forge lines where it is printed) and no lone
    surrogate; else None."""
    if not isinstance(v, str):
        return None
    text = _scalar_text(v)
    if text is None or not 0 < len(text) <= RELEASE_TEXT_MAX or _CONTROL.search(text):
        return None
    return text


def release_fields(release):
    """The fields of a /.well-known/valun-release.json answer this check reads, each None when absent or not of its
    shape: {client_pin, client_version, skill_sha256, llms_sha256, staging_skill_sha256, testnet_skill_sha256,
    network, build_sha}."""
    r = release if isinstance(release, dict) else {}
    text = lambda k: _release_text(r.get(k))  # noqa: E731
    return {'network': text('network'), 'client_pin': text('client_pin'), 'client_version': text('client_version'),
            'skill_sha256': _hex_or_none(r.get('skill_sha256')), 'llms_sha256': _hex_or_none(r.get('llms_sha256')),
            'staging_skill_sha256': _hex_or_none(r.get('staging_skill_sha256')),
            'testnet_skill_sha256': _hex_or_none(r.get('testnet_skill_sha256')), 'build_sha': text('build_sha')}


def judge_skill(raw_bytes, release=None, expected_sha256=None):
    """The verdict on a server's skill.md bytes, with its release.json when read (None: not read):
      match             the bytes are the pinned skill (ok True): the only verdict that is ok
      staging_unpinned  they are not, but they are the staging copy release.json names (staging_skill_sha256), made
                        from the pinned skill (testnet_skill_sha256, else skill_sha256), it says: ok False. The same
                        server says both, so nothing this client pins vouches for the copy (RT32-02); the warning says
                        how to check it yourself
      other_release     they are what release.json says this server serves (skill_sha256), for another client release
                        (client_version): ok False; the warning names the release to run
      mismatch          anything else: ok False (another skill, or the bytes were changed on the way)
    Returns {ok, verdict, sha256, pinned_sha256, pinned_client_version, bytes, release, warnings}; ok is True exactly
    when the bytes hash to the pin (expected_sha256, else PINNED_SKILL_SHA256), whatever release.json says."""
    v = verify_skill_bytes(raw_bytes, expected_sha256)
    pinned, actual = v['expected_sha256'], v['sha256']
    rel = release_fields(release) if release is not None else None
    out = {'ok': v['ok'], 'verdict': 'match' if v['ok'] else 'mismatch', 'sha256': actual, 'pinned_sha256': pinned,
           'pinned_client_version': PINNED_CLIENT_VERSION, 'bytes': v['bytes'], 'release': rel, 'warnings': []}
    if v['ok']:
        if rel is not None and rel['skill_sha256'] not in (None, actual) and rel['staging_skill_sha256'] is None:
            out['warnings'].append("the server's release.json names another skill digest than the skill.md it served")
        return out
    if rel is None:
        out['warnings'].append('the skill.md this server serves is not the one this client release pins; nothing '
                               'tells why (its release.json was not read)')
        return out
    source = rel['testnet_skill_sha256'] or rel['skill_sha256']
    if rel['staging_skill_sha256'] == actual and source == pinned:
        out['verdict'] = 'staging_unpinned'     # never ok: the server vouches for its own copy (RT32-02)
        out['warnings'].append("the server's release.json says this is a staging copy of the pinned skill.md (its "
                               'origin rewritten), but the same server says so, and this client pins no staging copy: '
                               'not verified. Compare it with the pinned skill yourself before you follow it')
        return out
    if rel['skill_sha256'] == actual and rel['client_version'] and rel['client_version'] != PINNED_CLIENT_VERSION:
        out['verdict'] = 'other_release'
        out['warnings'].append(f"this server's skill.md is the one of client release {rel['client_version']}, and this "
                               f'client is {PINNED_CLIENT_VERSION}: run the release it pins'
                               + (f" ({rel['client_pin']})" if rel['client_pin'] else ''))
        return out
    out['warnings'].append('the skill.md this server serves is neither the pinned one nor the one its release.json '
                           'names: do not follow it')
    return out

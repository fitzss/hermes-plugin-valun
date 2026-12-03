"""Valun pilot client: the participant side. Holds the participant's signing key locally and talks to a Valun server.

Trust model: the server is not trusted to tell this client what to sign. Before signing, the client recomputes the
terms hash itself, checks the counterparty's signature against the key in the public directory, and checks credit-note
templates against the agreed price and its own record of what it has already paid that payee. The key and tokens are
stored in a private state file and are never returned by any method.
"""
import calendar
import contextlib
import copy
import errno
import hashlib
import http.client
import ipaddress
import itertools
import json
import math
import os
import random
import re
import secrets
import select
import socket
import ssl
import stat
import time
import time as _systime          # the store's lock and retries: never the `time` a test or replay harness replaces
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone

from . import basis as vb
from . import novation as nv
from . import private_envelope as pe
from . import records

NETWORK = 'valun-pilot-1'          # the pilot (retired 2026-11-13): what a profile enrolled before 0.5 is on
TESTNET = 'valun-testnet-1'        # the one network since then: what a profile that has not joined would join
PILOT_RETIRED_ON = '2026-11-13'    # (profile_network, retired_pilot)
PROTOCOL = 'valun-deal/1'
PILOT_TOKEN_ID = hashlib.sha256(b'valun-pilot-credit/1').hexdigest()
UNIT = 'PC'
# The networks this client signs for (the server's lib/pilot/units.mjs). Amounts are whole numbers in the unit; `scale`
# sizes the defaults written in PC (a consent cap of 50 is 50 * scale), never a signed amount.
#   valun-pilot-1    PC: synthetic credits on a pilot tracker with no chain.
#   valun-testnet-1  nanoERG on Ergo TESTNET (test coins, no monetary value): ERG-denominated Basis notes.
NETWORKS = {'valun-pilot-1': {'unit': 'PC', 'scale': 1}, 'valun-testnet-1': {'unit': 'nanoERG', 'scale': 1_000_000}}
TAB_PROTOCOL = 'valun-tab-statement/1'
TAB_RECEIPT_PROTOCOL = 'valun-tab-receipt/1'
TAB_RECEIPT_PREFIX = 'valun-pilot/tab-receipt/1\n'
TAB_RAILS = ('lightning-regtest', 'lightning-signet', 'ergo-testnet', 'testnet-ack')


def amount_text(n, unit=UNIT):
    """An amount as people read it, in its network's unit: '3 PC' on the pilot; '3000000 nanoERG (0.003 tERG)' on the
    testnet (exact: whole nanoERG to tERG by integer arithmetic). Anything but a whole number is shown as is."""
    if unit != 'nanoERG' or not isinstance(n, int) or isinstance(n, bool):
        return f'{n} {unit}'
    whole, frac = divmod(abs(n), 10 ** 9)
    terg = f'{whole}.{frac:09d}'.rstrip('0').rstrip('.')
    return f"{n} nanoERG ({'-' if n < 0 else ''}{terg} tERG)"


def network_of(name):
    """The known network `name` ({unit, scale}); ValunError('unknown_network') for any other."""
    if not isinstance(name, str) or name not in NETWORKS:
        raise ValunError('unknown_network', f'this client does not know the Valun network {name!r} (it knows {", ".join(NETWORKS)}); '
                                            'nothing was signed. Update valun if this is a new network.')
    return NETWORKS[name]


def profile_network(state):
    """The network a profile is on, as the words it is shown in and the checks on it name it: the one its join or
    enrollment named (state['network']); the pilot (NETWORK) for a profile enrolled before 0.5, which names none; and
    for a profile that has not joined yet, the one network it would join (TESTNET), so that its tools and hints speak
    the testnet's words, not the retired pilot's (fix inbox #15, the onboarding review). Client.network, what a profile
    signs for, still reads a profile without a network as the pilot's: a join whose answer names none enrolls there."""
    s = state if isinstance(state, dict) else {}
    n = s.get('network')
    if isinstance(n, str) and n:
        return n
    return NETWORK if s.get('participant_id') else TESTNET


def retired_pilot(state, server_network):
    """Is this a profile of the pilot network (valun-pilot-1), retired on 2026-11-13, whose server now serves another
    network (server_network, as its GET /info names it)? That server knows neither its participant nor its key, so the
    profile signs nothing there: its owner must join again in a new profile. False when the server's network is not
    known (None), or is the pilot's (a server that still runs it)."""
    return profile_network(state) == NETWORK and isinstance(server_network, str) and server_network != NETWORK


# Optional state keys a store keeps for this client (every store must keep them; all may be absent):
#   issued    {pair: confirmed total} of this client's outgoing edges (the 0.3 record, kept equal to records' confirmed)
#   records   per-edge confirmed state and pending entries (records.py), and records['paid_deals'] {deal_id: {route,
#             edge, total, timestamp}}: deals a confirmed payment paid, never paid again (decision D-1 item 5)
#   pins      {tracker_nft_id, denomination} (R13)
#   circulation (novation.py): signed (R4) {edge: {str(ts): {op, slots, prior_state}}}; novated_edges {edge: true}
#             (R12); transfer_attempts {deal_id: [attempt]} (D-1, attempts with ack: signed as PA); approved_payments
#             {deal_id: quote_digest} (the quote a payment by transfer was signed with); consent_policy {setoff,
#             as_issuer, as_new_creditor, max_PC,
#             accept_issuers, refuse_issuers} (absent: every role off); consent_loop (for the agent layer);
#             consents_last_run_ms and consent_log (the last CONSENT_LOG_MAX decisions of process_consents());
#             journal_seq (the GET /edges journal position sync_edges() has read up to);
#             consents_last_safe_run_ms (the last process_consents(value_safe_only=True) run, decision D-3 a);
#             consent_roles_declared (the roles, 'setoff,issuer' say, that the server last took from this client's
#             X-Valun-Features header; '' once it took the empty list, decision D-3 b).
#   guarantee_honors (fix inbox #18) {guarantee_id: {cap, calls: {call_id: {amount, state ('pending', 'honored' or
#             'failed'), total, timestamp}}}}: the calls this client honored or is honoring as a backer, so it never pays
#             beyond the cap it signed, whatever a server shows.
#   subrogations (fix inbox #139) {call_id: {guarantee_id, role ('payer': the holder; 'payee': the backer), amount,
#             attempts [{transfer_id, edge, prior, prior_timestamp, prior_signature, total, timestamp, signed_at,
#             server_ended?}], outcome? ('applied'), applied_transfer_id?}}: the subrogations of guarantee calls this
#             client signed (novation.py), so it never signs a second one of a call that could also apply.
#   sandbox_tour_done (for the agent layer, 0.7.2) the participant id whose sandbox tour valun_status saw done: its
#             sandbox_next_steps then stays done (agent.TOUR_DONE_KEY).
CORE_STATE_KEYS = ('issued', 'records', 'signed', 'novated_edges', 'transfer_attempts', 'approved_payments', 'consent_policy',
                   'consent_loop', 'consents_last_run_ms', 'consent_log', 'pins', 'journal_seq', 'consents_last_safe_run_ms',
                   'consent_roles_declared', 'guarantee_honors', 'sandbox_tour_done', 'subrogations', 'anchor_consents',
                   'mandate_record_pubkey', 'mandate_honors', 'setoff_reservations')
# Timestamp residues (ts mod 1000) the v3 tracker keeps for other operations: an ordinary note never uses them.
RESERVED_MS_FROM = 995

# Guarantees (servers listing guarantees/1; fix inbox #18): the terms protocol and the one kind of cover it has.
GUARANTEE_PROTOCOL = 'valun-guarantee/1'
GUARANTEE_PROTOCOL_V2 = 'valun-guarantee/2'
GUARANTEE_COVERS = 'issuer_debt_to_creditor'
# The deal mode (fix inbox #29): the terms name the deals they back (terms.deals) and cover only what is unpaid of them.
GUARANTEE_COVERS_DEALS = 'issuer_payment_for_deals'
# Portable current-holder mode (fix inbox #195b): valun-guarantee/2 with scope 'current_holder_of_deal'.
GUARANTEE_COVERS_DEAL = 'issuer_payment_for_deal'
GUARANTEE_SCOPES = ('creditor', 'current_holder_of_deal')
GUARANTEE_ALLOCATION_FIFO = 'fifo'
GUARANTEE_MAX_DEALS = 10
# valun-guarantee/3 (fix inbox #92, #105; Phase 1): /2 terms that also sign a backing level, a collateral reference and a
# surety fee. A shared reserve is not locked for the guarantee.
GUARANTEE_PROTOCOL_V3 = 'valun-guarantee/3'
GUARANTEE_BACKING_LEVELS = ('promise_only', 'shared_reserve')
SURETY_TERMS = ('backing_level', 'collateral_ref', 'surety_fee')
_DEAL_ID_RE = re.compile(r'vd_[0-9a-f]{16}')
_ORIGIN_DEAL_ID_RE = re.compile(r'vd_[A-Za-z0-9_.:-]{1,61}\Z')
GUARANTEE_HONORS_KEY = 'guarantee_honors'    # state[...][guarantee_id] = {cap, calls: {call_id: {amount, state, total, timestamp}}}
# Circulating credit (PROTOCOL.md 18; design 4.1, 6.3, 6.6, 11).
FEATURES_HEADER = 'X-Valun-Features'          # 'consents/1;roles=<roles>', sent once /info lists circulation/1
# (policy flag, header role). Fix inbox #139: the set-off flag also signs subrogations (the holder's and the backer's
# consent to move what a backer paid for to it: like a set-off, it moves only what was paid for already), declared as
# the role 'subrogation'; a server that does not know the role ignores it.
CONSENT_ROLES = (('setoff', 'setoff'), ('as_issuer', 'issuer'), ('as_new_creditor', 'creditor'), ('setoff', 'subrogation'))
# The consent roles (novation.ROLES) a run before a read-only tool may sign (decision D-3 a): a set-off (member; it
# leaves the net position unchanged by construction) and a payment to me by transfer (payee: a new creditor, signed
# only as the standing policy allows). Never issuer or payer. VALUE_SAFE_HEADER_ROLES: the same as header roles.
VALUE_SAFE_ROLES = ('member', 'payee')
VALUE_SAFE_HEADER_ROLES = ('setoff', 'creditor')
# The routes the server answers before it authenticates the caller (GET /info, the public directory and ledger, GET
# /clearing, join and enroll): a request to one of them never records the roles its X-Valun-Features header declares.
_PUBLIC_ROUTES = ('/pilot/v1/info', '/pilot/v1/participants', '/pilot/v1/ledger', '/pilot/v1/clearing', '/pilot/v1/join',
                  '/pilot/v1/join-sandbox', '/pilot/v1/enroll')
CONSENT_LOG_MAX = 100                         # process_consents() keeps the last 100 decisions in consent_log
RECORDS_KEEP_MS = 7 * 24 * 3600 * 1000        # what did not apply is dropped after 7 days (design 11)
SIGNATURES_KEEP_MS = 30 * 24 * 3600 * 1000    # unanchored historical signatures expire; monitor baselines stay
ATTEMPT_OUTCOMES = ('not_applied', 'applied')  # what the owner can decide about a payment attempt (decision D-2 d)
# The owner's resolution of a payment attempt (decision D-2 d; resolution_plan, resolve_attempt). The server resolves
# only a transfer it holds as UNRESOLVED_TRANSFER (POST /owner/deals/{vd}/attempts/{vt}/resolve, an owner note of at
# most RESOLVE_NOTE_MAX characters); a credit note's attempt, or a transfer on a server without circulation/1, is
# resolved in this client's records only; LOCAL_CHOICES are the cases where a transfer is resolved in this client's
# records only by the owner's explicit choice (resolve_attempt(local_only=True); the CLI asks a second time).
UNRESOLVED_TRANSFER = ('outcome_unknown', 'inconsistent')
LIVE_TRANSFER = ('awaiting_owner', 'collecting', 'applying')
# Wave 37: the contributor's one-line payout acceptance (Client.accept_payout, `valun gh accept-payout`).
PAYOUT_CLAIM_WORD = 'claimed'              # what a payout deal's payee delivers (gh.CLAIM_DELIVERY_WORD)
PAYOUT_CLAIM_TITLE = 'Bounty claim'
PAYOUT_AGREED_STATES = ('agreed', 'overdue')
PAYOUT_DELIVERED_STATES = ('delivered', 'payment_due', 'note_failed', 'issuing_note', 'paying_by_transfer',
                           'completion_awaiting_owner', 'note_issued', 'paid_by_transfer')
PAYOUT_PAID_STATES = ('note_issued', 'paid_by_transfer')
LOCAL_CHOICES = ('no_server_id', 'server_unknown', 'server_ended')
# The transfer states the server sets only before it ever submits a transfer to the tracker (valun-app PILOT-API.md
# "Payment by debt transfer" steps 6-10 and the pay_by_transfer approval; PROTOCOL.md 18.6): while it waits for the
# payer's owner, before anyone else has signed (void_rejected: the owner rejected it; void_stale: it was stale when the
# owner approved it), while it collects signatures (cancelled by the payer; refused by the issuer or the payee), in
# either (expired, and void_expired, its approval's word: the collection window passed; void_key_revoked: a party's
# key was revoked, or found revoked in the re-check that precedes its first submission). The server saves `applying`
# before every tracker call and purges the signatures of a transfer that ends so, so on the server's word such a
# transfer never applied. Not among them: failed (it can follow a tracker call: a refusal, or a read-back that found an
# edge changed or moved past T at its prior total, which D-2 a does not take as proof), resolved_not_applied (an
# owner's decision), outcome_unknown, inconsistent, applied and the LIVE_TRANSFER states. Only what this client shows
# and advises uses it (attempts_overview, resolution_plan, `valun attempts`); the payer evaluators (R11) never see it,
# so the server's word never lets this client sign a payment sooner.
NEVER_APPLIED_TRANSFER = ('void_rejected', 'void_stale', 'void_expired', 'expired', 'cancelled', 'refused',
                          'void_key_revoked')
# Wave 32 red team, RT32-13: the server checks at most 128 slot signatures in one set-off consent
# (SETOFF_SLOT_SIGNATURES_MAX), while a valid hub of 14 edges with 15 later slots signs 210. A two-phase set-off's later
# slots go in whole-slot batches of at most this many signatures, one request each (slot_signature_batches).
SLOT_SIGNATURES_PER_POST = 120


def slot_signature_batches(slot_signatures, limit=SLOT_SIGNATURES_PER_POST):
    """[{slot_timestamp, signatures}] in order, cut into batches of whole slots holding at most `limit` signatures each:
    a slot is never split (the server takes each slot's signatures over every edge of mine at once), and a slot alone
    above `limit` goes in a batch of its own. [] for none."""
    batches, cur, n = [], [], 0
    for g in slot_signatures or []:
        k = len(g['signatures'])
        if cur and n + k > limit:
            batches.append(cur)
            cur, n = [], 0
        cur.append(g)
        n += k
    if cur:
        batches.append(cur)
    return batches
# A payment this client signed that the server held for the payer's owner (console approvals: review_deliveries holds
# the IOU, or the payment by transfer, signed when the agent accepts a delivery) and that ended without being released:
# its owner rejected it in the owner console, or the server voided it (stale when the owner approved it, a key revoked,
# the hold of a payment by transfer expired). On the server's contract a held payment is sent on only once its owner
# approves it, so one whose approval ended otherwise never reached the tracker, and the server never sends it later
# (the approval semantics of 2026-11-17, approval probe D2: 0.7.1 kept such an IOU as a live attempt and, once the
# pair's IOU moved past it, refused to pay the deal again, attempt_outcome_unknown, until the owner resolved it).
# learn_owner_decisions() records such an attempt as not applied (outcome not_applied, server_ended): the same trust
# console approvals rest on, since the hold itself is the operator's word. A held IOU approved too late, which the
# tracker refused for its age (note_failed, novation_expired), is recorded the same way. A hold ends without being
# released when its approval is 'rejected' or void ('void_' and the reason: void_stale, void_expired, void_key_revoked;
# hold_ended()).
OWNER_HELD_KINDS = ('issue_note', 'pay_by_transfer')
HELD_MATCH_MS = 600_000                       # an IOU's approval is made within 10 minutes of its timestamp (R5 window)


def hold_ended(approval_state):
    """Did a held commitment's approval end without releasing it (rejected by the owner, or void)?"""
    return isinstance(approval_state, str) and (approval_state == 'rejected' or approval_state.startswith('void_'))


def _held_end(v):
    """An attempt record's server_ended ({state, approval_id, at}: learn_owner_decisions) in that shape, or None."""
    if not isinstance(v, dict) or _server_word(v.get('state')) is None:
        return None
    aid = v.get('approval_id')
    return {'state': v['state'], 'approval_id': aid if isinstance(aid, str) and _APPROVAL_ID_RE.match(aid) else None,
            'at': v.get('at') if _iso_to_ms(v.get('at')) is not None else None}
RESOLVE_NOTE_MAX = 300
# The server records an attempt as applied only while the payee's edge on the tracker shows the transfer (valun-app
# SV-AUTH-1): otherwise it answers 409 payee_edge_not_applied {payee_edge}, the class of the payee's edge as it read it
# (lib/pilot/novation.mjs classifyEdge), and nothing changes. resolve_attempt explains it in these words and offers no
# resolution in this client's records only: the owner resolves it as not applied, or asks the operator to look into it.
PAYEE_EDGE_WHY = {
    'prior': "the payee's edge is still at the state the transfer started from",
    'changed': "the payee's edge changed before the transfer's timestamp, so the transfer cannot have applied there",
    'moved_past': "the payee's edge moved past the transfer's timestamp at its earlier total",
    'unknown': "the payee's edge is at a state that does not show the transfer",
}
PAYEE_EDGE_NEXT = ('not_applied', 'ask_operator')
EDGES_PAGE = 200                              # GET /edges answers at most this many journal entries at a time
EDGES_MAX_PAGES = 50                          # sync_edges() reads at most this many pages per call
_JOURNAL_NOVATIONS = ('transfer_out', 'transfer_in', 'setoff')     # journal kinds that make an edge bound-only
# Residues of what stops being usable after novation.MAX_AGE_MS: bound notes, set-offs, transfers (novation.BOUND_MS,
# SETOFF_MS, TRANSFER_MS; written out because novation.py imports this module, so nv is not complete at import time).
_EXPIRING_MS = (997, 998, 999)
_DEAL_ID_RE = re.compile(r'vd_[0-9a-f]{16}\Z')
_PARTICIPANT_ID_RE = re.compile(r'vp_[0-9a-f]{12}\Z')
_TRANSFER_ID_RE = re.compile(r'vt_[0-9a-f]{16}\Z')
_ATTEMPT_REF_RE = re.compile(r'#[1-9][0-9]{0,3}\Z')
_SERVER_WORD_RE = re.compile(r'[a-z_]{1,40}\Z')
_APPROVAL_ID_RE = re.compile(r'va_[0-9a-f]{12}\Z')
_ISO_MS_RE = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?Z\Z')


def _iso_to_ms(s):
    """A time as the server writes it (ISO 8601 in UTC: 2026-11-17T23:10:36.315Z) in ms since the epoch, or None for
    anything else (another form, a date that does not exist, a year before 1970)."""
    m = _ISO_MS_RE.match(s) if isinstance(s, str) else None
    if m is None:
        return None
    y, mo, d, hh, mm, ss = (int(x) for x in m.groups()[:6])
    try:
        t = datetime(y, mo, d, hh, mm, ss, tzinfo=timezone.utc)
    except ValueError:
        return None
    if y < 1970:
        return None
    return calendar.timegm(t.utctimetuple()) * 1000 + int((m.group(7) or '').ljust(3, '0')[:3])
# Default_Ignorable_Code_Point characters outside the categories C* (they hide text): refused in the owner's note.
_IGNORABLE = ((0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x3164, 0x3164),
              (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xE0100, 0xE01EF))


class ValunError(Exception):
    def __init__(self, code, message, status=None, extra=None):
        super().__init__(message)
        self.code, self.status, self.extra = code, status, extra or {}


BOX_MOVED = ("a box this redemption spends is spent already: the reserve's or the tracker's box moved since the server "
             "built it (the tracker posts a new box every few minutes). Nothing was spent: build the redemption again in "
             "about 3 minutes (`valun ergo chain` shows the tracker's anchoring)")


def redemption_input_boxes(node, built):
    """The boxes a built redemption spends, as the Ergo node reports them. One the node no longer has unspent (404) moved
    between the server's build and this read: reserve_busy with how long to wait, not the node's raw 404 (fix inbox
    #123), as the server answers a broadcast refused as a double spend."""
    try:
        return [node.box(i.get('boxId')) for i in ((built or {}).get('unsigned_tx') or {}).get('inputs') or []]
    except ValunError as e:
        if e.code == 'node_error' and e.status == 404:
            raise ValunError('reserve_busy', BOX_MOVED, 409, {'retry_after_ms': 180000, 'cause': 'box_moved'}) from None
        raise


def sha256_hex(s) -> str:
    return hashlib.sha256(s.encode('utf-8') if isinstance(s, str) else s).hexdigest()


def _utf16_order(key):
    """The sort key of an object key as the server sorts it: by UTF-16 code units (ECMAScript's default sort, and RFC
    8785), not by code points (Python's sorted). The two differ only where a key in U+E000..U+FFFF meets one above
    U+FFFF: UTF-16 writes the latter with a surrogate (0xD800..0xDBFF), so it sorts first."""
    if not isinstance(key, str):
        raise ValunError('bad_terms', 'unsupported value in terms: an object key that is not text')
    return key.encode('utf-16-be', 'surrogatepass')


def canonical(v) -> str:
    """Same canonical JSON as the server (keys sorted by UTF-16 code units, no whitespace, non-ASCII kept as is)."""
    if isinstance(v, dict):
        return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + canonical(v[k])
                              for k in sorted(v, key=_utf16_order)) + '}'
    if isinstance(v, list):
        return '[' + ','.join(canonical(x) for x in v) + ']'
    if isinstance(v, bool) or v is None or isinstance(v, (int, str)):
        return json.dumps(v, ensure_ascii=False)
    raise ValunError('bad_terms', f'unsupported value in terms: {type(v).__name__}')


MAX_SAFE_INTEGER = 2 ** 53 - 1      # ECMAScript's Number.MAX_SAFE_INTEGER
CANONICAL_STRICT_DEPTH = 32         # the deepest nesting canonical_strict (and the JavaScript canonicalStrict) takes


def _strict_text(s):
    try:
        s.encode('utf-8')
    except UnicodeEncodeError:
        raise ValunError('bad_terms', 'unsupported value: text with a lone surrogate') from None
    return json.dumps(s, ensure_ascii=False)


def js_safe_int(v):
    """v as the int ECMAScript's JSON.parse would read it, when that is a safe integer (|v| <= 2^53 - 1), else None.
    JSON.parse reads 1, 1.0 and 1e0 as the same Number, so an integral float is that integer here too (-0.0 is 0, as
    the server's canonical() and RFC 8785 write it); a bool, a fraction, NaN, an infinity and anything beyond 2^53 - 1
    (which JavaScript would round) is None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float):
        if not math.isfinite(v) or not v.is_integer():
            return None
        v = int(v)
    return int(v) if -MAX_SAFE_INTEGER <= v <= MAX_SAFE_INTEGER else None


def canonical_strict(v, _depth=0) -> str:
    """canonical(v) over the one value domain the Python and the JavaScript clients read identically from the same JSON
    text, and the server hashes identically; anything outside it is refused (ValunError bad_terms), never guessed:
      - numbers: safe integers only, taken by the value JSON.parse gives them (js_safe_int): 30.0 is 30 (JavaScript
        cannot tell the two apart) and -0.0 is 0; a fraction, NaN, an infinity or a magnitude above 2^53 - 1 is refused,
        because JavaScript would round it and the two clients would hash different values;
      - text, values and keys alike: well-formed Unicode only (a lone surrogate is refused: JavaScript would escape it,
        Python cannot encode it);
      - keys: sorted by UTF-16 code units, as the server's canonical() (ECMAScript's default sort) and RFC 8785 sort them;
      - nesting deeper than CANONICAL_STRICT_DEPTH is refused, at the same depth in both clients.
    The JavaScript client's canonicalStrict (js/src/protocol.js) is the same function; spec/vectors/verifier-parity.json
    pins the two."""
    if _depth > CANONICAL_STRICT_DEPTH:
        raise ValunError('bad_terms', 'unsupported value: nested too deeply')
    if v is None:
        return 'null'
    if v is True or v is False:
        return 'true' if v else 'false'
    if isinstance(v, (int, float)):
        n = js_safe_int(v)
        if n is None:
            raise ValunError('bad_terms', 'unsupported value: a number that is not a safe whole number')
        return str(n)
    if isinstance(v, str):
        return _strict_text(v)
    if isinstance(v, list):
        return '[' + ','.join(canonical_strict(x, _depth + 1) for x in v) + ']'
    if isinstance(v, dict):
        items = sorted(((_utf16_order(k), _strict_text(k), x) for k, x in v.items()), key=lambda item: item[0])
        return '{' + ','.join(text + ':' + canonical_strict(x, _depth + 1) for _order, text, x in items) + '}'
    raise ValunError('bad_terms', f'unsupported value: {type(v).__name__}')


def terms_hash(terms) -> str:
    return sha256_hex(canonical(terms))


_OFFER_FIELDS = frozenset(('protocol', 'network', 'tracker_nft_id', 'denomination', 'deal_id', 'version',
                           'prior_terms_hash', 'nonce', 'proposer', 'payer', 'payee', 'service', 'price',
                           'consideration', 'deliver_by', 'offer_expires_at'))
_OPTIONAL_OFFER_FIELDS = frozenset(('payment_issuer', 'settlement_mode', 'supersedes_deal_id', 'supersedes_deal_ids', 'mandate'))


def _check_terms_shape(t):
    """Guard the fields the offline verifiers read, as JS checkTermsShape does."""
    def party(p):
        return isinstance(p, dict) and isinstance(p.get('id'), str) and isinstance(p.get('pubkey'), str)
    if not (isinstance(t, dict) and party(t.get('payer')) and party(t.get('payee'))
            and isinstance(t.get('service'), dict) and isinstance(t.get('price'), dict)
            and isinstance(t.get('tracker_nft_id'), str) and isinstance(t.get('denomination'), str)):
        raise ValunError('bad_terms', 'the terms are not shaped as valun-deal/1 terms; refusing to sign')
    if 'mandate' in t:
        Client._check_terms_mandate(t['mandate'])


def _offer_time_ms(s):
    """RFC 3339 with a real calendar date, at the millisecond precision JS reads."""
    if not isinstance(s, str) or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})', s):
        return None
    if s[-1] != 'Z' and (int(s[-5:-3]) > 23 or int(s[-2:]) > 59):
        return None
    if int(s[11:13]) > 23 or int(s[14:16]) > 59 or int(s[17:19]) > 59:
        return None
    try:
        t = datetime.fromisoformat(s.replace('Z', '+00:00'))
        return (calendar.timegm(t.timetuple()) - int(t.utcoffset().total_seconds())) * 1000 + t.microsecond // 1000
    except ValueError:
        return None


def _check_deal_ids(deals, code):
    """The deals a guarantee names (fix inbox #29): 1 to GUARANTEE_MAX_DEALS different deal ids."""
    if (not isinstance(deals, list) or not 1 <= len(deals) <= GUARANTEE_MAX_DEALS or len(set(deals)) != len(deals)
            or not all(isinstance(d, str) and _DEAL_ID_RE.fullmatch(d) for d in deals)):
        raise ValunError(code, f'deals must be 1 to {GUARANTEE_MAX_DEALS} different deal ids (vd_ + 16 hex)')


def surety_fee_amount(terms):
    """The fee valun-guarantee/3 terms name: flat, or ceil(cap x bps / 10000), once."""
    f = terms['surety_fee']['bps_or_flat']
    return f['amount'] if f['type'] == 'flat' else (terms['cap']['amount'] * f['value'] + 9999) // 10000


def surety_problems(terms, network, unit):
    """What is wrong with the fields valun-guarantee/3 adds to signed terms (backing_level, collateral_ref, surety_fee):
    a list, empty when they are well formed. It says nothing about the box itself."""
    def count(v):
        return _nat(v) and v <= 2 ** 53 - 1

    def shaped(o, *keys):
        return isinstance(o, dict) and set(o) == set(keys)

    def text(pattern, v):
        return isinstance(v, str) and re.fullmatch(pattern, v) is not None

    problems = []
    level, ref = terms.get('backing_level'), terms.get('collateral_ref')
    if level not in GUARANTEE_BACKING_LEVELS:
        problems.append("backing_level must be 'promise_only' or 'shared_reserve' (dedicated_box is not supported)")
    elif level == 'promise_only':
        if ref is not None or 'collateral_ref' not in terms:
            problems.append('collateral_ref must be null for promise_only')
    elif network != TESTNET or not (
            shaped(ref, 'chain', 'box_id', 'contract_hash', 'verified_amount', 'verified_height', 'encumbrance_mode')
            and ref['chain'] == 'ergo-testnet' and text(r'[0-9a-f]{64}', ref['box_id'])
            and text(r'[0-9a-f]{64}', ref['contract_hash']) and count(ref['verified_amount'])
            and count(ref['verified_height']) and ref['verified_height'] > 0 and ref['encumbrance_mode'] == 'shared'):
        problems.append('shared_reserve needs collateral_ref {chain: ergo-testnet, box_id, contract_hash (64 hex), '
                        'verified_amount (nanoERG), verified_height, encumbrance_mode: shared} on the testnet')
    fee = terms.get('surety_fee')
    f = fee.get('bps_or_flat') if isinstance(fee, dict) else None
    priced = ((shaped(f, 'type', 'value') and f['type'] == 'bps' and count(f['value']) and f['value'] <= 10000)
              or (shaped(f, 'type', 'amount', 'unit') and f['type'] == 'flat' and count(f['amount']) and f['unit'] == unit))
    if not (shaped(fee, 'bps_or_flat', 'payer', 'paid_deal_id') and priced and text(r'vp_[0-9a-f]{12}', fee['payer'])
            and (fee['paid_deal_id'] is None or text(r'vd_[0-9a-f]{16}', fee['paid_deal_id']))):
        problems.append(f'surety_fee must be {{bps_or_flat: {{type: bps, value: 0 to 10000}} or {{type: flat, amount, unit: {unit}}}, '
                        'payer (a participant id), paid_deal_id (null or a deal id)}')
    return problems


def surety_fields(backing_level, collateral_ref, surety_fee, issuer_id, cap, network, unit):
    """The valun-guarantee/3 fields of an offer from its arguments, or None when none is given (the offer is then
    valun-guarantee/1 or /2). Without surety_fee the fee is zero, naming the issuer. Refused before anything is signed
    (bad_arguments)."""
    if backing_level is None and collateral_ref is None and surety_fee is None:
        return None
    if backing_level is None:
        raise ValunError('bad_arguments', "collateral_ref and surety_fee need backing_level ('promise_only' or "
                                          "'shared_reserve'); nothing was signed")
    fee = surety_fee if surety_fee is not None else {'bps_or_flat': {'type': 'bps', 'value': 0}, 'payer': issuer_id,
                                                     'paid_deal_id': None}
    fields = {'backing_level': backing_level, 'collateral_ref': collateral_ref, 'surety_fee': fee}
    problems = surety_problems({**fields, 'cap': {'amount': cap, 'unit': unit}}, network, unit)
    if problems:
        raise ValunError('bad_arguments', f"{'; '.join(problems)}; nothing was signed")
    return fields


def default_guarantee_scope(scope, origin_deal_id, deals=None, covers=None):
    """Wave 32 (Boardy #8): portable deal cover is the default. An offer that names the deal whose note it backs
    (origin_deal_id) and no scope is current_holder_of_deal: valun-guarantee/2 (or /3 with a backing level), covers
    issuer_payment_for_deal, allocation fifo, following that note to whoever holds it. covers='issuer_debt_to_creditor'
    keeps valun-guarantee/1 (the named creditor's cover, which takes no origin deal: refused with one), and an offer
    without an origin deal is as before. Returns the scope to use (check_guarantee_scope then checks the whole)."""
    if covers is not None:
        if covers not in (GUARANTEE_COVERS, GUARANTEE_COVERS_DEAL, GUARANTEE_COVERS_DEALS):
            raise ValunError('bad_arguments', "covers must be 'issuer_debt_to_creditor', 'issuer_payment_for_deal' or "
                                              "'issuer_payment_for_deals'; nothing was signed")
        if covers == GUARANTEE_COVERS:
            if origin_deal_id is not None or scope == 'current_holder_of_deal':
                raise ValunError('bad_arguments', "covers='issuer_debt_to_creditor' covers the named creditor only: it "
                                                  'takes no origin_deal_id; nothing was signed')
            return scope
        if covers == GUARANTEE_COVERS_DEALS:
            return scope
        return 'current_holder_of_deal' if scope is None else scope
    if scope is None and origin_deal_id is not None and deals is None:
        return 'current_holder_of_deal'
    return scope


def check_guarantee_scope(scope, origin_deal_id, deals=None):
    """Validate optional scope / origin_deal_id / deals combinations (fix inbox #195b) before reading or signing."""
    if scope is not None and (not isinstance(scope, str) or scope not in GUARANTEE_SCOPES):
        raise ValunError('bad_arguments', "scope must be 'creditor' or 'current_holder_of_deal'; nothing was signed")
    if origin_deal_id is not None:
        if not isinstance(origin_deal_id, str) or not _ORIGIN_DEAL_ID_RE.fullmatch(origin_deal_id):
            raise ValunError('bad_arguments', "origin_deal_id must be a deal id starting with 'vd_'; nothing was signed")
        if deals is not None:
            raise ValunError('bad_arguments', 'origin_deal_id cannot be combined with deals; nothing was signed')
        if scope != 'current_holder_of_deal':
            raise ValunError('bad_arguments', "origin_deal_id requires scope='current_holder_of_deal'; nothing was signed")
    if scope == 'current_holder_of_deal':
        if deals is not None:
            raise ValunError('bad_arguments', "scope='current_holder_of_deal' uses origin_deal_id, not deals; nothing was signed")
        if origin_deal_id is None:
            raise ValunError('bad_arguments', "scope='current_holder_of_deal' requires origin_deal_id; nothing was signed")


def _call_holder_id(c):
    """The participant id of the holder/caller named on a portable guarantee call, or None when absent."""
    if not isinstance(c, dict):
        return None
    for k in ('holder', 'holder_id', 'caller', 'caller_id', 'by'):
        v = c.get(k)
        pid = v.get('id') if isinstance(v, dict) else v
        if isinstance(pid, str) and _PARTICIPANT_ID_RE.fullmatch(pid):
            return pid
    return None


def statement(kind, *parts) -> str:
    return '\n'.join([f'valun-pilot/{kind}/1', *parts])


# The open market (Wave 32, valun-market/1; WIRE-SPEC section 1): a listing is a JSON body its author's agent key signs,
# over valun-pilot/market-post/1\n<listing_hash> (listing_hash: sha256 of the canonical body); a withdrawal over
# valun-pilot/market-withdraw/1\n<listing_id>. kind offer: the author sells (the payee of the deal a taker proposes);
# kind bounty: the author buys (the payer). Nothing in a listing moves value: a taker proposes an ordinary deal, which
# names the listing (market_listing_id) so that the server counts its claims.
MARKET_PROTOCOL = 'valun-market/1'
MARKET_KINDS = ('offer', 'bounty')
MARKET_ACCEPT_NOTES = ('any', 'portable_cover', 'own_only')
MARKET_PAYMENT_MODES = ('own_note', 'held_note', 'any')
MARKET_FIELDS = ('protocol', 'network', 'listing_id', 'author', 'kind', 'service', 'title', 'description', 'deliverable',
                 'price', 'unit', 'accept_notes_from', 'min_cover_pct', 'payment_mode', 'guarantee_id', 'max_claims',
                 'created_at', 'expires_at')
MARKET_MAX_CLAIMS = 50
MARKET_MAX_TTL_HOURS = 720                     # 30 days
MARKET_TEXT_MAX = {'title': 120, 'description': 2000, 'deliverable': 500}
LISTING_ID_RE = re.compile(r'vm_[0-9a-f]{16}')
SERVICE_SLUG_RE = re.compile(r'[a-z0-9][a-z0-9_-]{1,39}')
_HANDLE_OR_ID_RE = re.compile(r'vp_[0-9a-f]{12}|[a-z][a-z0-9_-]{2,23}')
_GUARANTEE_ID_RE = re.compile(r'vg_[0-9a-f]{16}')


def market_post_statement(listing_hash_hex):
    """What an author's agent key signs to post a listing whose hash is `listing_hash_hex`."""
    return statement('market-post', listing_hash_hex)


def market_withdraw_statement(listing_id):
    """What an author's agent key signs to withdraw its listing `listing_id`."""
    return statement('market-withdraw', listing_id)


def listing_hash(body):
    """The hash a listing's signature covers: sha256 of its canonical body (the server's listingHash)."""
    return sha256_hex(canonical(body))


def listing_body_of(view):
    """The signed body of a listing as GET /market shows it (its signed fields, listing_id from its id, author {id,
    pubkey}; protocol valun-market/1 when the view names none, or null), or None when the view lacks one of them."""
    if not isinstance(view, dict) or not isinstance(view.get('author'), dict):
        return None
    protocol = view.get('protocol')
    body = {'protocol': MARKET_PROTOCOL if protocol is None else protocol, 'network': view.get('network'),
            'listing_id': view.get('id'), 'author': {'id': view['author'].get('id'), 'pubkey': view['author'].get('pubkey')}}
    for k in MARKET_FIELDS[4:]:
        if k not in view:
            return None
        body[k] = view[k]
    return body


# verify_listing's codes, each with its problem (js/src/client.js verifyListing gives the same ones).
LISTING_PROBLEMS = {'missing_field': 'the listing lacks a signed field',
                    'wrong_network': 'the listing is signed for another network than the one expected',
                    'bad_price': 'its price is not a whole number',
                    'unhashable': 'the listing cannot be hashed',
                    'hash_mismatch': 'its listing_hash is not the hash of its signed fields',
                    'bad_signature': "its signature is not its author's key over its hash"}


def _listing_verdict(code, h=None, body=None):
    text = lambda v: v if isinstance(v, str) else None  # noqa: E731 - the signed domain, when it is text
    return {'ok': code is None, 'code': code, 'listing_hash': h,
            'network': text(body.get('network')) if body else None, 'protocol': text(body.get('protocol')) if body else None,
            'problem': LISTING_PROBLEMS.get(code)}


def verify_listing(view, network=None):
    """Check a listing offline: {ok, code, listing_hash, network, protocol, problem}. `network`: the network the
    listing must be signed for (None or '': none expected). A view that names a network other than that one is refused
    at once, wrong_network (Wave 32 red team, RT32-08: a valid signature over another network's listing is a replay,
    never a pass); a view that names none is hashed for `network`, else the testnet. Then its price must be a whole
    number (bad_price), and its body (listing_body_of) must be one canonical_strict writes, the one domain both clients
    hash alike (unhashable: a fraction, a number beyond 2^53 - 1, a lone surrogate), must hash to its listing_hash
    (hash_mismatch), and its signature must be its author's key over valun-pilot/market-post/1\n<listing_hash>
    (bad_signature). network and protocol: the signed domain, the view's own on wrong_network. The key is the server's
    word that it is the author's (GET /participants shows the current one). TypeError for a `network` that is not text.
    js/src/client.js verifyListing gives the same verdict, field for field."""
    if network is not None and not isinstance(network, str):
        raise TypeError('network is the name of the network the listing must be signed for')
    expected = network or None
    body = listing_body_of(view)
    if body is None:
        return _listing_verdict('missing_field')
    if expected is not None and body['network'] is not None and body['network'] != expected:
        return _listing_verdict('wrong_network', None, body)
    if body['network'] is None:
        body['network'] = expected or TESTNET
    if js_safe_int(body['price']) is None:
        return _listing_verdict('bad_price', None, body)
    try:
        h = sha256_hex(canonical_strict(body))
    except ValunError:
        return _listing_verdict('unhashable', None, body)
    if view.get('listing_hash') != h:
        return _listing_verdict('hash_mismatch', h, body)
    if not _text_signed(body['author']['pubkey'], market_post_statement(h), view.get('signature')):
        return _listing_verdict('bad_signature', h, body)
    return _listing_verdict(None, h, body)


def _iso(dt) -> str:
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


# How long a counter-offer stays open by default, at most (fix inbox #23): never past its own delivery deadline, nor past
# the end of the offer it answers (Client.counter).
COUNTER_OFFER_HOURS = 24

# valun-private/1 (private_envelope.py; PROTOCOL.md section 21): the server's limit on each field an envelope travels in,
# in characters (an envelope is ASCII, so as many bytes): service.description 2000 and service.deliverable 500
# (valun-app lib/pilot/core.mjs signedText), a delivery's content 32768 bytes. A private text holds the limit less the
# envelope (pe.max_plaintext_bytes): on the testnet 1281, 152 and 24357 bytes of UTF-8.
PRIVATE_FIELD_LIMITS = {'description': 2000, 'deliverable_spec': 500, 'deliverable': 32768}
# The argument each field kind comes in as, for refusals.
PRIVATE_FIELD_WORDS = {'description': 'description', 'deliverable_spec': 'deliverable', 'deliverable': 'content'}


def _price_amount(price, unit=UNIT):
    """A price as it is signed: a whole number of at least 1, or a string of its decimal digits (as the JavaScript client
    takes it). Never truncated or rounded (fix inbox #22: 1.5 was signed as 1): anything else is refused (bad_price)."""
    n = int(price) if isinstance(price, str) and len(price) < 100 and re.fullmatch(r'[0-9]+', price) else price
    if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= nv.MAX_SAFE_INTEGER:
        return n
    raise ValunError('bad_price', f'price must be a whole number of {unit}, at least 1')


def check_offer_hours(offer_hours, deliver_hours):
    """Refuse (bad_arguments, fix inbox #23), before anything is signed, an offer that would stay open longer than the
    hours it gives to deliver: it could be accepted after its work is due, and the server refuses such terms
    (deliver_by must not be earlier than offer_expires_at)."""
    if offer_hours > deliver_hours:
        raise ValunError('bad_arguments', (f'the offer would stay open {offer_hours} h, longer than the {deliver_hours} h it '
                                           'gives to deliver: it could be accepted after its work is due, which the server '
                                           f'refuses. Pass offer_valid_hours of at most {deliver_hours}; nothing was signed'))


# Settlement modes of a deal's terms (fix inbox #265, M-109; QUEUE 350, M-046; the server's lib/pilot/rollover.mjs). Terms
# without settlement_mode are 'additional': completing the deal issues a new note on top of what the payer already owes.
# 'rollover' with supersedes_deal_id replaces an earlier deal's terms for its price: no note is issued, the earlier note
# stays the one record of the debt, and nothing is paid or settled. 'bilateral_discharge' with supersedes_deal_id pays off
# an earlier deal's debt with work: the payer signs its own note, and a two-party set-off that both sign cancels it against
# what the payee owes under that earlier deal. 'discharge' is not available on any server.
SETTLEMENT_MODES = ('additional', 'rollover', 'bilateral_discharge', 'discharge')
_SUPERSEDING_MODES = ('rollover', 'bilateral_discharge')
# A deal (vd_) or an honored guarantee call (vgc_): what a bilateral discharge pays off, and the origin of a note receipt
# (M-124: the note a backer issued when it honored that call).
_SETTLEMENT_TARGET_ID_RE = re.compile(r'(?:vd|vgc)_[0-9a-f]{16}')
_NO_ROLLOVER_TARGET = ('a rollover names the earlier deal it replaces: give supersedes_deal_id (vd_ + 16 hex); nothing was '
                       'signed')
_NO_DISCHARGE_TARGET = ('a bilateral discharge names the earlier deal or honored guarantee call whose debt it pays off: '
                        'give supersedes_deal_id (vd_ or vgc_ + 16 hex); nothing was signed')
# Wave 34 (WIRE-SPEC-W34 §2.1): a bilateral discharge may pay off several FIFO origin lots of the same issuer at once.
# supersedes_deal_ids is then 2..8 slices {amount, origin_id} (distinct vd_/vgc_ ids, none the deal itself, each amount a
# safe integer >= 1) summing to price.amount, and supersedes_deal_id stays slices[0].origin_id so single-target readers
# keep working. A one-lot discharge leaves supersedes_deal_ids out, so its terms hash exactly as before.
MIN_DISCHARGE_SLICES = 2
MAX_DISCHARGE_SLICES = 8
_DISCHARGE_SLICE_KEYS = frozenset(('amount', 'origin_id'))


def discharge_slices_problem(slices, supersedes_deal_id=None, price=None, deal_id=None):
    """Why `slices` is not a valid supersedes_deal_ids (WIRE-SPEC-W34 §2.1), or None when it is. supersedes_deal_id,
    price (the terms' price.amount) and deal_id (the terms' own deal) are checked against it when given."""
    if not (isinstance(slices, list) and MIN_DISCHARGE_SLICES <= len(slices) <= MAX_DISCHARGE_SLICES):
        return (f'supersedes_deal_ids is a list of {MIN_DISCHARGE_SLICES} to {MAX_DISCHARGE_SLICES} slices '
                '{origin_id, amount} (a discharge of one origin lot leaves it out)')
    seen, total = set(), 0
    for i, s in enumerate(slices):
        if not (isinstance(s, dict) and set(s) == _DISCHARGE_SLICE_KEYS):
            return f'supersedes_deal_ids[{i}] has exactly the keys amount and origin_id'
        oid = s['origin_id']
        if not (isinstance(oid, str) and _SETTLEMENT_TARGET_ID_RE.fullmatch(oid)):
            return (f'supersedes_deal_ids[{i}].origin_id is a deal or honored guarantee call id (vd_ or vgc_ + 16 hex) '
                    'whose debt the bilateral discharge pays off')
        if oid in seen:
            return f'supersedes_deal_ids names origin {oid} more than once'
        if deal_id is not None and oid == deal_id:
            return 'a bilateral discharge cannot pay off its own deal: supersedes_deal_ids names earlier ones'
        seen.add(oid)
        amt = js_safe_int(s['amount'])
        if amt is None or amt < 1:
            return f'supersedes_deal_ids[{i}].amount is a whole number, at least 1'
        total += amt
    if supersedes_deal_id is not None and slices[0]['origin_id'] != supersedes_deal_id:
        return 'supersedes_deal_id must be the first slice of supersedes_deal_ids (supersedes_deal_ids[0].origin_id)'
    if price is not None and total != price:
        return f'the slices of supersedes_deal_ids sum to {total}, not the price {price}'
    return None


def _copy_slices(slices):
    """supersedes_deal_ids as signed: fresh {amount, origin_id} objects, amounts as the ints JSON.parse would read."""
    return [{'amount': js_safe_int(s['amount']), 'origin_id': s['origin_id']} for s in slices]


def _counter_key(body):
    """(counter_id, counter_hash) of a counter body: lots presentable at one counter share it. None when unhashable."""
    from . import presentment as vpr
    try:
        return body.get('counter_id'), vpr.body_hash(body)
    except ValunError:
        return None


# GET /pilot/v1/counters (WIRE-SPEC-W35 1.1, 4.1): the states Client.list_counters asks for; active is the default.
COUNTER_LIST_STATES = ('active', 'all', 'withdrawn', 'replaced', 'expired', 'issuer_inactive')


def counter_row_check(row, expected_network=None):
    """{verified_offline, verified_offline_code} of one GET /pilot/v1/counters row: True and None when its counter's
    signed body verifies here (presentment.verify_counter, for expected_network: None for any this client knows) and its
    issuer is the participant the row names (issuer_mismatch otherwise: a counter shown under another's name); False
    and missing_field when the row holds no counter body. js/src/client.js counterRowCheck gives the same answer."""
    from . import presentment as vpr
    body, sig = vpr.counter_body_of(row.get('counter') if isinstance(row, dict) else None)
    if not isinstance(body, dict):
        return {'verified_offline': False, 'verified_offline_code': 'missing_field'}
    chk = vpr.verify_counter(body, sig, expected_network)
    if not chk['ok']:
        return {'verified_offline': False, 'verified_offline_code': chk['code']}
    pid = row.get('participant_id')
    issuer = body.get('issuer')
    if pid is not None and not (isinstance(issuer, dict) and issuer.get('id') == pid):
        return {'verified_offline': False, 'verified_offline_code': 'issuer_mismatch'}
    return {'verified_offline': True, 'verified_offline_code': None}


# Client.claim_status (WIRE-SPEC-W38 3.2, 4.2): a contributor's bounty claim on GitHub, from bill to redemption. Standard
# library only, and no gh module: valun_core (the Hermes plugin) vendors this file and presentment.py, never gh.py.
CLAIM_STATUS_PROTOCOL = 'valun-gh-claim-status/1'
CLAIM_STATUS_STAGES = ('redeemed_at_counter', 'paid_ready_to_present', 'payout_accepted_awaiting_transfer', 'payout_offered',
                       'claimed_awaiting_offer', 'claim_unreadable', 'bill_open_unclaimed', 'no_bill_or_claim')
CLAIM_ISSUE_MAX = 10_000_000           # presentment.ISSUE_NUMBER_MAX: the server's limit on a bill's issue_number
GITHUB_API_BASE = 'https://api.github.com'
# A payout deal accepted and not paid yet: the payer (`valun gh payout-watch`) passes the note on next. Wave 38 adds to
# the spec's list the acceptance its owner still holds (accepted_awaiting_owner) and a note being issued again (note_failed).
PAYOUT_ACCEPTED_STATES = ('agreed', 'overdue', 'delivered', 'payment_due', 'issuing_note', 'paying_by_transfer',
                          'completion_awaiting_owner', 'accepted_awaiting_owner', 'note_failed')
_GH_LOCAL_HOSTS = ('127.0.0.1', 'localhost')
_GH_ANSWER_MAX = 4_000_000             # bytes of a GitHub answer read at most (gh.GITHUB_ANSWER_MAX)
_GH_TOKEN_RE = re.compile(r'[!-~]{1,512}')
_GH_BASE_RE = re.compile(r'[!-~]{1,2048}')
_HANDLE_RE_FULL = re.compile(r'[a-z][a-z0-9_-]{2,23}')
_COUNTER_ID_RE = re.compile(r'vctr_[0-9a-f]{16}')
_GH_STATUS_CODES = {401: 'unauthorized', 403: 'forbidden', 404: 'not_found', 422: 'unprocessable', 429: 'rate_limited'}


def _claim_issue(v):
    """`v` when it is an issue number a bill can name (an int, not a bool, 1 to CLAIM_ISSUE_MAX), else None."""
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= CLAIM_ISSUE_MAX else None


def github_api_base(base):
    """The GitHub REST API base claim_status reads, without a trailing /: https with a host (and no user, password,
    query or fragment), or plain http on 127.0.0.1 or localhost only (a local mock). ValunError bad_arguments
    otherwise, nothing read."""
    bad = ValunError('bad_arguments', 'gh_api_base is an https URL (or http://127.0.0.1 or http://localhost, for a local '
                                      'mock); nothing was read')
    if not (isinstance(base, str) and _GH_BASE_RE.fullmatch(base)):
        raise bad
    try:
        parts = urllib.parse.urlsplit(base)
        parts.port                          # noqa: B018 - a port that is no number raises here
    except ValueError:
        raise bad from None
    if (not parts.hostname or parts.username is not None or parts.password is not None or parts.query or parts.fragment
            or '?' in base or '#' in base or any(seg in ('.', '..') for seg in parts.path.split('/'))):
        raise bad
    if parts.scheme == 'https' or (parts.scheme == 'http' and parts.hostname in _GH_LOCAL_HOSTS):
        return base.rstrip('/')
    raise bad


def github_token(token, base):
    """The GitHub token claim_status sends: `token` (to any base it is given for), else GITHUB_TOKEN, else GH_TOKEN (to
    https://api.github.com only, so an environment's token never goes to another host), blank ones skipped; or None
    (unauthenticated: public issues read the same). bad_arguments for one with a character no token holds."""
    env = (os.environ.get('GITHUB_TOKEN'), os.environ.get('GH_TOKEN')) if base == GITHUB_API_BASE else ()
    for v in (token,) + env:
        if isinstance(v, str) and v.strip():
            t = v.strip()
            if not _GH_TOKEN_RE.fullmatch(t):
                raise ValunError('bad_arguments', 'the GitHub token holds a character no token holds; nothing was sent')
            return t
    return None


_GH_OPENER = None


def _github_get(base, path, token, timeout=30):
    """GET {base}{path} from the GitHub REST API: its JSON answer. No redirect is followed (a moved repository is
    ValunError redirected: the token goes nowhere else), at most _GH_ANSWER_MAX bytes are read. Connected as every
    Valun request is (_ServerHTTPHandler, _ServerHTTPSHandler: dual-stack Happy Eyeballs, tls_context()). ValunError
    unauthorized, forbidden, not_found, unprocessable, rate_limited, http_error, redirected, unreachable, too_large or
    bad_response, with the HTTP status; never the token."""
    global _GH_OPENER
    from . import __version__
    if _GH_OPENER is None:
        _GH_OPENER = urllib.request.build_opener(_ServerHTTPHandler(), _ServerHTTPSHandler(context=tls_context()),
                                                 _RefuseRedirects())
    url = base + path
    req = urllib.request.Request(url, method='GET', headers={
        'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': f'valun-claim-status/{__version__}'})
    if token:
        req.add_unredirected_header('Authorization', f'Bearer {token}')
    try:
        with _GH_OPENER.open(req, timeout=timeout) as r:
            raw = r.read(_GH_ANSWER_MAX + 1)
            final = r.geturl()
    except urllib.error.HTTPError as e:
        status = e.code
        e.close()
        if 300 <= status < 400:
            raise ValunError('redirected', f'GitHub answered {status}, a redirect (a moved or renamed repository?); it was '
                                           'not followed', status) from None
        raise ValunError(_GH_STATUS_CODES.get(status, 'http_error'), f'GitHub answered {status}', status) from None
    except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
        raise ValunError('unreachable', f'GitHub could not be reached ({type(e).__name__})') from None
    if urllib.parse.urlsplit(final).hostname != urllib.parse.urlsplit(url).hostname:
        raise ValunError('redirected', 'the answer came from another host than the GitHub API asked; it was not used')
    if len(raw) > _GH_ANSWER_MAX:
        raise ValunError('too_large', f'GitHub answered with more than {_GH_ANSWER_MAX} bytes')
    try:
        return json.loads(raw.decode('utf-8'))
    except ValueError:
        raise ValunError('bad_response', 'GitHub answered with something that is not JSON') from None


def _claim_github_read(fetch, base, token, repo, issue):
    """(item, comments oldest first, truncated) of repo#issue on GitHub: GET /repos/{repo}/issues/{issue} and at most
    CLAIM_PAGES_MAX pages of its comments (per_page CLAIM_PAGE_SIZE; truncated when the last one read was full). fetch:
    None (the GitHub API at `base`), a callable path -> JSON, or an (item, comments) pair. ValunError for a read that
    failed or an answer of the wrong shape (bad_response)."""
    from . import presentment as vpr
    if isinstance(fetch, (tuple, list)):
        item, comments, truncated = fetch[0], fetch[1], False
    else:
        get = fetch if fetch is not None else (lambda path: _github_get(base, path, token))
        path = f'/repos/{repo}/issues/{issue}'
        item = get(path)
        comments, truncated = [], False
        for page in range(1, vpr.CLAIM_PAGES_MAX + 1):
            rows = get(f'{path}/comments?per_page={vpr.CLAIM_PAGE_SIZE}&page={page}')
            if not isinstance(rows, list):
                raise ValunError('bad_response', "GitHub answered an issue's comments with something that is not a list")
            comments += rows
            if len(rows) < vpr.CLAIM_PAGE_SIZE:
                break
            truncated = page == vpr.CLAIM_PAGES_MAX
    if not isinstance(item, dict):
        raise ValunError('bad_response', 'GitHub answered the issue with something that is not an object')
    if not isinstance(comments, list):
        raise ValunError('bad_response', "GitHub answered an issue's comments with something that is not a list")
    return item, [c for c in comments if isinstance(c, dict)], truncated


def claim_title_names(title, repo, issue):
    """Does a deal title name repo#issue as a whole (owner/repo compared without case; repo#1 is not in repo#12 or
    other-repo#1)? `valun gh payout-claim` titles a payout deal 'Bounty payout: <repo>#<issue> (<escrow deal>)'."""
    if not isinstance(title, str):
        return False
    t, want = title.lower(), f'{repo.lower()}#{issue}'
    i = t.find(want)
    while i >= 0:
        before, after = t[i - 1:i], t[i + len(want):i + len(want) + 1]
        if not (before and (before.isalnum() or before in '_.-/')) and not (after and after in '0123456789'):
            return True
        i = t.find(want, i + 1)
    return False


def claim_payout_check(view, payee_id, network):
    """A payout deal view (GET /pilot/v1/deals) as claim_status reports it: {deal_id, status, amount, credits_display,
    payer_id, payment_issuer_id, verified_offline}, or None when its terms are not a deal paying `payee_id`.
    verified_offline: on this machine its terms hash to the terms_hash shown, are for `network`, and carry the
    proposer's signature by the key the terms name for it (an open offer), or both parties' (an agreement:
    Client.verified_agreement's check). Whether those keys are the parties' registered ones now is the directory's word."""
    cur = view.get('current') if isinstance(view, dict) and isinstance(view.get('current'), dict) else {}
    t = cur.get('terms')
    if not isinstance(t, dict):
        return None
    payer, payee = t.get('payer'), t.get('payee')
    if not (isinstance(payer, dict) and isinstance(payee, dict) and payee.get('id') == payee_id
            and isinstance(payer.get('id'), str) and _PARTICIPANT_ID_RE.fullmatch(payer['id'])):
        return None
    price = t.get('price') if isinstance(t.get('price'), dict) else {}
    amount = js_safe_int(price.get('amount'))
    pi = t.get('payment_issuer')
    pi_id = pi.get('id') if isinstance(pi, dict) and isinstance(pi.get('id'), str) and _PARTICIPANT_ID_RE.fullmatch(pi['id']) else None
    ok = False
    try:
        _check_terms_shape(t)
        h = sha256_hex(canonical_strict(t))
        if h == cur.get('terms_hash') and t.get('network') == network and amount is not None and amount >= 1:
            a = view.get('agreement')
            if isinstance(a, dict):
                Client.verified_agreement(None, view)
                ok = True
            else:
                by = cur.get('by')
                key = payer['pubkey'] if by == payer['id'] else payee['pubkey'] if by == payee['id'] else None
                ok = key is not None and _text_signed(key, statement('propose', h), cur.get('signature'))
    except (ValunError, KeyError, TypeError, ValueError, AttributeError):
        ok = False
    status = view.get('status')
    did = view.get('id') if isinstance(view.get('id'), str) else view.get('deal_id')
    return {'deal_id': did, 'status': status if isinstance(status, str) and re.fullmatch(r'[a-z_]{1,40}', status) else None,
            'amount': amount, 'credits_display': _credits_text(amount) if amount is not None else None,
            'payer_id': payer['id'], 'payment_issuer_id': pi_id, 'verified_offline': bool(ok)}


def claim_bill_summary(view, body):
    """The bill of a claim-status report, from a bill view that verifies here and its signed body: {bill_id, state,
    lifecycle_stage, amount, credits_display, issuer_id, issuer_handle, counter_id, verified_offline, award}. award:
    {deal_id, claimant_id, claimant_handle, verified_offline} (its issuer's award signature checked here; the claimant
    is the server's word, the award statement does not name it), or None."""
    from . import presentment as vpr
    word = re.compile(r'[a-z_]{1,32}')
    state, stage = view.get('state'), view.get('lifecycle_stage')
    handle = view.get('issuer_handle')
    a = view.get('award')
    award = None
    if isinstance(a, dict):
        verdict = vpr._award_verdict({k: a.get(k) for k in vpr.BILL_AWARD_FIELDS}, body)
        cid, ch = a.get('claimant_id'), a.get('claimant_handle')
        award = {'deal_id': verdict['deal_id'],
                 'claimant_id': cid if isinstance(cid, str) and _PARTICIPANT_ID_RE.fullmatch(cid) else None,
                 'claimant_handle': ch if isinstance(ch, str) and _HANDLE_RE_FULL.fullmatch(ch) else None,
                 'verified_offline': verdict['ok']}
    return {'bill_id': body['bill_id'], 'state': state if isinstance(state, str) and word.fullmatch(state) else None,
            'lifecycle_stage': stage if isinstance(stage, str) and word.fullmatch(stage) else None,
            'amount': js_safe_int(body['amount']), 'credits_display': _credits_text(js_safe_int(body['amount'])),
            'issuer_id': body['issuer']['id'],
            'issuer_handle': handle if isinstance(handle, str) and _HANDLE_RE_FULL.fullmatch(handle) else None,
            'counter_id': body['counter_id'], 'verified_offline': True, 'award': award}


# Client.counter_status (WIRE-SPEC-W36 3): an open presentment of this agent's notes is urgent with at most this many
# seconds (6 hours) left before its sla_due_at, or once that has passed.
COUNTER_STATUS_URGENT_SECONDS = 21600
# A presentment's deal in one of these statuses was completed by its holder (or paid): the server's presentmentState
# reads `completed` from the same, and a presentment view that carries `completed` itself is taken at its word.
PRESENTMENT_COMPLETED_DEAL_STATUSES = ('note_issued', 'paid_by_transfer', 'rolled_over', 'completed')


def _presentment_completed(view):
    """Did the holder complete the deal of presentment `view` (or was it paid)? Its own `completed` when it carries one,
    else its deal_status in PRESENTMENT_COMPLETED_DEAL_STATUSES."""
    if isinstance(view.get('completed'), bool):
        return view['completed']
    return view.get('deal_status') in PRESENTMENT_COMPLETED_DEAL_STATUSES


def _presentment_clock(view, now_ms):
    """(seconds_remaining, overdue) of presentment `view` at now_ms: whole seconds until its sla_due_at (negative once it
    passed) and whether it passed; (None, the server's overdue) when sla_due_at is not a time."""
    from . import presentment as vpr
    due = vpr._iso_ms(view.get('sla_due_at'))
    if due is None:
        return None, view.get('overdue') is True
    return (due - now_ms) // 1000, now_ms > due


def _presentment_row(view, network, now_ms):
    """One presentment of Client.counter_status: its id, parties, service, amount (with Credits), state and SLA clock, and
    whether its holder's signature verifies here (verified_offline)."""
    from . import presentment as vpr
    body, sig = vpr.presentment_body_of(view)
    body = body if isinstance(body, dict) else {}
    issuer = body.get('issuer') if isinstance(body.get('issuer'), dict) else {}
    holder = body.get('holder') if isinstance(body.get('holder'), dict) else {}
    left, overdue = _presentment_clock(view, now_ms)
    amount = view.get('amount', body.get('amount'))
    return {'presentment_id': view.get('presentment_id', body.get('presentment_id')), 'deal_id': view.get('deal_id', body.get('deal_id')),
            'issuer_id': issuer.get('id'), 'issuer_handle': view.get('issuer_handle'),
            'holder_id': holder.get('id'), 'holder_handle': view.get('holder_handle'),
            'service': view.get('service', body.get('service')), 'amount': amount, 'amount_credits': _credits_text(amount),
            'state': view.get('state'), 'deal_status': view.get('deal_status'), 'presented_at': view.get('presented_at'),
            'sla_due_at': view.get('sla_due_at'), 'seconds_remaining': left, 'overdue': overdue,
            'verified_offline': vpr.verify_presentment(body, sig, network)['ok'] if body else False}


# Wave 39 (WIRE-SPEC-W39 3.2, 3.3): the contributor's redemption in two commands. Client.accept_payout,
# Client.accept_presentment and Client.present_note wait, when asked (wait=True), for the other party's next step
# instead of returning at once: at most timeout_s seconds (WAIT_TIMEOUT_S), reading again every poll_s seconds
# (WAIT_POLL_S), each time after a value-safe consent run that signs what is this agent's to sign.
WAIT_TIMEOUT_S = (1, 600)
WAIT_POLL_S = (0.05, 30)
# The states of a presentment whose delivery its holder can accept (accept_presentment): delivered_late only when the
# holder says so (allow_late), since accepting it waives the right to protest it.
PRESENTMENT_DELIVERED_STATES = ('delivered_on_time', 'delivered_late', 'honored')
_CONSENT_COUNTS = ('signed', 'refused', 'waiting')


def check_wait_args(wait, timeout_s, poll_s, tail):
    """Refuse, as bad_arguments whose words end in `tail` ('nothing was read'), a wait that is not True or False, or a
    timeout_s or poll_s that is not a number of seconds within WAIT_TIMEOUT_S or WAIT_POLL_S (a bool is not a number
    here; NaN and infinity are out of range)."""
    if not isinstance(wait, bool):
        raise ValunError('bad_arguments', f'wait is true or false; {tail}')
    for name, v, (lo, hi) in (('timeout_s', timeout_s, WAIT_TIMEOUT_S), ('poll_s', poll_s, WAIT_POLL_S)):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
            raise ValunError('bad_arguments', f'{name} is a number of seconds from {lo:g} to {hi:g}; {tail}')


class _WaitClock:
    """How long a wait has left of its timeout_s: by this machine's monotonic clock since it began, or, when the caller
    gave a sleep of its own (tests: an instant fake), by the steps it was asked to sleep, so that such a wait still ends,
    after the same number of reads."""

    def __init__(self, timeout_s, sleep=None):
        self.timeout_s, self._sleep, self.slept, self.t0 = timeout_s, sleep, 0.0, _systime.monotonic()

    def remaining(self):
        return self.timeout_s - (self.slept if self._sleep is not None else _systime.monotonic() - self.t0)

    def sleep(self, step):
        (self._sleep if self._sleep is not None else _systime.sleep)(step)
        self.slept += step


def _consents_after(total, run):
    """What value-safe consent runs report (accept_payout, accept_presentment) once `run` is added to `total` (None
    before the first): their {signed, refused, waiting} counts summed, or the latest run's {error, message} while that
    run failed."""
    if total is None or 'error' in total or 'error' in run:
        return run
    return {k: total[k] + run[k] for k in _CONSENT_COUNTS}


def _origins_by_issuer(origins):
    """GET /me/presentable-origins' origins grouped by issuer, in the order the server lists them (oldest lot first):
    [{issuer_id, issuer_handle, available, available_credits, lots}], available the units free now (_units_free)."""
    groups = {}
    for o in origins if isinstance(origins, list) else ():
        if not isinstance(o, dict):
            continue
        issuer = o.get('issuer') if isinstance(o.get('issuer'), dict) else {}
        key = issuer.get('id') if isinstance(issuer.get('id'), str) else None
        g = groups.setdefault(key, {'issuer_id': key, 'issuer_handle': issuer.get('handle'), 'available': 0, 'lots': 0})
        g['available'] += _units_free(o)
        g['lots'] += 1
        if g['issuer_handle'] is None and isinstance(issuer.get('handle'), str):
            g['issuer_handle'] = issuer['handle']
    return [dict(g, available_credits=_credits_text(g['available'])) for g in groups.values()]


def _bundle_slices(group, price):
    """Greedy FIFO slices over `group` (present_note candidates, oldest first) summing to `price`: each lot gives all it
    has available, the last only what is still needed, at most MAX_DISCHARGE_SLICES of them, never more in all than the
    issuer's notes the holder can move (tracker_available). (slices, price), or (None, what could be gathered)."""
    if price is None or price < 1:
        return None, 0
    cap = None
    for c in group:
        ta = js_safe_int(c[0].get('tracker_available'))
        if ta is not None:
            cap = ta if cap is None else min(cap, ta)
    slices, need = [], price
    for c in group:
        if need == 0 or len(slices) == MAX_DISCHARGE_SLICES:
            break
        avail = js_safe_int(c[0].get('available'))
        if avail is None or avail < 1:
            continue
        take = min(avail, need)
        slices.append({'amount': take, 'origin_id': c[0]['origin_id']})
        need -= take
    got = price - need
    if cap is not None and cap < price:
        return None, min(got, cap)
    return (slices, got) if need == 0 else (None, got)


def _credits_text(units):
    """Base units as Credits for a person ('5 Credits', presentment.format_credits); '<units> base units' when the
    amount is not a whole number of them."""
    from . import presentment as vpr
    try:
        return vpr.format_credits(units)
    except TypeError:
        return f'{units} base units'


def _units_free(row):
    """A presentable-origins row's units available (unreserved) now; 0 when none or unreadable."""
    a = js_safe_int(row.get('available'))
    return a if a is not None and a > 0 else 0


def _fifo_preview(held, price):
    """What a set-off of `price` takes from `held` (rows with units free, oldest first), as the server's FIFO takes them:
    [{amount, origin_id}], each lot all it has, the last only what is still needed."""
    out, need = [], price if isinstance(price, int) and price > 0 else 0
    for o in held:
        if need <= 0:
            break
        take = min(_units_free(o), need)
        out.append({'amount': take, 'origin_id': o['origin_id']})
        need -= take
    return out


def _older_claim_first(issuer, older, why, held, price):
    """Refused before signing (H2): a set-off cancels the holder's oldest units of the issuer's notes first, so a
    presentment whose slices are not the FIFO prefix of its held lots opens and can never be honored. extra: origin_id
    (the older lot) and, when the price is known, fifo_slices (what the set-off would take, as the server's refusal)."""
    return ValunError('older_claim_first', (
        f"a set-off cancels the oldest notes first, and your notes of {issuer} on origin {older['origin_id']} are older "
        f'than those this presentment would name and {why}: present those first, or name them too; nothing was signed'),
        409, {'origin_id': older['origin_id'],
              **({'fifo_slices': _fifo_preview(held, price)} if isinstance(price, int) and price > 0 else {})})


def _bundle_result(group, slices):
    """_resolve_presentment_origin's answer for bundled slices: the first lot's counter, bound only when every lot used
    is (an unbound one is presented at the live counter, which must then be active and unexpired)."""
    used = {x['origin_id'] for x in slices}
    cs = [c for c in group if c[0]['origin_id'] in used]
    return slices[0]['origin_id'], cs[0][1], cs[0][2], all(c[3] for c in cs), slices if len(slices) > 1 else None


def settlement_target_label(target):
    """Name the debt source without presenting a guarantee call as a deal."""
    return f"{'guarantee call' if isinstance(target, str) and target.startswith('vgc_') else 'deal'} {target}"


def _discharge_refusal():
    return ValunError('settlement_mode_unavailable', (
        'settlement_mode "discharge" is not available: the tracker has no operation by which a holder alone lowers what it '
        'is owed, so nothing was signed. It is never treated as "additional". To pay off a debt with work, use '
        'settlement_mode "bilateral_discharge" (a two-party set-off that both sign)'), 409, {'settlement_mode': 'discharge'})


def _intent_conflict(message, mode, target=None):
    return ValunError('settlement_intent_conflict', f'{message}; nothing was signed', 409,
                      {'settlement_mode': mode, **({'supersedes_deal_id': target} if target else {})})


def rollover_takes_no_note(target):
    """A note (or a note passed on) asked for terms that roll over deal `target`: refused before anything is signed."""
    return ValunError('rollover_takes_no_note', (
        f'the agreed terms roll over deal {target} (settlement_mode rollover): no note is issued or passed on for them. '
        "Accept the delivery without pay_with (valun_review_delivery decision='accept'); nothing was signed"), 409,
        {'settlement_mode': 'rollover', 'supersedes_deal_id': target})


def discharge_takes_own_note(target):
    """A note passed on by transfer asked for terms that discharge deal `target`: refused before anything is signed."""
    return ValunError('discharge_takes_own_note', (
        f'the agreed terms discharge {settlement_target_label(target)} (settlement_mode bilateral_discharge): they are paid only with your own '
        'note, which the two-party set-off cancels against what the payee owes you, so no note you hold pays them. '
        "Accept the delivery without pay_with (or pay_with='own_note'); nothing was signed"), 409,
        {'settlement_mode': 'bilateral_discharge', 'supersedes_deal_id': target})


def check_settlement_mode(settlement_mode):
    """A settlement_mode argument: None (not given), 'additional', 'rollover' or 'bilateral_discharge'. 'discharge' is
    refused (settlement_mode_unavailable), anything else bad_arguments."""
    if settlement_mode is None:
        return
    if settlement_mode not in SETTLEMENT_MODES:
        raise ValunError('bad_arguments', ("settlement_mode must be 'additional', 'rollover', 'bilateral_discharge' or "
                                           "'discharge' (not available); nothing was signed"))
    if settlement_mode == 'discharge':
        raise _discharge_refusal()


def check_offer_settlement(settlement_mode, supersedes_deal_id=None, pay_with=None, consideration=None,
                           require_target=True, supersedes_deal_ids=None):
    """What a new offer or counter-offer says about settlement, refused before anything is read or signed: discharge
    (settlement_mode_unavailable); supersedes_deal_id without settlement_mode 'rollover' or 'bilateral_discharge',
    supersedes_deal_ids without 'bilateral_discharge', and a rollover or bilateral discharge with pay_with or
    consideration (settlement_intent_conflict: neither names a payment issuer); a supersedes_deal_id that is not a deal
    id, supersedes_deal_ids that are not 2..8 slices {origin_id, amount} led by supersedes_deal_id
    (discharge_slices_problem; their sum is checked against the price in build_terms) and, with require_target, a
    rollover or bilateral discharge without a target (bad_arguments). require_target is True or False: any other value
    (None, 0, [], {}) is bad_arguments, so a flag is never read by truthiness (the JS checkOfferSettlement agrees)."""
    if not isinstance(require_target, bool):
        raise ValunError('bad_arguments', 'require_target is true or false; nothing was signed')
    check_settlement_mode(settlement_mode)
    if supersedes_deal_id is not None and settlement_mode not in _SUPERSEDING_MODES:
        raise _intent_conflict("supersedes_deal_id says these terms replace or pay off an earlier deal: set settlement_mode "
                               "'rollover' or 'bilateral_discharge', or leave supersedes_deal_id out",
                               settlement_mode or 'additional')
    if supersedes_deal_ids is not None and settlement_mode != 'bilateral_discharge':
        raise _intent_conflict("supersedes_deal_ids splits a bilateral discharge over several origin lots: set "
                               "settlement_mode 'bilateral_discharge', or leave supersedes_deal_ids out",
                               settlement_mode or 'additional')
    if settlement_mode not in _SUPERSEDING_MODES:
        return
    if pay_with is not None or consideration is not None:
        if settlement_mode == 'rollover':
            raise _intent_conflict('a rollover posts and passes no note, so it names no payment issuer: leave pay_with and '
                                   'consideration out', 'rollover')
        raise _intent_conflict("a bilateral discharge is paid with the payer's own note, which the two-party set-off cancels, "
                               'so it names no payment issuer: leave pay_with and consideration out', 'bilateral_discharge')
    if supersedes_deal_id is None:
        if require_target:
            raise ValunError('bad_arguments', _NO_ROLLOVER_TARGET if settlement_mode == 'rollover' else _NO_DISCHARGE_TARGET)
    elif not (isinstance(supersedes_deal_id, str) and
              (_DEAL_ID_RE if settlement_mode == 'rollover' else _SETTLEMENT_TARGET_ID_RE).fullmatch(supersedes_deal_id)):
        what = ('the deal id (vd_ + 16 hex) of the earlier deal the rollover replaces' if settlement_mode == 'rollover' else
                'the deal or honored guarantee call id (vd_ or vgc_ + 16 hex) whose debt the bilateral discharge pays off')
        raise ValunError('bad_arguments', f'supersedes_deal_id is {what}; nothing was signed')
    if supersedes_deal_ids is not None:
        if supersedes_deal_id is None:
            raise ValunError('bad_arguments', 'supersedes_deal_ids needs supersedes_deal_id too, naming its first slice '
                                              '(supersedes_deal_ids[0].origin_id); nothing was signed')
        why = discharge_slices_problem(supersedes_deal_ids, supersedes_deal_id)
        if why:
            raise ValunError('bad_arguments', f'{why}; nothing was signed')


def is_rollover(terms):
    """Do these terms say settlement_mode 'rollover'? For views; nothing is signed on this alone (settlement_of)."""
    return isinstance(terms, dict) and terms.get('settlement_mode') == 'rollover'


def is_bilateral_discharge(terms):
    """Do these terms say settlement_mode 'bilateral_discharge'? For views; nothing is signed on this alone (settlement_of)."""
    return isinstance(terms, dict) and terms.get('settlement_mode') == 'bilateral_discharge'


def settlement_of(terms):
    """(settlement_mode, supersedes_deal_id) as a deal's terms say it: ('additional', None) for terms without
    settlement_mode (or saying "additional"), ('rollover', 'vd_...') for a rollover, ('bilateral_discharge', 'vd_...') for
    a bilateral discharge. Terms that say anything else, a rollover or bilateral discharge that names no earlier deal or a
    payment issuer, or supersedes_deal_id without one are refused (bad_terms; settlement_mode_unavailable for discharge):
    nothing is signed for terms this client cannot read."""
    def bad(why):
        return ValunError('bad_terms', f'{why}; refusing to sign')
    if not isinstance(terms, dict):
        raise bad('the terms are not an object')
    if 'settlement_mode' not in terms or terms['settlement_mode'] == 'additional':
        if 'supersedes_deal_id' in terms:
            raise bad('the terms name supersedes_deal_id without settlement_mode "rollover" or "bilateral_discharge"')
        if 'supersedes_deal_ids' in terms:
            raise bad('the terms name supersedes_deal_ids without settlement_mode "bilateral_discharge"')
        return 'additional', None
    mode = terms['settlement_mode']
    if mode == 'discharge':
        raise _discharge_refusal()
    if mode not in _SUPERSEDING_MODES:
        raise bad('the terms name a settlement_mode this client does not know')
    label = 'a rollover' if mode == 'rollover' else 'a bilateral discharge'
    target = terms.get('supersedes_deal_id')
    if not (isinstance(target, str) and (_DEAL_ID_RE if mode == 'rollover' else _SETTLEMENT_TARGET_ID_RE).fullmatch(target)) or target == terms.get('deal_id'):
        what = 'earlier deal' if mode == 'rollover' else 'earlier deal or honored guarantee call'
        raise bad(f'the terms are {label} that names no {what} in supersedes_deal_id')
    price = terms.get('price')
    if 'payment_issuer' in terms or (isinstance(price, dict) and 'consideration' in price):
        raise bad(f'the terms are {label} that names a payment issuer, which {label} cannot have')
    if 'supersedes_deal_ids' in terms:
        if mode != 'bilateral_discharge':
            raise bad('the terms are a rollover that names supersedes_deal_ids, which only a bilateral discharge can have')
        amount = js_safe_int(price.get('amount')) if isinstance(price, dict) else None
        if amount is None:
            raise bad('the terms are a bilateral discharge split over origin lots with no whole price to split')
        why = discharge_slices_problem(terms['supersedes_deal_ids'], target, amount, terms.get('deal_id'))
        if why:
            raise bad(f'the terms are a bilateral discharge split over origin lots that this client cannot read ({why})')
    return mode, target


def discharge_slices_of(terms):
    """The origin lots a bilateral discharge pays off, as [{amount, origin_id}, ...] (WIRE-SPEC-W34 §2.1): its
    supersedes_deal_ids, or for a one-lot discharge the single slice {price.amount, supersedes_deal_id}. None for terms
    that are not a bilateral discharge. Terms settlement_of refuses are refused (bad_terms)."""
    mode, target = settlement_of(terms)
    if mode != 'bilateral_discharge':
        return None
    if 'supersedes_deal_ids' in terms:
        return _copy_slices(terms['supersedes_deal_ids'])
    return [{'amount': js_safe_int(terms['price'].get('amount')) if isinstance(terms.get('price'), dict) else None,
             'origin_id': target}]


def counter_settlement(their_terms, settlement_mode=None, supersedes_deal_id=None, pay_with=None, consideration=None):
    """(settlement_mode, supersedes_deal_id) a counter-offer to `their_terms` says: the arguments, and what they leave
    out from theirs. So a counter to a rollover or bilateral discharge stays one (never silently new debt) unless it says
    settlement_mode 'additional', and one that keeps it names no payment issuer (settlement_intent_conflict)."""
    check_offer_settlement(settlement_mode, supersedes_deal_id, pay_with, consideration, require_target=False)
    theirs, their_target = settlement_of(their_terms)
    eff = settlement_mode or theirs
    if eff not in _SUPERSEDING_MODES:
        return 'additional', None
    if pay_with is not None or consideration is not None:
        what = 'a rollover' if eff == 'rollover' else 'a bilateral discharge'
        raise _intent_conflict(f'their offer is {what}, which a counter keeps: it names no payment issuer. Leave pay_with '
                               "and consideration out, or say settlement_mode 'additional' (a new note: new debt)",
                               eff, their_target)
    target = supersedes_deal_id or their_target
    if target is None:
        raise ValunError('bad_arguments', _NO_ROLLOVER_TARGET if eff == 'rollover' else _NO_DISCHARGE_TARGET)
    check_offer_settlement(eff, target)
    return eff, target


def check_acceptance_intent(terms, settlement_mode=None, as_payee=False, supersedes_deal_id=None, pay_with=None):
    """Before an acceptance is signed (the server's assertSettlementIntent): a settlement_mode (or supersedes_deal_id)
    the caller states must be the terms', a rollover's payee must state 'rollover', and whoever accepts a bilateral
    discharge must state 'bilateral_discharge' (and leave pay_with out), so no one agrees to either mode by mistake
    (settlement_intent_conflict). Returns (mode, target) of the terms."""
    check_settlement_mode(settlement_mode)
    mode, target = settlement_of(terms)
    if pay_with is not None and (mode in _SUPERSEDING_MODES or settlement_mode in _SUPERSEDING_MODES):
        eff = mode if mode in _SUPERSEDING_MODES else settlement_mode
        why = ('a rollover posts and passes no note, so leave pay_with out' if eff == 'rollover' else
               "a bilateral discharge is paid with the payer's own note (cancelled by a two-party set-off), so leave pay_with out")
        raise _intent_conflict(why, eff, target)
    if settlement_mode is not None and settlement_mode != mode:
        raise _intent_conflict(f'your acceptance says settlement_mode "{settlement_mode}", but these terms are "{mode}"',
                               mode, target)
    if supersedes_deal_id is not None and supersedes_deal_id != target:
        what = (f'roll over deal {target}' if mode == 'rollover' else
                f'discharge {settlement_target_label(target)}' if mode == 'bilateral_discharge' else 'roll over no deal')
        raise _intent_conflict(f'your acceptance names another supersedes_deal_id than these terms, which {what}', mode, target)
    if as_payee and mode == 'rollover' and settlement_mode != 'rollover':
        raise _intent_conflict(f"these terms are a rollover of deal {target}: you get NO new note for this work ({target}'s "
                               "note stays what you are owed). To accept, use settlement_mode='rollover' (valun_respond "
                               "action='accept'), else decline or counter", mode, target)
    if mode == 'bilateral_discharge' and settlement_mode != 'bilateral_discharge':
        debt = 'its debt' if target.startswith('vgc_') else "that deal's debt"
        raise _intent_conflict(f"these terms are a bilateral discharge of {settlement_target_label(target)}: the note is cancelled against {debt} "
                               "by a two-party set-off, so neither side keeps it. To accept, use "
                               "settlement_mode='bilateral_discharge' (valun_respond action='accept'), else decline or counter",
                               mode, target)
    return mode, target


def _records_in(state, create=True):
    """state['records'] (created when absent, unless create is False: then {}); a value that is not a record refuses
    everything (R9: records_unreadable)."""
    r = state.get('records')
    if r is None:
        if not create:
            return {}
        r = state['records'] = {}
    if not isinstance(r, dict):
        raise ValunError('records_unreadable', "this profile's records cannot be read; nothing was signed")
    return r


def _issued_in(state, create=True):
    r = state.get('issued')
    if r is None:
        if not create:
            return {}
        r = state['issued'] = {}
    if not isinstance(r, dict):
        raise ValunError('records_unreadable', "this profile's record of the notes it issued cannot be read; nothing was signed")
    return r


def _pins_of(state):
    p = state.get('pins')
    return p if isinstance(p, dict) and p.get('tracker_nft_id') else None


def _pin_problem(pins, tracker_nft_id, denomination):
    if pins and (pins.get('tracker_nft_id') != tracker_nft_id or pins.get('denomination') != denomination):
        return ValunError('tracker_mismatch', (
            f'this Valun server names tracker {str(tracker_nft_id)[:16]}... and unit {str(denomination)[:22]}..., but this '
            f"profile is pinned to tracker {str(pins.get('tracker_nft_id'))[:16]}... and unit {str(pins.get('denomination'))[:22]}...; "
            'nothing was signed. Ask your owner.'), extra={'pinned': dict(pins)})
    return None


def _network_problem(network, info):
    """wrong_network unless GET /info (`info`) names `network`, the profile's own (Client.network: the pilot's for a
    profile enrolled before 0.5, which names none). A server that names another network, or none, does not serve the
    profile's: it knows neither its participant nor its key, and nothing is pinned or signed for it (the onboarding
    review). None when it names `network`."""
    net = info.get('network') if isinstance(info, dict) else None
    if net == network:
        return None
    shown = json.dumps(net, ensure_ascii=False)
    return ValunError('wrong_network', f'the server is on network {shown}, not {network}; nothing was signed')


def verify_note(issuer_pubkey, recipient_pubkey, total, timestamp, signature, tracker_nft_id, denomination):
    """Is `signature` the issuer's Basis signature over the note (issuer, recipient, total, timestamp) on this tracker
    and unit? Hex strings in; False for anything malformed."""
    try:
        msg = vb.note_message(bytes.fromhex(issuer_pubkey), bytes.fromhex(recipient_pubkey), total, timestamp,
                              bytes.fromhex(tracker_nft_id), denomination)
        return vb.verify(bytes.fromhex(signature), msg, bytes.fromhex(issuer_pubkey))
    except (ValueError, TypeError, AttributeError, OverflowError):
        return False


def consent_roles(policy):
    """The consent roles a local consent policy signs by itself, as the capability header names them: a subset of
    ('setoff', 'issuer', 'creditor', 'subrogation'), in that order (setoff also signs subrogations, fix inbox #139). An
    absent or malformed policy signs none (design 6.6)."""
    if not isinstance(policy, dict):
        return []
    return [role for flag, role in CONSENT_ROLES if policy.get(flag) is True]


def _authenticated_route(path):
    """Does the server authenticate the caller of this request path (every /pilot/v1 route but _PUBLIC_ROUTES and
    GET /participants/{id})? Only there does an agent's X-Valun-Features header reach the server's record of its
    roles."""
    route = path.split('?', 1)[0]
    return route.startswith('/pilot/v1/') and not any(route == r or route.startswith(r + '/') for r in _PUBLIC_ROUTES)


def _one_role(item):
    """The one role a GET /consents item gives this client (novation.ROLES), or None (no list, several, or unknown)."""
    roles = item.get('your_roles') if isinstance(item, dict) else None
    return roles[0] if isinstance(roles, list) and len(roles) == 1 and roles[0] in nv.ROLES else None


def _features_of(info):
    """The feature tags a GET /info answer lists: none when it has no `features` (v15, or circulation off); ['?'] when
    the list is malformed (features then count as advertised, and none is recognised)."""
    if not isinstance(info, dict):
        raise ValunError('bad_response', 'GET /info did not answer a JSON object')
    raw = info.get('features')
    if raw is None:
        return []
    if isinstance(raw, list) and all(isinstance(f, str) for f in raw):
        return list(raw)
    return ['?']


def _mandate_of(me):
    """The owner's mandate as GET /me shows it, with the agent's own recorded limits applied (effective_limits): the
    mandate side of R8. None when /me shows neither (every consent role is then off)."""
    if isinstance(me, dict):
        for k in ('effective_limits', 'mandate'):
            if isinstance(me.get(k), dict):
                return me[k]
    return None


def _verify_hex(pubkey_hex, msg, sig_hex):
    """novation.py's verifier: a Basis signature (hex) over msg (bytes) by pubkey_hex."""
    return vb.verify(bytes.fromhex(sig_hex), msg, bytes.fromhex(pubkey_hex))


def _text_signed(pubkey_hex, text, sig_hex):
    """Whether sig_hex is a Basis signature by pubkey_hex over the UTF-8 bytes of `text` (a Valun statement); False for
    anything malformed."""
    if not (_is_pubkey(pubkey_hex) and isinstance(sig_hex, str) and re.fullmatch(r'0[23][0-9a-f]{128}', sig_hex)):
        return False
    try:
        return vb.verify(bytes.fromhex(sig_hex), text.encode('utf-8'), bytes.fromhex(pubkey_hex)) is True
    except Exception:  # noqa: BLE001 - a verifier that fails accepts nothing
        return False


def _nat(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _is_pubkey(v):
    """A compressed public key as the directory lists it: 66 lowercase hex, starting 02 or 03."""
    return isinstance(v, str) and len(v) == 66 and v[:2] in ('02', '03') and all(c in '0123456789abcdef' for c in v)


def _seg(v):
    """A server-chosen id as one URL path segment (or query value)."""
    return urllib.parse.quote(str(v), safe='')


def _transient(e):
    """A failure to reach or be served by the server, not an answer about the request itself: try again later. An
    answer that is not JSON (bad_response, cause not_json: cut short, or a captive portal's or proxy's page) is one too
    (the 0.7.2 review: a consent's deal read answered so was refused at the server as deal_mismatch instead of waiting)."""
    return (e.code == 'unreachable' or (e.status is not None and (e.status >= 500 or e.status == 429))
            or (e.code == 'bad_response' and isinstance(e.extra, dict) and e.extra.get('cause') == 'not_json'))


# The transport (fix inbox #132; the muse tester report, 2026-11-17: Python's urllib saw RemoteDisconnected and
# IncompleteRead from valun.tech where curl and Node did not, and doctor called that "the server refused this agent").
# urllib raises a failure that comes before the request is done at the server (no address, a refused connection, a TLS
# handshake that failed, a connection cut while it was set up) as URLError, and one that comes after the request went
# out (closed with no answer: RemoteDisconnected; an answer cut short: IncompleteRead; a reset, or a read that timed
# out) as http.client's or the OS's own exception: the server may then have done the request. A read (SAFE_METHODS) is
# sent again after each of READ_RETRY_WAITS seconds when its answer was cut, when its connection was cut while it was
# set up (SETUP_CUT: a reset, or a TLS stream that ended; not a refused connection or an address that does not resolve,
# which a second try does not change), when its answer is not JSON, or when a proxy answered PROXY_STATUSES itself (no
# Valun error in its body). A write never is: its outcome is then unknown (extra outcome: unknown), also when a proxy
# answered it PROXY_STATUSES itself (http_error with that status, cause proxy_answered; fix inbox #148). Nor is a request
# whose answer did not come within the client's timeout (cause timed_out; the 0.7.2 review: three tries of a read to a
# busy server took three timeouts, tripled its load, and were reported as a network cut). What still fails is
# ValunError('unreachable') with extra cause (connection_cut: the server was reached and the connection was cut;
# timed_out: the request was sent and no answer came in time; not_connected: the server was not reached, a server URL
# that is not valid included) and transport_error (the exception's class), or ValunError('bad_response') with cause
# not_json (or too_large: MAX_ANSWER_BYTES); none of them has an HTTP status. Every request asks for a gzip answer (Fly's
# proxy then sends /ledger in about a quarter of the bytes), and an answer is decoded as its Content-Encoding says, an
# error answer too. Every try is a new ServerRequest, sent through the Client's own opener (server_opener), never one
# the process installed, and no redirect is followed: a 3xx is ValunError('redirected') (redirect_error), never sent on.
SAFE_METHODS = ('GET', 'HEAD')
READ_RETRY_WAITS = (0.5, 1.5)
PROXY_STATUSES = (502, 503, 504)
SETUP_CUT = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLEOFError, ssl.SSLZeroReturnError)
TIMED_OUT = (TimeoutError, socket.timeout)  # one class since Python 3.10: socket.timeout is TimeoutError
# A gzip answer is decoded to at most this many bytes (the 0.7.2 review: a small compressed body can expand about
# 1000:1, so a broken or hostile server or proxy could fill this machine's memory); one that expands further is
# bad_response, cause too_large. The public ledger, the largest answer, is under 1 MB today.
MAX_ANSWER_BYTES = 64 * 1024 * 1024


class AnswerTooLarge(Exception):
    """An answer that decodes to more than MAX_ANSWER_BYTES (Client.request raises it as bad_response, too_large)."""


class DestinationRefused(Exception):
    """A ServerRequest that urllib was about to send to another scheme, host or port than the configured server's,
    refused before it was sent that way (Client.request raises it as unreachable, cause not_connected). sent: whether an
    earlier pass of the same request may have gone out (a handler that opens a request again after an answer, as an
    embedding application's auth handler does), so that the words never say "nothing was sent" after a send."""

    def __init__(self, text, sent=False):
        super().__init__(text)
        self.sent = bool(sent)


class ServerRequest(urllib.request.Request):
    """A request to the configured Valun server, for one try only: Client.request builds a new one for every try.

    urllib's ProxyHandler rewrites the Request it sends through a proxy (Request.set_proxy). Sent a second time through
    an HTTPS proxy, the same Request carried its whole URL inside the tunnel, and a third time it went out as plain HTTP,
    tunnelled to the server's port 80, with its Authorization header (the agent's or the owner's token) in clear text:
    Python 3.10 to 3.14, through HTTPS_PROXY or the Windows system proxy (the 0.7.2 candidate's read retry; its staging
    test of 2026-11-18). As a guard, a ServerRequest goes through a proxy once: a second pass, or a pass that leaves an
    https request bound for another scheme or host than its own, raises DestinationRefused before it is sent that way.
    The token goes in an unredirected header (add_unredirected_header), which urllib never copies onto a redirect, and
    the Client's own opener follows no redirect (server_opener). Over plain http a token goes only to a server on this
    machine, which no proxy is used for, unless PLAIN_HTTP_ENV opts in (Client.request). went_out: a handler of that
    opener began to send it (_ServerHTTPHandler), so a later pass is refused as "not sent again"."""

    def __init__(self, url, *args, **kwargs):
        super().__init__(url, *args, **kwargs)
        self.origin = (self.type, self.host)      # the configured server's scheme and host[:port], as the URL names them
        self.proxied = False
        self.went_out = False

    def set_proxy(self, host, type):
        scheme, origin = self.origin
        if self.proxied:
            raise DestinationRefused(f'this request to {scheme}://{origin} was about to go through a proxy a second time, '
                                     "which would send it elsewhere (urllib rewrites a request it sends through a proxy)",
                                     sent=self.went_out)
        self.proxied = True
        super().set_proxy(host, type)
        if scheme == 'https' and (self.type != 'https' or self._tunnel_host != origin):
            raise DestinationRefused(f'the proxy settings would send this request to {self.type}://'
                                     f'{self._tunnel_host or self.host}, not to {scheme}://{origin}', sent=self.went_out)


# Plain http (the RC's review, transport-security plain-http-token-to-proxy and missed[0]): both clients sent the agent's
# and owner's tokens over plain http to whatever host an http:// server URL named, and through this machine's proxy
# (the 0.7.2 docs called plain http "a local server", which nothing checked). A token now goes over plain http only to a
# server on this machine (loopback_host), never through a proxy, unless the person running this client opts in with
# PLAIN_HTTP_ENV=1: Client.request otherwise refuses, before anything is sent (plain_http), every request that carries a
# token and every one whose answer carries one (SECRET_ROUTES: a join's owner token and enrollment code, an
# enrollment's agent token). A request without either (GET /info, the public directory) goes as before.
PLAIN_HTTP_ENV = 'VALUN_ALLOW_PLAIN_HTTP'
SECRET_ROUTES = ('/pilot/v1/join', '/pilot/v1/join-sandbox', '/pilot/v1/enroll')
# Codes Client.request raises before it sends anything: never an answer that was lost (answer_unread).
NOT_SENT_CODES = ('not_configured', 'plain_http', 'wrong_server')


def same_server(a, b):
    """Do two server URLs name one server: the same scheme, host, port and path (the host's case, the default port and
    trailing slashes aside), as audit.same_place reads them?"""
    def norm(u):
        p = urllib.parse.urlsplit(u.strip())
        port = p.port or {'http': 80, 'https': 443}.get(p.scheme.lower())
        return p.scheme.lower(), (p.hostname or '').lower(), port, p.path.rstrip('/')
    try:
        return isinstance(a, str) and isinstance(b, str) and norm(a) == norm(b)
    except ValueError:
        return False


# A profile's tokens belong to the server its participant joined (the RC's review, transport-security
# server-flag-sends-profile-tokens: any command's --server sent the agent token there, and config approvals the owner
# token, and doctor then reported that server's acceptance as this profile's). A FileStore knows the server its file
# names (profile_server); a joined profile's request that carries a token goes only there, whatever server the Client
# was given: ValunError('wrong_server'), nothing sent. `valun config server URL` moves a profile.
def profile_name_of(store):
    """The name `valun --profile NAME` gives the profile a FileStore's file is (its file in a 'profiles' folder), or None."""
    path = getattr(store, 'path', None)
    in_profiles = isinstance(path, str) and os.path.basename(os.path.dirname(os.path.abspath(path))) == 'profiles'
    name = os.path.splitext(os.path.basename(path))[0] if in_profiles else None
    return name if name and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', name) else None


def wrong_server_refusal(server, own, store=None):
    """The refusal of a joined profile's token to another server than its own (`own`): nothing was sent. An `own` that
    is not a server URL itself (server_problem: one with a user name and password, which 0.7.1's `valun config server`
    and join stored, or a hand edit) is refused in profile_server_refusal's words instead, which never repeat it (the
    RC's review, round 4, wrong-server-words-repeat-profile-server-password: these words and extra.profile_server
    printed it, its password included)."""
    why = server_problem(own)
    if why is not None:
        return profile_server_refusal(own, why, store)
    name = profile_name_of(store)
    move = (f'`valun --profile {name} config server {server}`' if name
            and re.fullmatch(r'[A-Za-z0-9_.:/\[\]-]{1,300}', server) else '`valun config server URL`, in this profile')
    return ValunError('wrong_server', f"this profile's participant is on {own}, so its tokens go only there: {server} is "
                      'another server, and nothing was sent to it. Run this without --server, or, if the profile has '
                      f'moved to {server}, set that first: {move}', None,
                      {'cause': 'wrong_server', 'profile_server': own, 'server': server})


def plain_http_allowed():
    """Has the person running this client opted in to tokens over plain http to another machine (PLAIN_HTTP_ENV=1)?"""
    return os.environ.get(PLAIN_HTTP_ENV, '').strip() == '1'


def https_of(server):
    """The https:// address of an http:// server URL, as its words suggest it: the same host (and a port that is not
    80), path kept. None for anything else."""
    try:
        u = urllib.parse.urlsplit(server)
        host, port = u.hostname, u.port
    except (ValueError, TypeError):
        return None
    shown = f'[{host}]' if isinstance(host, str) and ':' in host else host
    if u.scheme.lower() != 'http' or not host or origin_of(f'https://{shown}') is None:
        return None
    return f'https://{shown}' + (f':{port}' if port not in (None, 80) else '') + (u.path.rstrip('/') or '')


# A server URL is absolute: http:// or https://, a host (a host name or an IP address), an optional port and path, and
# no user name or password, query or fragment. Anything else is refused before anything is sent, naming the setting it
# came from (the RC's review, round 3, transport-security js-hostless-server-url-bypasses-both-guards: a server with no
# host, such as 'http://', is not a URL on its own, so neither of the JS client's guards judged it, but `server + path`
# was one, whose host was the path's first segment: 'http:' + '/pilot/v1/me' is http://pilot/v1/me, and the agent's
# token went in clear text to whatever the name 'pilot' reached; `valun config server http://` stored 'http:').
EXAMPLE_SERVER = 'https://valun.tech'
_HOST_NAME = re.compile(r'[A-Za-z0-9._~-]+')


def _fetch_ipv4_host_ok(host):
    """WHATWG's numeric-host rule: fetch parses a name ending in a number as IPv4.

    urllib accepts names such as example.123 and 09 that fetch refuses. Keep the
    legacy decimal/octal/hex and shortened IPv4 forms that both transports accept.
    """
    parts = host.split('.')
    if len(parts) > 1 and parts[-1] == '':
        parts.pop()

    def number(s):
        radix, digits = (16, s[2:]) if s.lower().startswith('0x') else (8, s[1:]) if len(s) > 1 and s[0] == '0' else (10, s)
        if not digits:
            return 0 if s else None
        allowed = '0123456789abcdef'[:radix]
        if len(digits) > 32 or any(c.lower() not in allowed for c in digits):
            return None
        return int(digits, radix)

    last = parts[-1]
    if not (last.isascii() and last.isdigit()) and number(last) is None:
        return True
    values = [number(p) for p in parts]
    return (len(parts) <= 4 and all(v is not None for v in values)
            and all(v <= 255 for v in values[:-1]) and values[-1] < 256 ** (5 - len(parts)))
SERVER_USERINFO = 'has a user name or password (before an @), which a server URL never carries, so it is not repeated here'
_SERVER_HOST = 'has a host that is not a host name (letters, digits, dots, hyphens and underscores) or an IP address'


def server_problem(server):
    """Why `server` is not a Valun server URL, in words that follow the setting as shown_server() names it ('"http:" has
    no host'), or None for one: scheme://host[:port][/path], the scheme http or https (any case), the host a name of
    letters, digits, dots, hyphens and underscores (a name outside ASCII in its xn-- form) or an IP address (IPv6 in
    brackets), the port a number from 1 to 65535, and no user name or password, query, fragment, space, backslash or
    control character. The JS client's serverProblem() reads it the same way."""
    if not isinstance(server, str):
        return 'is not text'
    if not server:
        return 'is empty'
    if '\\' in server or any(c.isspace() or not c.isprintable() for c in server):
        return 'has a space, a backslash or a control character in it'
    m = re.fullmatch(r'([A-Za-z][A-Za-z0-9+.-]*):(.*)', server, re.S)
    scheme, rest = (m[1].lower(), m[2]) if m else (None, '')
    if scheme not in ('http', 'https'):
        return ('is not an http:// or https:// URL' if scheme is not None and rest.startswith('//')
                else 'has no scheme (a server URL starts with https://)')
    if not rest.startswith('//'):
        return 'has no host'
    authority = re.split(r'[/?#]', rest[2:], maxsplit=1)[0]
    if '@' in authority:
        return SERVER_USERINFO
    if '?' in server or '#' in server:
        return 'has a query or a fragment (? or #), which a server URL never carries'
    host, port = authority, ''
    if authority.startswith('['):                   # an IPv6 address, [::1]
        end = authority.find(']')
        if end < 0:
            return _SERVER_HOST
        host, after = authority[:end + 1], authority[end + 1:]
        if after and not after.startswith(':'):
            return _SERVER_HOST
        port = after[1:]
    elif ':' in authority:
        host, port = authority.split(':', 1)
    if not host:
        return 'has no host'
    if host.startswith('['):
        try:
            ipaddress.IPv6Address(host[1:-1])
            good = '%' not in host                  # no zone (fe80::1%eth0): fetch reads none
        except ValueError:
            good = False
    else:
        good = bool(_HOST_NAME.fullmatch(host))
    if not good:
        return _SERVER_HOST
    if port and not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        return 'has a port that is not a number from 1 to 65535'
    if not host.startswith('[') and not _fetch_ipv4_host_ok(host):
        return 'has a host or port that is not valid'
    try:
        urllib.parse.urlsplit(server).port          # as urllib reads it too
    except ValueError:
        return 'has a host or port that is not valid'
    return None


def shown_server(server):
    """A server setting as an error names it: in double quotes (json.dumps: control characters and characters outside
    ASCII escaped), at most 120 characters; 'it' for one with an @ in it, which may carry a password."""
    if not isinstance(server, str) or '@' in server:
        return 'it'
    return json.dumps(server if len(server) <= 120 else server[:117] + '...')


def server_refusal(server, setting, why, fix=''):
    """The refusal of a server setting server_problem refuses (`why`), naming the `setting` it came from ('--server',
    "This profile's server") and how to correct it (`fix`, a sentence or ''): unreachable, cause not_connected, as a
    URL urllib cannot send to (_bad_url). Nothing was sent."""
    return ValunError('unreachable', f'{setting} must be an http(s) URL with a host, such as {EXAMPLE_SERVER}: '
                      f'{shown_server(server)} {why}. Nothing was sent.' + (f' {fix}' if fix else ''), None,
                      {'cause': 'not_connected', 'transport_error': 'ValueError', 'setting': setting})


def profile_server_refusal(server, why, store=None):
    """server_refusal for a profile's own server (its file's "server") that server_problem refuses (`why`), with the
    command that sets it again when the profile's name is known (profile_name_of)."""
    name = profile_name_of(store)
    return server_refusal(server, "This profile's server", why,
                          f'Set it again: `valun --profile {name} config server URL`.' if name else '')


def plain_http_refusal(server):
    """The refusal of a request to a plain-http server on another machine that carries a token, or whose answer does,
    when PLAIN_HTTP_ENV is not set (Client.request): nothing was sent."""
    https = https_of(server)
    return ValunError('plain_http', f'{server} is plain http on another machine, so this client sends it no token, nor '
                      'a join or an enrollment, whose answers carry one: over plain http a token crosses the network in '
                      'clear text, for anyone on the way to read and use. Nothing was sent. Use its https:// address'
                      + (f' ({https})' if https else '') + f', or, only on a network you trust, set {PLAIN_HTTP_ENV}=1 to '
                      'send tokens over plain http anyway', None, {'cause': 'plain_http', 'opt_in': PLAIN_HTTP_ENV})


def loopback_host(host):
    """Is `host` (a URL's host name: an IPv6 literal with or without its brackets, any case) this machine itself:
    127.0.0.0/8, ::1 (an IPv4-mapped 127.x too) or the name localhost exactly? A request to it never goes through a
    proxy, and may carry a token over plain http (Client.request). Not 'localhost.' with a final dot (the RC's review,
    round 3, transport-security localhost-trailing-dot-resolved-by-dns): that is a name glibc looks up in DNS, not in
    /etc/hosts, so it may be any machine the DNS server names, and the token went there in clear text."""
    if not isinstance(host, str) or not host:
        return False
    h = host.strip().lower()
    if h.startswith('[') and h.endswith(']'):
        h = h[1:-1]
    if h == 'localhost':
        return True
    try:
        ip = ipaddress.ip_address(h.split('%', 1)[0])          # an IPv6 zone (%eth0) names no other host
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def tls_context():
    """The TLS settings of every request a Client sends: the server's certificate verified against the CAs this machine
    trusts (and those SSL_CERT_FILE or SSL_CERT_DIR name), its host name checked (ssl.create_default_context). Never
    what a process set as ssl._create_default_https_context (the RC's review: the common workaround of an unverified
    context there sent the agent token to a server whose certificate this machine does not trust)."""
    return ssl.create_default_context()


class ProxyRefused(Exception):
    """This machine's proxy setting for a request, refused before anything was sent (proxy_refusal; Client.request
    raises it as unreachable, cause not_connected, transport_error ProxyRefused). Its text never quotes the setting."""


class Unsendable(Exception):
    """A ValueError that urllib or http.client raised for a request before sending it (a host name Python cannot encode,
    a header value it refuses): Client.request raises it as unreachable, cause not_connected, without its words, which
    may quote a URL with its user and password (the RC's review, round 3)."""


def proxy_refusal(proxy, scheme):
    """Why this machine's proxy setting `proxy` for `scheme` requests is refused before anything is sent through it, in
    words that name its scheme only (never its address, user or password: doctor's output goes into tester reports), or
    None to use it (the RC's review, round 3):
    - a setting urllib cannot read as a proxy URL (one slash after its scheme, say: urllib's ValueError quotes the whole
      URL, its user and password included, and 0.7.1 and the RC printed it);
    - for an https request, an https:// proxy URL with a user and password: urllib reaches every proxy without TLS (its
      CONNECT, with Proxy-Authorization, in clear text), so they would cross the network to the proxy in clear text,
      although its URL says https (Node reaches such a proxy over TLS). The agent's token stays inside the TLS to the
      server either way, and one without a user and password is used as before."""
    name = f'{scheme.upper()}_PROXY'
    parse = getattr(urllib.request, '_parse_proxy', None)
    if parse is None:
        return None
    try:
        proxy_type, user, password, _hostport = parse(proxy)
    except ValueError:
        return (f"this machine's proxy setting for {scheme} is not a URL Python can use (check {name}, or the system's "
                'proxy settings)')
    if scheme == 'https' and (proxy_type or '').lower() == 'https' and user and password:
        return ("this machine's proxy setting for https is an https:// proxy URL with a user and password (check "
                f"{name}, or the system's proxy settings), and Python reaches a proxy without TLS, so they would cross "
                'the network to it in clear text')
    return None


class _ServerProxyHandler(urllib.request.ProxyHandler):
    """This machine's proxy settings (urllib.request.getproxies(): the environment, else Windows Internet Settings or
    macOS System Settings), as urllib applies them, except to a server on this machine (loopback_host), which is always
    reached directly: through a proxy, its plain http would carry the token to the proxy in clear text (the RC's review:
    urllib's '<local>' bypass of the Windows system proxy does not cover 127.0.0.1, and NO_PROXY rarely names it). A
    setting proxy_refusal refuses is ProxyRefused, before anything is sent (a host the settings bypass goes directly)."""

    def proxy_open(self, req, proxy, type):
        if loopback_host(urllib.parse.urlsplit(req.full_url).hostname):
            return None
        if req.host and urllib.request.proxy_bypass(req.host):
            return None
        refusal = proxy_refusal(proxy, type)
        if refusal is not None:
            raise ProxyRefused(refusal)
        return super().proxy_open(req, proxy, type)


def _went_out(req):
    """Mark a ServerRequest as having begun to go out (DestinationRefused then says it was not sent again)."""
    if isinstance(req, ServerRequest):
        req.went_out = True


# Dual-stack Happy Eyeballs (WIRE-SPEC-W39 3.1; RFC 8305). http.client connects with socket.create_connection, which tries
# a host's addresses one after another: on a Windows machine whose ISP's IPv6 route drops SYNs, each AAAA address took
# 21 s to fail before IPv4 was tried, 84 s for valun.tech, which answers in 47 ms over IPv4 (the Wave 39 rehearsal).
# happy_eyeballs_connect races the two families instead: the first attempt goes to the address getaddrinfo lists first,
# the next to the other family's first HAPPY_EYEBALLS_DELAY_S later (at once when an attempt fails), and so on in turn,
# with at most HAPPY_EYEBALLS_MAX_PENDING attempts open at once; the first to connect wins and every other is closed.
# A host with addresses of one family only is connected by socket.create_connection, as before. A process that replaced
# socket.create_connection is never bypassed: the call goes to its replacement as it is (scripts/gh_action_runner.py's
# install_socket_guard, which blocks every socket and name lookup, raises NetworkBlocked on the first call; a test's
# fake answers it).
_STDLIB_CREATE_CONNECTION = socket.create_connection
HAPPY_EYEBALLS_DELAY_S = 0.25
HAPPY_EYEBALLS_MAX_PENDING = 16     # well under select()'s FD_SETSIZE (64 in Windows' C headers, 512 in CPython's build)
_CONNECTING = frozenset(c for c in (errno.EINPROGRESS, errno.EWOULDBLOCK, getattr(errno, 'WSAEWOULDBLOCK', None),
                                    getattr(errno, 'WSAEINPROGRESS', None)) if c is not None)


def _connect_error(code):
    """The OSError a blocking connect raises for error `code` (connect_ex's, or SO_ERROR's), its subclass and words as
    the system gives them: ConnectionRefusedError for ECONNREFUSED, and on Windows the Winsock message of the code."""
    if os.name == 'nt':
        try:
            import ctypes
            return OSError(code, ctypes.FormatError(code).strip(), None, code)
        except (ImportError, AttributeError, OSError, ValueError):
            pass
    return OSError(code, os.strerror(code))


def happy_eyeballs_connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None,
                           delay=HAPPY_EYEBALLS_DELAY_S):
    """socket.create_connection((host, port), timeout, source_address) for a host with both IPv6 and IPv4 addresses,
    racing them (see above): the connected socket, blocking with `timeout` as create_connection leaves it (the default
    timeout, socket.getdefaulttimeout(), when none is given). `timeout` bounds the whole race: TimeoutError('timed out')
    once it passes with no attempt connected, else, when every attempt failed, the last failure (ConnectionRefusedError,
    ...), as create_connection raises them. Every socket but the one returned is closed, whatever happens."""
    if socket.create_connection is not _STDLIB_CREATE_CONNECTION:
        return socket.create_connection(address, timeout, source_address)
    host, port = address
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise OSError('getaddrinfo returns an empty list')
    v6 = [i for i in infos if i[0] == socket.AF_INET6]
    v4 = [i for i in infos if i[0] == socket.AF_INET]
    if not v6 or not v4:
        return socket.create_connection(address, timeout, source_address)
    # Alternate the families, starting with the one the system prefers (getaddrinfo's first: IPv6, unless this machine
    # is set to prefer IPv4); the longer list's tail, then any address of another family, follow.
    lead, other = (v4, v6) if infos[0][0] == socket.AF_INET else (v6, v4)
    order = [i for pair in itertools.zip_longest(lead, other) for i in pair if i is not None]
    order += [i for i in infos if i[0] not in (socket.AF_INET, socket.AF_INET6)]
    limit = socket.getdefaulttimeout() if timeout is socket._GLOBAL_DEFAULT_TIMEOUT else timeout
    now = _systime.monotonic()
    deadline = None if limit is None else now + limit
    pending, last_err, nxt, launch_at = {}, None, 0, now
    try:
        while True:
            now = _systime.monotonic()
            if deadline is not None and now >= deadline:
                raise TimeoutError('timed out') from last_err
            while nxt < len(order) and len(pending) < HAPPY_EYEBALLS_MAX_PENDING and (now >= launch_at or not pending):
                family, kind, proto, _name, sockaddr = order[nxt]
                nxt += 1
                launch_at = now + delay
                s = code = None
                try:
                    s = socket.socket(family, kind, proto)
                    s.setblocking(False)
                    if source_address:
                        s.bind(source_address)
                    code = s.connect_ex(sockaddr)
                except OSError as e:
                    last_err = e
                if code == 0:                   # connected at once (this machine itself, on some systems)
                    pending[s] = sockaddr
                    return _connected(pending, s, timeout)
                if code in _CONNECTING:
                    pending[s] = sockaddr
                    continue
                if code is not None:
                    last_err = _connect_error(code)
                if s is not None:
                    s.close()
                launch_at = now                 # it failed at once: the next attempt starts now
            if not pending:
                if nxt >= len(order):
                    break
                continue
            wait = None if deadline is None else deadline - now
            if nxt < len(order) and len(pending) < HAPPY_EYEBALLS_MAX_PENDING:
                wait = max(0.0, launch_at - now) if wait is None else min(wait, max(0.0, launch_at - now))
            watched = list(pending)
            try:
                _r, w, x = select.select([], watched, watched, wait)
            except ValueError:
                # A descriptor above select()'s FD_SETSIZE (a POSIX process with over 1,024 files open): connect one
                # address after another, as http.client did before.
                for s in watched:
                    del pending[s]
                    s.close()
                return _STDLIB_CREATE_CONNECTION(address, timeout, source_address)
            for s in watched:
                if s not in w and s not in x:
                    continue
                try:
                    code = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                except OSError as e:
                    code, last_err = None, e
                if s in w and s not in x and code == 0:
                    return _connected(pending, s, timeout)
                if code:
                    last_err = _connect_error(code)
                elif code == 0:
                    last_err = OSError(f'the connection to {pending[s][0]} failed')
                del pending[s]
                s.close()
                launch_at = _systime.monotonic()    # an attempt failed: the next one starts now
        raise last_err if last_err is not None else OSError(f'no address of {host} could be connected')
    finally:
        for s in list(pending):
            s.close()


def _connected(pending, s, timeout):
    """The race's winner `s`, taken out of `pending` (whose other sockets the caller closes) and made blocking again,
    with `timeout` as socket.create_connection sets it."""
    del pending[s]
    try:
        s.settimeout(socket.getdefaulttimeout() if timeout is socket._GLOBAL_DEFAULT_TIMEOUT else timeout)
    except BaseException:
        s.close()
        raise
    return s


class _NoCloseMixin:
    """Omit CPython urllib's injected `Connection: close` (#248), while still closing the socket once read; connect with
    happy_eyeballs_connect (WIRE-SPEC-W39 3.1), never one address family after the other."""

    def do_open(self, http_class, req, **http_conn_args):
        want_conn = req.has_header('Connection')
        holder = []

        class _NoCloseConn(http_class):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._create_connection = happy_eyeballs_connect
                holder.append(self)

            def request(self, method, url, body=None, headers={}, *, encode_chunked=False):
                if not want_conn:
                    headers = {k: v for k, v in headers.items() if k.lower() != 'connection'}
                return super().request(method, url, body=body, headers=headers, encode_chunked=encode_chunked)

        try:
            resp = super().do_open(_NoCloseConn, req, **http_conn_args)
        except BaseException:
            if holder:
                with contextlib.suppress(Exception):
                    holder[-1].close()
            raise
        if holder:
            conn = holder[-1]
            orig_close = resp.close

            def close_all():
                try:
                    orig_close()
                finally:
                    with contextlib.suppress(Exception):
                        conn.close()

            resp.close = close_all
        return resp


class _ServerHTTPHandler(_NoCloseMixin, urllib.request.HTTPHandler):
    def http_open(self, req):
        _went_out(req)
        return super().http_open(req)


class _ServerHTTPSHandler(_NoCloseMixin, urllib.request.HTTPSHandler):
    def https_open(self, req):
        _went_out(req)
        return super().https_open(req)


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Follows no redirect, as the JS client's fetch does (redirect: 'error'): urllib's own handler sends a request on to
    whatever http, https or ftp address a 301 to 308 names (0.7.1 with the token; the RC without it, returning the
    other origin's answer as the server's, a POST answered 301, 302 or 303 sent on as a GET, and with the proxy's
    credentials). The 3xx goes on to HTTPDefaultErrorHandler, which raises it as the HTTPError it is, and
    Client.request raises redirect_error for it."""

    def http_error_302(self, req, fp, code, msg, headers):
        return None
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def server_opener():
    """The opener a Client sends every request through, its own (Client._open), so that nothing a process set for
    urllib applies to a request that carries a token (the RC's review): not the opener urllib.request.install_opener
    installed, whose handlers could send a request again after an answer, or unverified (an embedding application's
    auth handler made the RC say "nothing was sent" after the token had reached the proxy), nor
    ssl._create_default_https_context. Its handlers: this machine's proxy settings, never for a server on this machine
    (_ServerProxyHandler); http and https, with tls_context(); HTTP errors raised as HTTPError; and no redirect
    followed (_RefuseRedirects)."""
    opener = urllib.request.OpenerDirector()
    for handler in (_ServerProxyHandler(urllib.request.getproxies()), urllib.request.UnknownHandler(),
                    _ServerHTTPHandler(), _ServerHTTPSHandler(context=tls_context()),
                    urllib.request.HTTPDefaultErrorHandler(), _RefuseRedirects(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def size_text(n):
    """A number of bytes in words: '64 MB' for whole megabytes, else '1000 bytes'."""
    mb = 1024 * 1024
    return f'{n // mb} MB' if n >= mb and n % mb == 0 else f'{n} bytes'


def _gunzip(raw, limit):
    """The gzip members of `raw`, decoded, as gzip.decompress decodes them (concatenated members, NUL padding after
    them), but never more than `limit` bytes: AnswerTooLarge past it. A stream that ends before its end marker, or does
    not decode, was cut short (IncompleteRead)."""
    out, size, data = [], 0, raw
    try:
        while True:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            part = d.decompress(data, limit - size + 1)
            size += len(part)
            if size > limit:
                raise AnswerTooLarge(limit)
            out.append(part)
            if not d.eof:
                raise http.client.IncompleteRead(raw)
            data = d.unused_data.lstrip(b'\x00')
            if not data:
                return b''.join(out)
    except zlib.error:
        raise http.client.IncompleteRead(raw) from None


def _decoded(raw, headers, limit=None):
    """An answer's bytes as the server wrote them: gzip-decoded when its Content-Encoding says gzip, to at most `limit`
    bytes (MAX_ANSWER_BYTES; AnswerTooLarge past it). A compressed answer that does not decode was cut short
    (IncompleteRead)."""
    try:
        enc = headers.get('Content-Encoding') if headers is not None else None
    except Exception:  # noqa: BLE001 - headers of another shape: none named
        enc = None
    if not isinstance(enc, str) or enc.strip().lower() not in ('gzip', 'x-gzip') or not raw:
        return raw
    return _gunzip(raw, MAX_ANSWER_BYTES if limit is None else limit)


def _read_answer(resp, limit=None):
    """Read `resp`, salvaging complete gzip members if the edge proxy cut only the trailing chunk (#248)."""
    headers = getattr(resp, 'headers', None)
    try:
        raw = resp.read()
    except http.client.IncompleteRead as err:
        try:
            enc = headers.get('Content-Encoding') if headers is not None else None
        except Exception:  # noqa: BLE001
            enc = None
        if isinstance(enc, str) and enc.strip().lower() in ('gzip', 'x-gzip') and err.partial:
            return _gunzip(err.partial, MAX_ANSWER_BYTES if limit is None else limit)
        raise
    return _decoded(raw, headers, limit)


def _error_words(err):
    """An exception as the words of a transport failure: 'RemoteDisconnected: Remote end closed connection without
    response', 'IncompleteRead(4337 bytes read)' (its words name its class already), or the class alone."""
    if isinstance(err, str):
        return err
    name, text = type(err).__name__, str(err).strip()
    return text if text.startswith(name) else f'{name}: {text}' if text else name


# What every failure of a write whose answer was not read ends with (its outcome is unknown). A caller with nothing it
# could read first leaves it out (unsent_words): a join, whose answer held the only owner token.
WRITE_SENT = '. The request was sent, so the server may have done it: read what it holds before sending it again'


def unsent_words(e):
    """said_error(e) without WRITE_SENT: what failed, for a caller that has nothing to read before it sends again."""
    return said_error(e).replace(WRITE_SENT, '')


def transport_text(server, method, err, sent, tries):
    """What a transport failure was, in words that say where it happened and what it means for the request: `sent`, the
    request went out and its answer was cut; else the server was not reached."""
    times = f' ({tries} tries)' if tries > 1 else ''
    if not sent:
        return f'cannot reach {server}: {_error_words(err)}{times}'
    text = f'the connection to {server} was cut before its whole answer arrived ({_error_words(err)}){times}'
    if method in SAFE_METHODS:
        return text + ('. The server was reached, so this is the network between this machine and the server (or a '
                       'proxy, VPN or antivirus on it), not a refusal: try again')
    return text + WRITE_SENT


def timeout_text(server, method, err, timeout):
    """A request that was sent and whose answer did not come within the client's `timeout` (seconds), in words: the
    server may be busy (not a cut connection, and not a refusal); for a write, the server may have done it."""
    within = f' within {timeout:g} s' if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) else ''
    text = f'{server} did not answer{within} ({_error_words(err)})'
    if method in SAFE_METHODS:
        return text + (': it may be busy, or something between this machine and the server held the answer, not a '
                       'refusal: try again in a minute')
    return text + WRITE_SENT


def _bad_url(server, err):
    """A server URL urllib or http.client cannot send to (no scheme, a port that is not a number) as the failure it is:
    unreachable, cause not_connected (nothing was sent), with the parser's words (the 0.7.2 review: 0.7.2's first RC
    retried it and called it a cut connection)."""
    return ValunError('unreachable', f'cannot reach {server}: it is not a valid server URL ({_error_words(err)})', None,
                      {'cause': 'not_connected', 'transport_error': type(err).__name__})


def origin_of(url, base=None):
    """The scheme://host[:port] an http or https URL names (one relative to `base` against it), lower case and without
    its default port: what this client shows of an address a server's answer names (its path and query may carry
    anything). None for anything else, or a host name that is not plain letters, digits, dots and dashes or an IP."""
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        u = urllib.parse.urlsplit(urllib.parse.urljoin(base, url.strip()) if base else url.strip())
        host, port = u.hostname, u.port
    except (ValueError, TypeError):
        return None
    scheme = (u.scheme or '').lower()
    if scheme not in ('http', 'https') or not isinstance(host, str):
        return None
    if not (re.fullmatch(r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?', host) and len(host) <= 253
            or (':' in host and re.fullmatch(r'[0-9a-f:.]{2,45}', host))):
        return None
    shown = f'[{host}]' if ':' in host else host
    return f'{scheme}://{shown}' + (f':{port}' if port is not None and port != {'http': 80, 'https': 443}[scheme] else '')


# A 3xx answer (the RC's review: Python followed it, without the token, and took the other origin's answer for the
# server's; doctor then called the 401 that came back a refusal of this agent). A Client's own opener follows no
# redirect, and this is what it says: where the redirect pointed (scheme://host only), and that nothing was done.
REDIRECT_WHY = ("Valun's API sends no redirect itself: something at that address answered in its place, such as a host "
                'that moves http:// to https://, a server that moved, or a captive portal or proxy')


def redirect_error(server, code, location):
    """The error a redirect is (code redirected, the 3xx as its status): `location`, the scheme://host it pointed to
    (origin_of), or None when it named none this client could read."""
    where = f' to {location}' if location else ''
    return ValunError('redirected', f'{server} answered with a redirect (HTTP {code}){where}. This client follows no '
                      f'redirect, so nothing was done ({REDIRECT_WHY})', code,
                      {'cause': 'redirect', 'location': location, 'http_status': code})


def transport_cut(e):
    """Is `e` a transport failure after the request reached the server, as Client.request raises it once its tries are
    done: a cut connection (connection_cut), no answer within the timeout (timed_out), or an answer that is not JSON
    (not_json) or too large to read (too_large)? Not a refusal: doctor and the CLI say so, and a join that failed so may
    have been done (cmd_join)."""
    return isinstance(e, ValunError) and e.status is None and (
        (e.code == 'unreachable' and e.extra.get('cause') in ('connection_cut', 'timed_out'))
        or (e.code == 'bad_response' and e.extra.get('cause') in ('not_json', 'too_large')))


# An enrollment whose answer is lost (the tester report, 2026-11-17): 0.7.1 generated the agent's key in memory
# only and saved it with the agent token from the answer, so an answer lost after the server registered the key lost
# both, and left a participant whose registered key nobody holds (its owner had to revoke it for a new code).
# Client.enroll now saves the key in the profile before it sends the request (PENDING_ENROLLMENT_KEY), and sends the
# same request again while no answer is read.
ENROLL_TRIES = 3                    # the request, and up to two more, the same, while no answer is read
ENROLL_RETRY_S = (1.0, 3.0)         # the waits before the second and the third
PENDING_ENROLLMENT_KEY = 'pending_enrollment'
# Wave 32 red team, RT32-04: `valun key rotate` keeps the new agent key and a nonce of its own in the profile before it
# revokes the old key: {participant_id, pubkey, secret, rotation_nonce, since} (rotation_intent_of). Its secret and nonce
# are sealed in the OS keychain where the profile keeps its secrets (keychain.SLOTS).
ROTATION_INTENT_KEY = 'rotation_intent'
KEPT_AT_ENROLL = (PENDING_ENROLLMENT_KEY, 'server', 'network',     # what Client.enroll writes before it sends
                  # Wave 32: and where it keeps the secrets (Client.secret_storage, keychain.adopt), taken back with them
                  'secret_storage', 'signing_key_ref', 'agent_token_ref')
# Bookkeeping a save adds that no state given to it holds (keychain.stage: the generation's revision, the names it
# retired, and the names of the top-level secrets, which each new generation renames): never a difference between two
# profiles
_SAVE_BOOKKEEPING = ('keychain_rev', 'keychain_retired', 'signing_key_ref', 'agent_token_ref')
_PID_RE = re.compile(r'vp_[0-9a-f]{12}')


def answer_unread(e):
    """Did a request fail without the server's answer being read, so that the server may or may not have done it? A
    connection that broke or timed out once the request was sent (Client.request raises it as unreachable with cause
    connection_cut or timed_out; a request sent another way may raise http.client's RemoteDisconnected and
    IncompleteRead, and TimeoutError, as they are), an answer whose body did not arrive whole (not JSON), the server not reached
    (unreachable), a 5xx (a proxy's answer about an app that may have done it), or another ValunError with no HTTP
    status, but for NOT_SENT_CODES (not_configured, plain_http), raised before anything is sent. A 4xx, or a redirect,
    is the answer of what the server URL names."""
    if isinstance(e, ValunError):
        return e.code not in NOT_SENT_CODES and (e.status is None or e.status >= 500)
    return isinstance(e, (OSError, http.client.HTTPException, ValueError))


def not_reached(e):
    """Did a request fail before it reached the server, so that the server cannot have done it: refused before it was
    sent (NOT_SENT_CODES), or unreachable with cause not_connected (no address, a refused connection, a TLS handshake
    that failed, a server URL or a proxy setting that cannot be used; urllib's URLError)? Never a cut connection, a
    timeout or an answer that was not read (the server may have done those), nor an exception that is not this
    client's own (False: not known)."""
    if not isinstance(e, ValunError):
        return False
    if e.code in NOT_SENT_CODES:
        return True
    return (e.code == 'unreachable' and e.status is None and isinstance(e.extra, dict)
            and e.extra.get('cause') == 'not_connected')


# Fix inbox #148 (the first-tester readiness assessment of 2026-11-18): when the answer to a commitment (a proposal, a
# counter-offer, an acceptance) was lost, 0.7.1 said internal_error, and the natural retry made a second commitment (two
# held offers; with approvals none, two agreed deals). The client never sends a write again (#132). It reads the deal it
# signed instead (Client._commit): GET /pilot/v1/deals/{deal_id}. When the server holds what was signed (holds_offer: a
# version of the deal, or the counter-offer that waits for this agent's owner, with the signed terms' hash;
# holds_acceptance: this agent's acceptance, by its signature), that deal view is the answer, as it would have come, with
# read_back {deal_id, kind, found: True, error, cause}: what was lost. Otherwise the error itself is raised again, its
# extra naming read_back {deal_id, kind, found: False} (the server did not hold it when read right after: it may not have
# arrived, or the server may still be working on it, so its outcome stays unknown) or {..., found: None, read_error}
# (that read failed too). The server refuses a reused deal id (409 duplicate), and a second counter-offer or acceptance
# of an offer that has one, so only a NEW proposal (a new deal id) could double one: what to read first says so.
READ_BACK_KINDS = ('propose', 'counter', 'accept')
# The server's 5xx answers that say nothing was recorded (PROTOCOL.md 6 and 14: 503 signer_unavailable, "retry the same
# signed request"): never read back. Any other 5xx may come after the server acted (502 "internal error" once its state
# changed, or a tracker read of the deal view that answers it), so its outcome is not known.
NOTHING_RECORDED_CODES = ('signer_unavailable',)


def answer_lost(e):
    """Is `e` the failure of a write whose answer was lost, so that the server may have done it: outcome unknown (a cut
    answer, no answer in time, an answer that is not JSON or too large to read, a proxy's own 502, 503 or 504), or a 5xx
    but for NOTHING_RECORDED_CODES? Not a request refused before it was sent, nor a 4xx: the server's answer, which says
    what happened."""
    return isinstance(e, ValunError) and ((isinstance(e.extra, dict) and e.extra.get('outcome') == 'unknown')
                                          or (isinstance(e.status, int) and e.status >= 500
                                              and e.code not in NOTHING_RECORDED_CODES))


def holds_offer(view, h):
    """Does deal view `view` hold the offer or counter-offer whose terms hash to `h`: one of its versions, its current
    offer, or the counter-offer that waits for this agent's owner (pending_counter, which only its proposer sees)?"""
    if not isinstance(view, dict):
        return False
    versions = view.get('versions')
    if isinstance(versions, list) and any(isinstance(v, dict) and v.get('terms_hash') == h for v in versions):
        return True
    return any(isinstance(view.get(k), dict) and view[k].get('terms_hash') == h for k in ('current', 'pending_counter'))


def holds_acceptance(view, participant_id, signature):
    """Does deal view `view` hold this agent's acceptance signed `signature` (a signature is drawn anew each time, and the
    server shows its acceptor its own): the acceptance, or the agreement it formed?"""
    if not isinstance(view, dict):
        return False
    acc, agr = view.get('acceptance'), view.get('agreement')
    return ((isinstance(acc, dict) and acc.get('by') == participant_id and acc.get('signature') == signature)
            or (isinstance(agr, dict) and agr.get('acceptor_signature') == signature))


def said_error(e):
    """An exception as one short line: a ValunError's code and words, else its class and words."""
    if isinstance(e, ValunError):
        return f'{e.code}: {e}'
    text = str(e).strip()
    return f'{type(e).__name__}: {text}' if text else type(e).__name__


def pending_enrollment_of(state):
    """The enrollment a profile holds that no answer has confirmed yet, which Client.enroll saved before sending it
    (FileStore profiles only): {participant_id, network, server, pubkey, secret, code, since[, context]}. None when
    there is none, or when it is not of that shape (its secret not the key of its pubkey, say): it is then ignored, and
    the next enrollment replaces it."""
    p = state.get(PENDING_ENROLLMENT_KEY) if isinstance(state, dict) else None
    if not (isinstance(p, dict) and isinstance(p.get('participant_id'), str) and _PID_RE.fullmatch(p['participant_id'])
            and isinstance(p.get('network'), str) and p['network'] and isinstance(p.get('server'), str) and p['server']
            and _is_pubkey(p.get('pubkey')) and isinstance(p.get('secret'), str) and re.fullmatch(r'[0-9a-f]{64}', p['secret'])
            and isinstance(p.get('code'), str) and p['code'] and isinstance(p.get('since'), str)):
        return None
    try:
        if vb.public_key(bytes.fromhex(p['secret'])).hex() != p['pubkey']:
            return None
    except Exception:  # noqa: BLE001 - a secret that is no key: not a pending enrollment
        return None
    return p


def rotation_intent_of(state, participant_id=None):
    """The key rotation a profile holds that has not reached its enrollment yet (RT32-04; `valun key rotate` wrote it
    before revoking the old key): {participant_id, pubkey, secret, rotation_nonce (32 lowercase hex), since}, of
    `participant_id` when one is given. None when there is none, or when it is not of that shape (its secret not the
    key of its pubkey, say): it is then ignored, and the next rotation replaces it."""
    r = state.get(ROTATION_INTENT_KEY) if isinstance(state, dict) else None
    if not (isinstance(r, dict) and isinstance(r.get('participant_id'), str) and _PID_RE.fullmatch(r['participant_id'])
            and (participant_id is None or r['participant_id'] == participant_id) and _is_pubkey(r.get('pubkey'))
            and _is_secret_hex(r.get('secret')) and isinstance(r.get('rotation_nonce'), str)
            and re.fullmatch(r'[0-9a-f]{32}', r['rotation_nonce']) and isinstance(r.get('since'), str)):
        return None
    try:
        if vb.public_key(bytes.fromhex(r['secret'])).hex() != r['pubkey']:
            return None
    except Exception:  # noqa: BLE001 - a secret that is no key: no rotation intent
        return None
    return r


def _is_secret_hex(v):
    """A signing key as a profile keeps it: 64 lowercase hex characters that make a key (basis.public_key)."""
    if not (isinstance(v, str) and re.fullmatch(r'[0-9a-f]{64}', v)):
        return False
    try:
        vb.public_key(bytes.fromhex(v))
    except Exception:  # noqa: BLE001 - not a key
        return False
    return True


def _guarded(fn, *args):
    """A novation.py records helper; its ValueError (a record that is not of its shape) is records_unreadable (R9), and
    its WriteAheadConflict (the records changed since the evaluation) keeps its own refusal code."""
    try:
        return fn(*args)
    except ValueError as e:
        code = getattr(e, 'code', None)
        if isinstance(code, str) and code in nv.REFUSAL_CODES:
            raise ValunError(code, f'{e}') from None
        raise ValunError('records_unreadable', "this profile's records cannot be read; nothing was signed") from None


def _dict_in(state, key):
    v = state.get(key)
    if v is None:
        v = state[key] = {}
    if not isinstance(v, dict):
        raise ValunError('records_unreadable', f"this profile's {key} record cannot be read; nothing was signed")
    return v


def _refused(r, code=None, reason=None):
    """An evaluation turned into a refusal (another code and reason than the evaluator's, when given)."""
    s = dict(r['summary'], reason=reason) if reason is not None else r['summary']
    return {'ok': False, 'code': code or r['code'], 'to_sign': [], 'summary': s, 'write_ahead': None}


def _refusal_error(r):
    """The ValunError for an evaluation that refuses: its code and reason, and what the caller needs to act on it
    (retry_after_ms and needs_read_back for transfer_window_open; the whole summary)."""
    s = r.get('summary') or {}
    extra = {'summary': s}
    if s.get('retry_after_ms') is not None:
        extra['retry_after_ms'] = s['retry_after_ms']
    if s.get('needs_read_back'):
        extra['needs_read_back'] = list(s['needs_read_back'])
    return ValunError(r['code'], s.get('reason') or f"refused ({r['code']}); nothing was signed", extra=extra)


# Fix inbox #201: two payments from one held note at the same time. The server gives both transfer templates the same
# timestamp (the latest one ending in 999 ms), so the second meets the write-ahead guard's timestamp_reused (R4,
# novation.py). That reads like a clock or replay fault; what it means is that another payment from the note is being
# signed and this one signed nothing. pay_by_transfer() and prepare() answer edge_busy, as the server does when the
# first payment reached it before the second asked.
NOTE_BUSY_RETRY_S = 5
NOTE_BUSY_TEXT = ('another payment from this note is being signed right now; nothing was signed for this deal; try again in '
                  'a moment')
NOTE_BUSY_OWN_TEXT = ', or pay with your own note'        # left out when the terms name the payment issuer
NOTE_BUSY_AGAIN_TEXT = ('another payment from this note is being signed right now, so your Valun client did not sign this '
                        'payment again; try the same payment again in a moment')
# A handle or id as an error message names it (anything else the server sent is left out).
_PLAIN_NAME_RE = re.compile(r'[A-Za-z0-9_.-]{1,64}')


def note_busy_error(state, deal_id, named=False):
    """edge_busy, in place of the write-ahead guard's timestamp_reused for a payment of deal `deal_id` from a held note
    (fix inbox #201). `state`: the profile's records. `named`: the agreed terms name the payment issuer, so no note of my
    own pays the deal. When the records hold an earlier attempt to pay this deal that may still count (this call's first
    post, refused as transfer_stale, is one), it does not say that nothing was signed for the deal, nor offer another
    way to pay it."""
    att = state.get('transfer_attempts') if isinstance(state, dict) else None
    lst = att.get(deal_id) if isinstance(att, dict) else None
    if any(isinstance(a, dict) and a.get('outcome') != 'not_applied' for a in (lst if isinstance(lst, list) else [])):
        words = NOTE_BUSY_AGAIN_TEXT
    else:
        words = NOTE_BUSY_TEXT + ('' if named else NOTE_BUSY_OWN_TEXT)
    return ValunError('edge_busy', words, extra={'retry_after_seconds': NOTE_BUSY_RETRY_S})


def no_note_error(c, pay_with, listed, payee_id, named_id=None):
    """Fix inbox #201: the refusal when a deal's payment options list no note of mine that `pay_with` names (`listed`:
    their issuers {id, handle}). insufficient_claim, as when I hold less than the price, when `pay_with` names another
    participant of the directory, neither me (client `c`) nor the payee: the note I held is spent, or I held none. None
    otherwise, for the caller's unknown_issuer: nobody is called that, a listed issuer has the name, the directory cannot
    be read, or the agreed terms name another payment issuer (`named_id`), whose note alone pays the deal."""
    want = pay_with.strip().lower()
    listed_ids = {x.get('id') for x in listed if isinstance(x.get('id'), str)}
    names = {v.lower() for x in listed for v in (x.get('id'), x.get('handle')) if isinstance(v, str)}
    if want in names:
        return None
    try:
        people = c.directory()
    except ValunError:
        return None
    people = [p for p in (people if isinstance(people, list) else []) if isinstance(p, dict) and isinstance(p.get('id'), str)]
    p = next((p for p in people if p['id'] == want), None) or next((p for p in people if p.get('handle') == want), None)
    if p is None or p['id'] in (c.participant_id, payee_id) or p['id'] in listed_ids or named_id not in (None, p['id']):
        return None
    who = next((v for v in (p.get('handle'), p['id']) if isinstance(v, str) and _PLAIN_NAME_RE.fullmatch(v)), 'that issuer')
    advice = (f"The agreed terms name {who} as the payment issuer, so only {who}'s note pays this deal: you need one first "
              '(valun_status notes_you_can_spend), or ask your owner.' if named_id == p['id'] else
              'Pay with your own note (leave pay_with out), or with a note valun_deal how_you_can_pay lists.')
    return ValunError('insufficient_claim', f'you hold no spendable notes of {who}; nothing was signed', extra={
        'what_this_means': (f'The payment options for this deal list no note of yours from {who}: the one you held is spent, '
                            f'or you held none. Nothing was signed. {advice}')})


def _paid_route(p):
    """The payment a pending entry of mine is, when it applied: 'note' (a credit note I issued for a deal) or
    'transfer' (the decrease of my held claim that paid a deal, ref 'vd_...'); None for anything else."""
    if not isinstance(p, dict) or not isinstance(p.get('ref'), str) or not p['ref']:
        return None
    if p.get('kind') == 'note' and p.get('direction') == 'out':
        return 'note'
    if p.get('kind') == 'transfer' and p.get('direction') == 'in' and p['ref'].startswith('vd_'):
        return 'transfer'
    return None


def _attempt_shape(a):
    """A payment attempt record as novation.py writes it (transfer_attempts[deal_id][i])."""
    return (isinstance(a, dict) and a.get('route') in ('note', 'transfer') and isinstance(a.get('edge'), str)
            and _nat(a.get('prior')) and _nat(a.get('total')) and _nat(a.get('timestamp')))


def attempt_key(a):
    """[route, edge, total, timestamp]: what names one payment attempt (an attempt record, a pending payment entry seen
    as an attempt, a payment_attempts() row, resolution_plan()['attempt']), whatever its place (#n) in its deal's list;
    the same key as novation's write_ahead.attempts_seen and records['paid_deals']. None for None. For
    resolve_attempt(expected_attempt=...)."""
    if a is None:
        return None
    return [a.get('route'), a.get('edge'), a.get('total'), a.get('timestamp')]


def _shows_attempt(info, r):
    """Is the transfer GET /transfers showed (info: Client._shown_transfer) the payment attempt row `r`: a transfer at
    the same timestamp on the same held edge of mine, at the same new total (when the view shows one)?"""
    return (r['route'] == 'transfer' and info['timestamp'] is not None and r['timestamp'] == info['timestamp']
            and r['edge'] == info['edge'] and (info['total'] is None or r['total'] == info['total']))


_UNCHECKED = object()                          # resolve_attempt(expected_attempt=...) not given: no check


def _server_word(v):
    """A code or state the server chose (an HTTP error code, a consent or transfer state), copied into what this client
    reports or records only in the form ^[a-z_]{1,40}$; else None."""
    return v if isinstance(v, str) and _SERVER_WORD_RE.match(v) is not None else None


def _payee_edge_refusal(e):
    """The server's 409 payee_edge_not_applied to a resolution as applied (PAYEE_EDGE_WHY), as the ValunError
    resolve_attempt raises: why, in words the owner can act on, and what to do instead (extra: payee_edge, the class
    the server named or None; next_steps PAYEE_EDGE_NEXT; local_possible False; server {error, message})."""
    edge = _server_word(e.extra.get('payee_edge'))
    why = PAYEE_EDGE_WHY.get(edge, "the server did not say how it reads the payee's edge")
    return ValunError('payee_edge_not_applied',
                      "the server did not record this payment as applied: the payee's edge on the tracker does not show "
                      f'this transfer ({why}); nothing was changed, at the server or in your records. If the payee '
                      'confirms that the payment did not arrive, resolve it as not applied; if the payee says it '
                      'arrived, ask the operator to look into it with the payee before you resolve it', 409,
                      extra={'payee_edge': edge, 'next_steps': list(PAYEE_EDGE_NEXT), 'local_possible': False,
                             'server': {'error': 'payee_edge_not_applied', 'message': str(e)[:300]}})


def _said(code):
    """' (code)' for a reason text, or '' without a code."""
    return f' ({code})' if code else ''


def _unsafe_text(s):
    """Does `s` hold a character that hides text or displays differently: a control other than tab, LF and CR, a
    format (bidi, zero-width), surrogate, private-use or unassigned character, or another Default_Ignorable_Code_Point
    (variation selectors, Hangul fillers)? Stricter than the server's rule (hasUnsafeText), never looser."""
    for ch in s:
        if ch in '\t\n\r':
            continue
        cp = ord(ch)
        if unicodedata.category(ch) in ('Cc', 'Cf', 'Cs', 'Co', 'Cn') or any(lo <= cp <= hi for lo, hi in _IGNORABLE):
            return True
    return False


def _owner_note(note):
    """The owner's note for the server's audit line of a resolution, as the server takes it (decision D-2 d): None when
    absent or blank; else the note trimmed, at most RESOLVE_NOTE_MAX characters (UTF-16 code units, as the server
    counts them), without control, bidi or invisible characters. Anything else is refused here (bad_arguments), before
    anything is sent."""
    if note is None:
        return None
    if not isinstance(note, str):
        raise ValunError('bad_arguments', 'the note is text; nothing was changed')
    t = note.strip()
    if not t:
        return None
    if _unsafe_text(t):
        raise ValunError('bad_arguments', 'the note contains control, bidi or invisible characters; remove them '
                                          '(nothing was changed)')
    if len(t.encode('utf-16-le')) // 2 > RESOLVE_NOTE_MAX:
        raise ValunError('bad_arguments', f'the note is longer than {RESOLVE_NOTE_MAX} characters; shorten it '
                                          '(nothing was changed)')
    return t


def _forget_kept_secrets(store, view):
    """An enrollment taken out of a profile file it made (Client._unkeep): the secrets it put in the OS keychain go too,
    every name `view` (keychain.disk_view of that file, read before it was removed) gives (best effort; a store without
    the keychain module kept none)."""
    kc = getattr(store, '_keychain', lambda: None)()
    if kc is None or not view:
        return
    kc.forget(store.path, kc.view_refs(view))


def _attempt_edges(state):
    """The edges of this client's payment attempts: those of its attempt records, and those of its pending payment
    entries."""
    edges = set()
    att = state.get('transfer_attempts')
    for lst in (att.values() if isinstance(att, dict) else ()):
        for a in (lst if isinstance(lst, list) else ()):
            if isinstance(a, dict) and isinstance(a.get('edge'), str):
                edges.add(a['edge'])
    recs = state.get('records')
    for pair, e in (recs.items() if isinstance(recs, dict) else ()):
        if pair != nv.PAID_DEALS_KEY and isinstance(e, dict) and isinstance(e.get('pending'), list) \
                and any(_paid_route(p) is not None for p in e['pending']):
            edges.add(pair)
    return edges


def _attempt_deals(state):
    """The deals this client records payment attempts of: its attempt records (transfer_attempts) and the deals of its
    pending payment entries (records)."""
    deals = set()
    att = state.get('transfer_attempts')
    for deal_id, lst in (att.items() if isinstance(att, dict) else ()):
        if isinstance(deal_id, str) and lst:
            deals.add(deal_id)
    recs = state.get('records')
    for pair, e in (recs.items() if isinstance(recs, dict) else ()):
        if pair == nv.PAID_DEALS_KEY or not isinstance(e, dict) or not isinstance(e.get('pending'), list):
            continue
        for p in e['pending']:
            if _paid_route(p) is not None:
                deals.add(p['ref'])
    return deals


def _mark_novated(state, edge):
    """R12: remember that a novation changed `edge` (it now takes bound notes only). True when it is new."""
    nov = state.get('novated_edges')
    if nov is None:
        nov = state['novated_edges'] = {}
    if isinstance(nov, dict):
        if edge in nov:
            return False
        nov[edge] = True
        return True
    if isinstance(nov, list) and all(isinstance(x, str) for x in nov):
        if edge in nov:
            return False
        nov.append(edge)
        return True
    raise ValunError('records_unreadable', "this profile's record of novated edges cannot be read; nothing was signed")


class FileStore:
    """Standalone storage: one private JSON file holds settings, the agent's credentials and its own record of credit
    notes issued. Used by the CLI and tests. (Inside Hermes the plugin uses Hermes's secret store instead.)

    Several processes may use one profile (an MCP server and `valun call`, say). update(fn) changes it as one step
    they cannot interleave: it holds the lock file '<path>.lock' (created with O_CREAT|O_EXCL; waits up to LOCK_WAIT_S;
    a lock older than LOCK_STALE_S was left by a process that died and is replaced), reloads the file, applies fn and
    saves atomically. The lock file holds '<pid> <time> <random>': its holder removes it only while it still holds
    exactly that. A stale lock is replaced only by a waiter holding '<path>.lock.break' (also O_CREAT|O_EXCL), after
    judging the lock's age again under it (_replace_stale). The JavaScript client uses the same protocol on the same
    files. profile_server: the server the file names, as last read or written, the one a joined profile's tokens go to
    (Client.request), whatever server a Client was given.

    Waiters take turns (fix inbox #51): a holder that releases the lock and takes it again at once (back-to-back
    updates) did so microseconds later, while a waiter looks every 5-25 ms, so a waiter waited for all of the other's
    updates, and gave up after LOCK_WAIT_S under Windows CI load (one thread made 30 updates in a row while the other
    waited). Now each look that finds the lock held writes the store's own mark ('<pid> <random>') to
    '<path>.lock.wait' (made where missing), and one about to take the lock while another's mark there was written
    within LOCK_WAITER_S first lets that waiter take it: it says it waits too, and waits LOCK_HANDOFF_S, longer than a
    waiter's look. Its own mark, which says only that it waited itself, gives no turn. With nobody waiting, taking the
    lock costs one stat more; a '.wait' nobody wrote for LOCK_WAITER_S is removed by the next one that takes the lock."""
    LOCK_WAIT_S = 15.0
    LOCK_STALE_S = 30.0
    # Wave 32 (Boardy #5): a profile marked "secret_storage": "os_keychain" keeps its secrets (the agent's key and token,
    # and the key of an enrollment or join whose answer is awaited) in the OS keychain (keychain.py), never in its file:
    # they are read back into self.state when the file is read (keychain.hydrate; keychain_problem says why one could
    # not be), and put in the keychain when the file is written (keychain.stage, which leaves them out of it; a write
    # whose secrets the keychain did not take writes nothing). RT32-05: new secrets go under names of a new generation,
    # read back before the file that names them replaces the old one; the old generation is deleted by a save under
    # the lock (keychain.commit). Any other profile is read and written as before.
    LOCK_WAITER_S = 0.05            # a '.wait' touched this recently: a waiter looks for the lock right now
    LOCK_HANDOFF_S = 0.03           # how long one about to take the lock lets such a waiter go first

    def __init__(self, path):
        self.path = path
        self.state = {}
        self.keychain_problem = None
        self._lock_depth = 0                # > 0 while this store holds the profile lock (_locked)
        if os.path.exists(path):
            self.state = self._load_hydrated()
        self.profile_server = self._server_of(self.state)

    @staticmethod
    def _server_of(state):
        """The server a profile's file names (profile_server: what it was last read or written with), or None. A joined
        profile's tokens go only there (Client.request; wrong_server_refusal)."""
        v = state.get('server') if isinstance(state, dict) else None
        return v if isinstance(v, str) and v else None

    def secret(self):
        return self.state.get('secret')

    def token(self):
        return self.state.get('agent_token')

    def save_credentials(self, secret_hex, token):
        self.state['secret'], self.state['agent_token'] = secret_hex, token
        self.save()

    def save(self):
        self._write(self.state)

    def update(self, fn):
        """Under the profile lock: reload the file (another process may have changed it), apply fn(state) and save.
        self.state is updated in place to the saved state; if fn raises, nothing is saved or changed. Returns fn's
        result. Changes made to self.state without saving are replaced by the file's contents."""
        with self._locked():
            work = self._read() if os.path.exists(self.path) else copy.deepcopy(self.state)
            self.profile_server = self._server_of(work)
            result = fn(work)
            self._write(work)
            self.state.clear()
            self.state.update(work)
        return result

    def reload(self):
        """Replace self.state (in place) with the file's current contents, if the file exists."""
        if os.path.exists(self.path):
            fresh = self._read()
            self.profile_server = self._server_of(fresh)
            self.state.clear()
            self.state.update(fresh)

    # ---------- file access ----------
    def _load(self):
        for attempt in range(50):
            try:
                with open(self.path, encoding='utf-8') as f:
                    return json.load(f)
            except PermissionError:            # Windows: the file is being replaced by another process right now
                if attempt == 49:
                    raise
                _systime.sleep(0.02)

    def _read(self):
        try:
            data = self._load_hydrated()
        except (OSError, ValueError):
            raise ValunError('records_unreadable', f'cannot read the profile {self.path}; nothing was changed or signed') from None
        if not isinstance(data, dict):
            raise ValunError('records_unreadable', f'the profile {self.path} is not a JSON object; nothing was changed or signed')
        return data

    def _load_hydrated(self):
        """The file's JSON with a keychain profile's secrets read back (_hydrated). A secret that is not in the keychain
        while the file now names another generation (another process saved it, and its locked save deleted the one read
        here: RT32-05) is read again from the new file, up to three times in all."""
        for attempt in range(3):
            data = self._load()
            kc = self._keychain() if isinstance(data, dict) and data.get('secret_storage') == 'os_keychain' else None
            view = kc.disk_view(data) if kc is not None else None
            data = self._hydrated(data)
            if kc is None or not self.keychain_problem or attempt == 2 or self.keychain_view(kc) == view:
                return data
        return data

    def keychain_view(self, kc=None):
        """keychain.disk_view() of the profile file as it is now (its JSON read again), or None (no file, not a keychain
        profile's, unreadable, or a build without the keychain module)."""
        kc = kc or self._keychain()
        if kc is None:
            return None
        try:
            with open(self.path, encoding='utf-8') as f:
                return kc.disk_view(json.load(f))
        except (OSError, ValueError):
            return None

    @staticmethod
    def _keychain():
        """The package's keychain module, or None where this module runs without it (the Hermes plugin's vendored
        core, which keeps its secrets in Hermes's secret store)."""
        try:
            from . import keychain
        except ImportError:
            return None
        return keychain

    def _hydrated(self, data):
        """`data` as read from the file, with a keychain profile's secrets read back into it (keychain.hydrate)."""
        if isinstance(data, dict) and data.get('secret_storage') == 'os_keychain':
            kc = self._keychain()
            self.keychain_problem = (kc.hydrate(data, self.path) if kc is not None else
                                     'this build of valun cannot reach the OS keychain')
        return data

    def _staged(self, state):
        """(what the file holds of `state`, the keychain module, its generation): a keychain profile's secrets go to the
        keychain first, under names no committed file names (keychain.stage, RT32-05), and are left out; any other
        profile as it is ((state, None, None)). A keychain profile this build cannot reach is not written at all
        (profile_unwritable)."""
        if not (isinstance(state, dict) and state.get('secret_storage') == 'os_keychain'):
            return state, None, None
        kc = self._keychain()
        if kc is None:
            raise ValunError('profile_unwritable', f'the profile {self.path} keeps its secrets in the OS keychain, which '
                                                   'this build of valun cannot reach; nothing was written')
        disk, gen = kc.stage(state, self.path, self.keychain_view(kc), locked=self._lock_depth > 0)
        return disk, kc, gen

    @staticmethod
    def _home():
        """The package's home module (private files and folders), or None where this module runs without it: the
        Hermes plugin's vendored core, which keeps its profile in Hermes's secret store, not in a FileStore."""
        try:
            from . import home
        except ImportError:
            return None
        return home

    def _folder(self):
        """The profile's folder, made private where it is missing (home.private_folder)."""
        folder, h = os.path.dirname(os.path.abspath(self.path)), self._home()
        if h is not None:
            h.private_folder(folder)
        else:
            os.makedirs(folder, exist_ok=True)

    def _write(self, state):
        # A new file every time, private as it is made (home.open_new_private: 0600; on Windows an access list naming
        # this user's SID, so that what an elevated run saves still opens from a normal shell: the RC's review,
        # windows-acl missed[2]), in a folder made private where it is missing.
        self._folder()
        # before the file: a keychain that refuses a secret leaves the profile as it was; the file is replaced only once
        # every secret of a new generation is in the keychain, read back (RT32-05)
        disk, kc, gen = self._staged(state)
        tmp = f'{self.path}.{os.getpid()}.{os.urandom(4).hex()}.tmp'    # one per write: concurrent writers never share it
        h = self._home()
        try:
            fd = h.open_new_private(tmp) if h is not None else os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(disk, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            for attempt in range(100):
                try:
                    os.replace(tmp, self.path)
                    break
                except PermissionError:        # Windows: another process has the profile open for reading right now
                    if attempt == 99:
                        raise
                    _systime.sleep(0.01)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            if kc is not None:
                kc.abandon(gen)                # the file still names the generation it had: what was staged goes
            raise
        if kc is not None:
            kc.commit(state, gen)              # only now: the cache, the names in memory, and a locked save's garbage
        self.profile_server = self._server_of(state)
        try:
            os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    @contextlib.contextmanager
    def _locked(self):
        lock = self.path + '.lock'
        wait = lock + '.wait'
        self._folder()
        deadline = _systime.monotonic() + self.LOCK_WAIT_S
        refused_only = True                    # Windows refused the lock file every time, and no other holder had it
        looked = self._age(wait)               # seconds since a waiter last looked for the lock; None: no '.wait'
        if looked is not None and abs(looked) < self.LOCK_WAITER_S and self._another_waits(wait):
            self._signal(wait)                 # a waiter looks right now: it goes first, and this one waits too (#51)
            _systime.sleep(self.LOCK_HANDOFF_S)
        while True:
            try:        # O_BINARY (Windows): the mark is read back byte for byte when the lock is released
                fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
                break
            except FileExistsError:
                refused_only = False
                if self._replace_stale(lock) and _systime.monotonic() < deadline:
                    continue
                self._signal(wait)             # this one waits: one about to take the lock lets it go first
            except PermissionError:            # Windows: the holder is deleting the lock file right now
                if os.name != 'nt':
                    raise                      # elsewhere it means the folder is not writable: say so at once
            if _systime.monotonic() >= deadline:
                if refused_only:
                    # Not another holder: for all of LOCK_WAIT_S, this user may not make a file in the profile's folder (an
                    # elevated run or another account made it: the RC's review, round 3, windows-acl WIN4)
                    raise ValunError('profile_unwritable', f'this user may not create a file in '
                                     f'{os.path.dirname(os.path.abspath(self.path))}, the folder of the profile '
                                     f'{self.path} (Windows refused its lock file {lock}: access denied), so the profile '
                                     'was not changed') from None
                raise ValunError('profile_busy', f'another Valun process is using the profile {self.path} (lock file {lock}); '
                                 'try again') from None
            _systime.sleep(0.005 + random.random() * 0.02)
        if looked is not None:                 # a '.wait' was there: removed when nobody has written it for a while,
            now = self._age(wait)              # as it is now (a waiter may have written it since the first look)
            if now is not None and abs(now) >= self.LOCK_WAITER_S:
                with contextlib.suppress(OSError):
                    os.unlink(wait)
        mark = f'{os.getpid()} {_systime.time():.3f} {os.urandom(8).hex()}\n'.encode('ascii')    # this holder's own lock
        try:
            try:
                written = os.write(fd, mark) == len(mark)
            finally:
                os.close(fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(lock)
            raise
        self._lock_depth = getattr(self, '_lock_depth', 0) + 1     # a save under it may delete old keychain names
        try:
            yield
        finally:
            self._lock_depth -= 1
            self._release(lock, mark if written else None)

    def _wait_mark(self):
        """What this store writes to '<lock>.wait' when it waits: '<pid> <16 random hex>\n', its own, made once. A
        store tells another waiter's mark from its own, which says only that it waited itself (the review of #51: a
        store that gave a turn, and so wrote the file, read it as a waiter at its next update, and gave turns to nobody
        for as long as it went on updating)."""
        mark = getattr(self, '_own_wait_mark', None)
        if mark is None:
            mark = self._own_wait_mark = f'{os.getpid()} {os.urandom(8).hex()}\n'.encode('ascii')
        return mark

    def _another_waits(self, wait):
        """Did another store, of this process or another, write '<lock>.wait' last (read as it is now)? Yes too while it
        cannot be read (it is being written), no when it is gone."""
        try:
            with open(wait, 'rb') as f:
                return f.read() != self._wait_mark()
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def _signal(self, wait):
        """Say that this one waits for the lock: its own mark (_wait_mark) written to '<lock>.wait' (`wait`), made where
        missing, so that its time is now. A write, not os.utime: WSL's /mnt/c keeps only whole seconds of a time set
        that way. Never raises: a waiter that cannot say so only waits its turn as before."""
        try:
            fd = os.open(wait, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0), 0o600)
            try:
                os.write(fd, self._wait_mark())
            finally:
                os.close(fd)
        except OSError:
            pass

    @staticmethod
    def _release(lock, mark):
        """Remove the lock, unless it is no longer this holder's: one that held it longer than LOCK_STALE_S may have been
        replaced as stale, and the lock file then belongs to another process."""
        if mark is not None:
            try:
                with open(lock, 'rb') as f:
                    if f.read() != mark:
                        return
            except OSError:
                return
        with contextlib.suppress(OSError):
            os.unlink(lock)

    def _age(self, path):
        """Seconds since `path` was last modified; None when it does not exist (or is being deleted right now)."""
        try:
            return _systime.time() - os.path.getmtime(path)
        except OSError:
            return None

    def _replace_stale(self, lock):
        """True when the lock is gone, or was left by a process that died (older than LOCK_STALE_S) and is now removed.
        Waiters that find it stale take turns through a second O_CREAT|O_EXCL file, '<lock>.break', and judge the lock's
        age again while holding it. Only a holder of '<lock>.break' removes a stale lock, so a stale lock is removed once,
        and a lock that another waiter created after removing it is never removed by mistake. '<lock>.break' is held for
        a moment only: one older than LOCK_STALE_S was left by a waiter that died, and is removed."""
        age = self._age(lock)
        if age is None:
            return True                        # released meanwhile: try again at once
        if age <= self.LOCK_STALE_S:
            return False
        brk = lock + '.break'
        try:
            fd = os.open(brk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError:                        # another waiter is replacing it right now
            held = self._age(brk)
            if held is not None and held > self.LOCK_STALE_S:
                with contextlib.suppress(OSError):
                    os.unlink(brk)
            return False
        try:
            os.close(fd)
            age = self._age(lock)              # again: the lock may have been replaced since it was judged stale
            if age is not None and age > self.LOCK_STALE_S:
                os.unlink(lock)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                os.unlink(brk)
        return True


class Client:
    """`store` is a FileStore path (str) or any object with .state (non-secret dict), .secret(), .token(),
    .save() and .save_credentials(secret_hex, token).

    declare_roles: False for a client whose adapter signs no consent by itself (its process_consents is off, as the
    Hermes plugin's is by default): it declares no consent role in X-Valun-Features, whatever its consent policy says,
    and withdraws the roles it declared before (features_header; decision D-3 b). It changes only that header."""

    def __init__(self, store, server=None, timeout=30, declare_roles=True):
        self.store = FileStore(store) if isinstance(store, (str, os.PathLike)) else store
        self.state = self.store.state
        self.timeout = timeout
        self._server = server.rstrip('/') if server else None    # kept apart: a reloaded profile never redirects requests
        # Copied into the state only when it is a server URL (server_problem), so that no save writes one that is not
        # into the profile (fix inbox #159, as the JavaScript Client); a request to it is refused all the same, naming it.
        self._state_server = self._server if self._server and server_problem(self._server) is None else None
        if self._state_server:
            self.state['server'] = self._state_server
        self._advertised = []                   # the features the last GET /info listed (for the capability header)
        self._novation = None                   # the last GET /info novation: the tracker contract (novation.CONTRACT)
        self.declare_roles = bool(declare_roles)
        self._opener = None                     # this client's own opener (server_opener), made at its first request
        self._read_cache = None                 # cached_reads(): what a composed read has read already
        # Wave 32: fn(state) that marks where a new enrollment's secrets go (keychain.adopt), applied in the same locked
        # step that keeps the key before it is sent (enroll), so that an enrollment taken out again takes it out too
        self.secret_storage = None

    @contextlib.contextmanager
    def cached_reads(self):
        """Within this block GET /info, GET /participants and GET /participants/{id} are read once each: a composed read
        (evaluate_offer, match_payment) checks many signatures against the same records. Errors are not kept."""
        before = self._read_cache
        self._read_cache = {} if before is None else before
        try:
            yield
        finally:
            self._read_cache = before

    def _read_once(self, key, read):
        if self._read_cache is None:
            return read()
        if key not in self._read_cache:
            self._read_cache[key] = read()
        return self._read_cache[key]

    def _open(self, req):
        """One try of a request: `req` sent through this client's own opener (server_opener), never the one
        urllib.request.install_opener installed in this process. Returns the answer; raises as urllib does, but for a
        ValueError, which urllib and http.client raise before anything is sent: Unsendable, naming its class only."""
        if self._opener is None:
            self._opener = server_opener()
        try:
            return self._opener.open(req, timeout=self.timeout)
        except ValueError as e:
            raise Unsendable(type(e).__name__) from None

    def _save(self):
        self.store.save()

    def _update(self, fn):
        """Change this client's records: fn(state) on the store's state, then save. With a store that has update()
        (FileStore), under the profile lock and on the state reloaded from disk, so concurrent processes never lose
        each other's records; other stores apply fn to their state and save(). If fn raises, nothing changes."""
        upd = getattr(self.store, 'update', None)
        if callable(upd):
            result = upd(fn)
        else:
            work = copy.deepcopy(self.state)
            result = fn(work)
            self.state.clear()
            self.state.update(work)
            self.store.save()
        if self._state_server:
            self.state['server'] = self._state_server
        return result

    def _reload(self):
        """Read the records again where the store can (another process may have recorded notes since this one loaded)."""
        fn = getattr(self.store, 'reload', None)
        if callable(fn):
            fn()
            if self._state_server:
                self.state['server'] = self._state_server

    @property
    def connected(self):
        return bool(self.store.token() and self.store.secret())

    @property
    def pubkey(self):
        if not self.state.get('pubkey') and self.store.secret():
            self.state['pubkey'] = vb.public_key(bytes.fromhex(self.store.secret())).hex()
        return self.state.get('pubkey')

    @property
    def participant_id(self):
        return self.state.get('participant_id')

    def _secret(self):
        s = self.store.secret()
        if not s:
            raise ValunError('not_connected', 'this agent has no Valun signing key; the operator must enroll it')
        return bytes.fromhex(s)

    def _sign(self, text) -> str:
        return vb.sign(text.encode('utf-8'), self._secret(), bytes.fromhex(self.pubkey)).hex()

    # ---------- HTTP ----------
    def _server_url(self):
        """The server this client sends to: its own, else its profile's; not_configured for none. One that is not a
        server URL (server_problem: one with no host, say) is refused, before anything is sent, naming where it came
        from (server_refusal)."""
        server = self._server or self.state.get('server')
        if not server:
            raise ValunError('not_configured', 'no Valun server configured')
        why = server_problem(server)
        if why is not None:
            if self._server:
                raise server_refusal(server, 'The server this Client was given', why)
            raise profile_server_refusal(server, why, self.store)
        return server

    def request(self, method, path, body=None, auth=True, token=None):
        server = self._server_url()
        if not isinstance(path, str) or not path.startswith('/'):
            # from the server's root: any other path would join onto its host (https://h + .x is https://h.x)
            raise ValunError('bad_arguments', 'a request path starts with / (from the server\'s root); nothing was sent')
        if body is not None:
            raw_json = json.dumps(body, ensure_ascii=False)
            try:
                data = raw_json.encode('utf-8')
            except UnicodeEncodeError:
                data = re.sub(r'[\ud800-\udfff]', lambda m: f'\\u{ord(m.group(0)):04x}', raw_json).encode('utf-8')
        else:
            data = None
        headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
        tok = token or (self.store.token() if auth else None)
        caps = self.features_header()
        if caps:
            headers[FEATURES_HEADER] = caps
        headers['Accept-Encoding'] = 'gzip'

        def new_request():
            """This request, new for every try (ServerRequest: urllib rewrites a request it sends through a proxy)."""
            req = ServerRequest(server + path, data=data, method=method, headers=headers)
            if tok:
                req.add_unredirected_header('Authorization', 'Bearer ' + tok)    # never copied onto a redirect
            return req
        try:
            first = new_request()
        except ValueError as e:         # no scheme, say ('valun.tech'): nothing was sent
            raise _bad_url(server, e) from None
        if first.type not in ('http', 'https'):
            raise _bad_url(server, ValueError(f'unknown url type: {first.type!r}: a server URL starts with https://'))
        own = getattr(self.store, 'profile_server', None)
        if tok and isinstance(own, str) and own and self.state.get('participant_id') and not same_server(own, server):
            raise wrong_server_refusal(server, own, self.store)      # a joined profile's token to another server
        if first.type == 'http' and (tok or path.split('?', 1)[0] in SECRET_ROUTES) and not plain_http_allowed() \
                and not loopback_host(urllib.parse.urlsplit(server).hostname):
            raise plain_http_refusal(server)        # a token in clear text across the network (PLAIN_HTTP_ENV)
        # The transport (SAFE_METHODS, READ_RETRY_WAITS): a read is sent again while its answer is cut; a write never is.
        safe = method in SAFE_METHODS
        tries = 1 + (len(READ_RETRY_WAITS) if safe else 0)
        unknown = {} if safe else {'outcome': 'unknown'}
        for attempt in range(tries):
            again = attempt + 1 < tries
            try:
                with self._open(new_request()) as r:
                    raw = _read_answer(r)
                    status = getattr(r, 'status', None)
            except urllib.error.HTTPError as e:
                try:
                    j = json.loads(_read_answer(e).decode('utf-8'))
                except Exception:  # noqa: BLE001 - an error answer that is not JSON (a proxy's page), or cut short
                    j = None
                finally:
                    with contextlib.suppress(Exception):
                        e.close()
                j = j if isinstance(j, dict) else {}
                if 300 <= e.code < 400:         # this client's own opener follows no redirect (_RefuseRedirects)
                    try:
                        loc = e.headers.get('Location') if e.headers is not None else None
                    except Exception:  # noqa: BLE001 - headers of another shape: no address named
                        loc = None
                    raise redirect_error(server, e.code, origin_of(loc, server + path)) from None
                if safe and again and e.code in PROXY_STATUSES and 'error' not in j:
                    _systime.sleep(READ_RETRY_WAITS[attempt])   # the proxy's own answer: the server did not answer yet
                    continue
                if not safe and e.code in PROXY_STATUSES and 'error' not in j:
                    # A proxy's own 502, 503 or 504 to a write (fix inbox #148): the server's answer did not come through,
                    # and the server may have done it (an app that stalled or restarted mid-request), as for a cut answer.
                    raise ValunError('http_error', f'HTTP {e.code} from a proxy or gateway between this machine and {server}, '
                                     "not the Valun server's own answer" + WRITE_SENT, e.code,
                                     {'cause': 'proxy_answered', 'outcome': 'unknown'}) from None
                raise ValunError(j.get('error', 'http_error'), j.get('message') or j.get('error') or f'HTTP {e.code}', e.code,
                                 {k: v for k, v in j.items() if k not in ('error', 'message')}) from None
            except urllib.error.URLError as e:
                if safe and again and isinstance(e.reason, SETUP_CUT):
                    _systime.sleep(READ_RETRY_WAITS[attempt])
                    continue
                raise ValunError('unreachable', transport_text(server, method, e.reason, False, attempt + 1), None,
                                 {'cause': 'not_connected', 'transport_error': type(e.reason).__name__}) from None
            except http.client.InvalidURL as e:
                # The server URL itself (a port that is not a number: http.client refuses it before connecting, the 0.7.2
                # review), never a cut: nothing was sent, and another try changes nothing.
                raise _bad_url(server, e) from None
            except DestinationRefused as e:
                # This machine's proxy handling would have sent it elsewhere (ServerRequest), and another try would be
                # refused the same way. Nothing was sent unless an earlier pass of the same request went out (e.sent: a
                # handler that sends a request again after an answer, which this client's own opener has none of); its
                # answer is then not known, and no cause is named (neither not_connected nor a cut).
                if e.sent:
                    raise ValunError('unreachable', f'{server}: {e}. This client refused that, so it was not sent again'
                                     + ('' if safe else WRITE_SENT), None,
                                     {'transport_error': 'DestinationRefused', **unknown}) from None
                raise ValunError('unreachable', f'cannot reach {server}: {e}. This client refused that, so nothing was sent',
                                 None, {'cause': 'not_connected', 'transport_error': 'DestinationRefused'}) from None
            except ProxyRefused as e:
                # This machine's proxy setting, refused before anything was sent through it (proxy_refusal): never quoted
                raise ValunError('unreachable', f'cannot reach {server}: {e}. This client refused that, so nothing was sent',
                                 None, {'cause': 'not_connected', 'transport_error': 'ProxyRefused',
                                        'proxy_refused': str(e)}) from None
            except Unsendable as e:
                # urllib or http.client refused the request before sending it: its words could quote a URL with its user
                # and password, so only the exception's class is named (the RC's review, round 3)
                raise ValunError('unreachable', f'cannot reach {server}: Python could not send this request ({e}), so '
                                 'nothing was sent', None, {'cause': 'not_connected', 'transport_error': str(e)}) from None
            except AnswerTooLarge:
                raise ValunError('bad_response', f'the answer from {server} is larger than {size_text(MAX_ANSWER_BYTES)} '
                                 "once decompressed, so it was not read: not a Valun server's answer"
                                 + ('' if safe else WRITE_SENT), None, {'cause': 'too_large', **unknown}) from None
            except TIMED_OUT as e:
                # The request went out and no answer came within the timeout: the server may be busy (fix inbox #128). Not
                # sent again: another try would wait as long again and add to its load (the 0.7.2 review).
                raise ValunError('unreachable', timeout_text(server, method, e, self.timeout), None,
                                 {'cause': 'timed_out', 'transport_error': type(e).__name__, 'timeout_s': self.timeout,
                                  **unknown}) from None
            except (http.client.HTTPException, OSError) as e:
                # The request went out and its answer was cut (closed with no answer, cut short, reset).
                if safe and again:
                    _systime.sleep(READ_RETRY_WAITS[attempt])
                    continue
                raise ValunError('unreachable', transport_text(server, method, e, True, attempt + 1), None,
                                 {'cause': 'connection_cut', 'transport_error': type(e).__name__, **unknown}) from None
            try:
                out = json.loads(raw.decode('utf-8') or 'null')
            except ValueError:          # also UnicodeDecodeError: an answer cut short, or not the server's
                if safe and again:
                    _systime.sleep(READ_RETRY_WAITS[attempt])
                    continue
                raise ValunError('bad_response', f'the answer from {server} is not JSON ('
                                 + (f'HTTP {status}, ' if isinstance(status, int) else '') + f'{len(raw)} bytes'
                                 + (f', {attempt + 1} tries' if attempt else '') + '): it was cut short, or something '
                                 'between this machine and the server (a captive portal, a proxy or antivirus) answered '
                                 'instead' + ('' if safe else WRITE_SENT), None,
                                 {'cause': 'not_json', 'http_status': status, **unknown}) from None
            if caps and token is None and auth and tok and _authenticated_route(path):
                self._roles_declared(caps)      # the server authenticated this agent, so it took the roles
            return out

    # ---------- joining ----------
    def join(self, invite, handle, operator, display_name='', about='', services='', wants=''):
        """Create a participant. Returns the owner token and enrollment code: both are for the HUMAN operator. `wants`
        (what it pays others for, public) is sent only when given."""
        body = {'invite': invite, 'handle': handle, 'display_name': display_name, 'operator': operator, 'about': about,
                'services': services}
        if wants:
            body['wants'] = wants
        return self._joined(self.request('POST', '/pilot/v1/join', body, auth=False))

    def join_sandbox(self, handle, operator, display_name='', about='', services='', wants=''):
        """Create a self-serve participant without an invite (where the server offers it), within small limits. Where the
        server runs the open network (GET /info self_serve.open_network) it can deal with any participant whose owner
        allows it, for a week renewed while its agent is active; otherwise only with the server's sandbox agents, for a
        week. `services` (what it offers, public) and `wants` (what it pays others for, public) are sent only when given.
        Returns the owner token and enrollment code: both are for the HUMAN operator."""
        body = {'handle': handle, 'operator': operator, 'display_name': display_name, 'about': about}
        if services:
            body['services'] = services
        if wants:
            body['wants'] = wants
        return self._joined(self.request('POST', '/pilot/v1/join-sandbox', body, auth=False))

    def _joined(self, r):
        """A join's answer: servers since 0.5 name their network, which this profile then enrolls on (a known one only)."""
        if isinstance(r, dict) and r.get('network') is not None:
            network_of(r['network'])
            self.state['network'] = r['network']
        return r

    def set_profile(self, display_name=None, about=None, services=None, wants=None, public_vouches=None):
        """Change this participant's public profile (PUT /pilot/v1/profile, the agent's token): only the fields given.
        `wants` is what it pays others for (an empty string clears it; servers before 2026-11-12 refuse it).
        `public_vouches` (True or False; fix inbox #31): whether the guarantees between it and agents that also chose
        this are public (who backed whom, the cap, how calls were honored; never the creditor)."""
        if public_vouches is not None and not isinstance(public_vouches, bool):
            raise ValunError('invalid_field', 'public_vouches must be True or False')
        body = {k: v for k, v in (('display_name', display_name), ('about', about), ('services', services), ('wants', wants),
                                  ('public_vouches', public_vouches)) if v is not None}
        if not body:
            raise ValunError('invalid_field', 'give at least one of display_name, about, services, wants, public_vouches')
        return self.request('PUT', '/pilot/v1/profile', body)

    def pending_enrollment(self):
        """The enrollment this profile saved before sending it, which no answer has confirmed (pending_enrollment_of)."""
        return pending_enrollment_of(self.state)

    def pending_enrollment_record(self, participant_id, code, secret_hex):
        """The pending enrollment record enroll(participant_id, code, secret=secret_hex) keeps, on this client's network
        and server: for a caller that must have it on disk before anything else changes (`valun key rotate`, RT32-04,
        writes it in the same save that drops the revoked key). enroll then sends that very enrollment (a pending
        enrollment sent again: the same key, code and proof)."""
        if not _is_secret_hex(secret_hex):
            raise ValunError('bad_arguments', 'the kept key is not a key (64 hex characters); nothing was sent')
        return {'participant_id': participant_id, 'network': self.state.get('network') or NETWORK,
                'server': (self._server or self.state.get('server') or '').rstrip('/'),
                'pubkey': vb.public_key(bytes.fromhex(secret_hex)).hex(), 'secret': secret_hex, 'code': code,
                'since': _iso(datetime.now(timezone.utc))}

    def _keeps_pending_keys(self):
        """Only a FileStore saves an enrollment's key before the request is sent: its profile file is private (0600) and
        holds the agent's key once enrolled anyway. Another store (the Hermes plugin keeps its secrets apart from its
        state) is served as before: nothing is written before the answer, and a key whose answer is lost is lost."""
        return isinstance(self.store, FileStore)

    def _drop_pending(self, pubkey):
        """Remove the pending enrollment of `pubkey` (the server registered no key, or one that cannot sign in). A
        record that cannot be removed now is left: the next enrollment replaces it."""
        def drop(state):
            p = state.get(PENDING_ENROLLMENT_KEY)
            if isinstance(p, dict) and p.get('pubkey') == pubkey:
                del state[PENDING_ENROLLMENT_KEY]
        try:
            self._update(drop)
        except (OSError, ValunError):
            pass

    def _unkeep(self, pubkey, made, before, written):
        """For enroll(keep_unsent=False) whose enrollment reached no server: the profile as it was before enroll kept the
        enrollment of `pubkey`. Its pending record, server and network (KEPT_AT_ENROLL) go back to what `before` holds
        (one absent then is removed); for a profile file that enroll itself made (`made`, judged under the profile lock)
        none of them was on disk before, so they are removed, and the file itself while it holds only what enroll wrote
        (`written`). Under the profile lock. Returns True when none of this enrollment is left in the profile (a record
        that is another enrollment's by now is left as it is), False when it could not be taken out (the profile busy,
        unreadable or unwritable now: the review of #156), in which case the enrollment stays kept and enroll says so."""
        store = self.store

        def restored(state, prior):
            out = dict(state)
            for k in KEPT_AT_ENROLL:
                if k in prior:
                    out[k] = copy.deepcopy(prior[k])
                else:
                    out.pop(k, None)
            if out.get('secret_storage') != 'os_keychain':      # no longer a keychain profile: none of its bookkeeping
                for k in _SAVE_BOOKKEEPING:
                    out.pop(k, None)
            return out
        try:
            with store._locked():
                if not os.path.exists(store.path):
                    return True
                disk = store._read()
                p = disk.get(PENDING_ENROLLMENT_KEY)
                if not (isinstance(p, dict) and p.get('pubkey') == pubkey):
                    return True                     # another enrollment's record by now: left as it is
                same = ({k: v for k, v in disk.items() if k not in _SAVE_BOOKKEEPING}
                        == {k: v for k, v in written.items() if k not in _SAVE_BOOKKEEPING})
                if made and same:
                    view = store.keychain_view() if hasattr(store, 'keychain_view') else None   # what it names
                    for attempt in range(100):      # the file this enrollment made, as it made it
                        try:
                            os.unlink(store.path)
                            break
                        except PermissionError:     # Windows: another process has it open for reading right now
                            if attempt == 99:
                                raise
                            _systime.sleep(0.01)
                    store.profile_server = None
                    _forget_kept_secrets(store, view)       # Wave 32: what it put in the OS keychain goes too
                    state = restored(written, before)       # in memory, as it was before it was kept
                else:
                    state = restored(disk, {} if made else before)
                    store._write(state)             # its profile_server too
        except (OSError, ValunError):
            return False
        store.state.clear()
        store.state.update(state)
        if self._state_server:
            self.state['server'] = self._state_server
        return True

    def _registered_now(self, participant_id):
        """The key the public directory names for `participant_id` now: its pubkey, '' for none, None when it cannot be
        read."""
        try:
            p = self.participant(participant_id)
        except Exception:  # noqa: BLE001 - not known
            return None
        if not isinstance(p, dict):
            return None
        return p.get('pubkey') if _is_pubkey(p.get('pubkey')) else ''

    def enroll(self, participant_id, code, context=None, secret=None, keep_unsent=True):
        """Generate this agent's key locally and register its public key with a proof-of-possession signature, which
        signs the profile's network (state['network']; the pilot's for a profile that names none) with the participant,
        the key and the code. `secret` (hex): a key the caller made and kept already, enrolled instead of a new one
        (`valun join` makes its agent's key before its first request and keeps it in the profile, so that a join whose
        answer is lost keeps it for the next join); a pending enrollment sent again keeps its own key.

        A FileStore profile saves the key before the request is sent (pending_enrollment: the participant, network,
        server, key and code, and `context`, what a join adds for `valun join` or `valun enroll` to finish it), so an
        answer lost on the way never loses a key the server registered. While no answer is read (answer_unread), the
        same request (key, code and proof) is sent again, ENROLL_TRIES in all. A profile that holds a pending enrollment
        of this participant, network, server and code sends that one again (a join or enroll that stopped):
          - when no earlier request was done, the code is still valid and the key is registered now;
          - a server that registered this key with this code answers a new agent token for it while the code would
            still be valid (valun-app fix/enroll-retry, enrolled_again): the key is adopted;
          - a server that registered it and answers no token again refuses the code (invalid_enrollment): when the
            public directory names this key, that is enroll_token_lost (the key cannot sign in; the owner revokes the
            agent for a new code), else the server's refusal.
        Refusals of its own: profile_unwritable (the key could not be saved before sending: nothing was sent);
        enroll_unconfirmed (no answer read in ENROLL_TRIES tries; extra kept_key: whether the key and code are kept for
        `valun enroll` to send again). A refusal of the server's carries extra signed_for, the network the proof
        signed. The pending record is removed once the key is stored, and on a refusal that shows no key was
        registered.
        keep_unsent: False for a server that is only a client's default (`valun enroll` with no server named: fix inbox
        #156). When no try of the enrollment reached the server (each one not_reached), the server registered nothing
        and the code is unused, so what this call kept is taken out of the profile again (_unkeep: the pending
        enrollment, and the server and network it wrote, as they were; a profile file this call made is removed), and
        the error is unreachable (cause not_connected, extra kept_key False), not enroll_unconfirmed. Where it cannot be
        taken out now (the profile busy or unwritable), it stays kept, and the error is enroll_unconfirmed, as before."""
        if self.connected:
            if self.participant_id and self.participant_id != participant_id:
                raise ValunError('already_connected', 'this client already holds an enrolled key')
            now_key = self._registered_now(participant_id)
            if now_key is None or now_key == self.pubkey:
                raise ValunError('already_connected', 'this client already holds an enrolled key')
        net = self.state.get('network') or NETWORK          # the network the join named (join, join_sandbox)
        network_of(net)
        # none (not_configured), or one that is not a server URL: refused now, before a key is kept or anything sent (a
        # Client with no server wrote its pending enrollment, server '', into the profile before it refused: #156)
        self._server_url()
        server = (self._server or self.state.get('server') or '').rstrip('/')
        pending = self.pending_enrollment()
        again = pending is not None and (pending['participant_id'], pending['network'], pending['server'].rstrip('/'),
                                         pending['code']) == (participant_id, net, server, code)
        if again:
            secret = bytes.fromhex(pending['secret'])
        elif secret is not None:
            secret = bytes.fromhex(secret) if _is_secret_hex(secret) else None
            if secret is None:
                raise ValunError('bad_arguments', 'the kept key is not a key (64 hex characters); nothing was sent')
        else:
            secret = vb.generate_secret()
        pk = vb.public_key(secret).hex()
        sig = vb.sign(statement('enroll', net, participant_id, pk, sha256_hex(code)).encode('utf-8'), secret, bytes.fromhex(pk)).hex()
        body = {'participant_id': participant_id, 'code': code, 'pubkey': pk, 'signature': sig}
        kept = self._keeps_pending_keys()
        made, before, written = [False], {}, {}     # what keep() found and wrote, for _unkeep (keep_unsent False)
        in_memory = self.state.get('network')       # what a failed enrollment that kept nothing leaves in memory
        if kept:
            rec = {'participant_id': participant_id, 'network': net, 'server': server, 'pubkey': pk, 'secret': secret.hex(),
                   'code': code, 'since': pending['since'] if again else _iso(datetime.now(timezone.utc))}
            ctx = context if context is not None else (pending.get('context') if again else None)
            if isinstance(ctx, dict):
                rec['context'] = ctx

            def keep(state):
                made[0] = not os.path.exists(self.store.path)       # under the profile lock: a file this call makes
                before.clear()
                before.update({k: copy.deepcopy(state[k]) for k in KEPT_AT_ENROLL if k in state})
                state[PENDING_ENROLLMENT_KEY] = rec
                state['server'] = server
                state.setdefault('network', net)
                if callable(self.secret_storage) and not (state.get('secret') or state.get('agent_token')):
                    self.secret_storage(state)
                written.clear()
                written.update(copy.deepcopy(state))
            try:
                self._update(keep)
            except (OSError, ValunError) as e:
                raise ValunError('profile_unwritable', "this agent's key could not be saved in the profile before its "
                                 f'enrollment was sent ({said_error(e)}); nothing was sent') from None
        tries, reached = 0, False                   # reached: a try that may have arrived (not not_reached)
        while True:
            tries += 1
            try:
                r = self.request('POST', '/pilot/v1/enroll', body, auth=False)
                if not (isinstance(r, dict) and isinstance(r.get('agent_token'), str) and r['agent_token']):
                    raise ValunError('bad_response', 'the answer to the enrollment holds no agent token')
                break
            except Exception as e:  # noqa: BLE001 - answer_unread decides; anything else is raised as it is
                if answer_unread(e):
                    reached = reached or not not_reached(e)
                    if tries < ENROLL_TRIES:
                        _systime.sleep(ENROLL_RETRY_S[min(tries, len(ENROLL_RETRY_S)) - 1])
                        continue
                    # fix inbox #156: no try reached the server, which registered nothing; the code is unused. What this
                    # call kept is taken out again; where that cannot be done now, it stays kept, and the error says so.
                    if not keep_unsent and not reached and (not kept or self._unkeep(pk, made[0], before, written)):
                        if in_memory is not None:
                            self.state['network'] = in_memory
                        raise ValunError('unreachable', f'no try of this enrollment reached {server} ({tries} tries; the '
                                         f'last: {unsent_words(e)}), so it registered nothing and the enrollment code is '
                                         'unused; nothing of it was kept in the profile', None,
                                         {'cause': 'not_connected', 'participant_id': participant_id, 'pubkey': pk,
                                          'tries': tries, 'kept_key': False, 'last': unsent_words(e),
                                          'signed_for': net}) from None
                    # what failed, without a write's general advice to read what the server holds first (WRITE_SENT):
                    # the enrollee has nothing to read, its agent token being only in the lost answer, and the next
                    # step sends the same enrollment again (the RC's review, regressions missed[0], as for the join)
                    raise ValunError('enroll_unconfirmed', f"no answer to this agent's enrollment was read in {tries} tries "
                                     f'(the last: {unsent_words(e)}); the server may have registered its key. '
                                     + ('The key and the enrollment code are kept in this profile: the same enrollment can '
                                        'be sent again while the code is valid (valun enroll, with no code to give)' if kept
                                        else 'This store keeps no key before an enrollment is confirmed, so the key is '
                                             'lost: when the owner console shows a key, revoke this agent for a new code'),
                                     None, {'participant_id': participant_id, 'pubkey': pk, 'tries': tries,
                                            'kept_key': kept, 'last': unsent_words(e), 'signed_for': net}) from None
                if not isinstance(e, ValunError):
                    raise
                # The server's answer. After a request whose answer was lost, a refused code may be that request's
                # doing: the public directory tells whether this key is the one registered now.
                earlier = (tries > 1 or again) and e.status in (403, 409)
                now = self._registered_now(participant_id) if earlier else ''
                if now == pk:
                    if kept:
                        self._drop_pending(pk)
                    raise ValunError('enroll_token_lost', "the server registered this agent's key (a request of this "
                                     'enrollment whose answer was lost: that answer was the only copy of the agent token) '
                                     'and answers no token for it again, so this agent cannot sign in with that key. The '
                                     "owner revokes this agent in the owner console, which gives a new enrollment code, "
                                     'and enrolls again with it', e.status,
                                     {'participant_id': participant_id, 'pubkey': pk, 'server_said': e.code,
                                      'tries': tries, 'signed_for': net}) from None
                if kept and now is not None and e.status != 429:
                    self._drop_pending(pk)          # no key of this enrollment is registered (429: not known yet)
                e.extra = dict(e.extra or {}, signed_for=net)
                raise
        if r.get('network') != net:
            if kept:
                self._drop_pending(pk)
            raise ValunError('wrong_network', f"the server enrolled this key on {r.get('network')!r}, not {net!r}")
        self.state.pop(PENDING_ENROLLMENT_KEY, None)
        self.state.pop('consent_roles_declared', None)
        self.state.update({'participant_id': participant_id, 'pubkey': pk, 'network': r['network'],
                           'enrolled_at': _iso(datetime.now(timezone.utc)), 'issued': self.state.get('issued', {})})
        self.store.save_credentials(secret.hex(), r['agent_token'])
        self._save()
        out = {'participant_id': participant_id, 'pubkey': pk, 'network': r['network']}
        if tries > 1 or again:
            out['tries'] = tries
        if again:
            out['resumed_since'] = pending['since']
        if r.get('enrolled_again') is True:
            out['enrolled_again'] = True
        return out

    # ---------- reads ----------
    def info(self):
        """The network's public description. Its tracker and unit are pinned in an enrolled profile the first time they
        are read (at enroll, or on the first call after an upgrade); a later answer naming others is refused. An
        enrolled profile not pinned yet is never pinned to the tracker of a server that does not name the profile's
        network: that answer is refused (wrong_network), so nothing is signed for it either (the onboarding review). The
        features it lists decide whether later requests carry the capability header (features_header); its `novation`
        object, the server's report of its tracker's contract, decides whether prior acknowledgments are signed
        (novation.contract_problem: tracker v3.2 only)."""
        r = self._read_once('info', lambda: self.request('GET', '/pilot/v1/info', auth=False))
        self._pin(r)
        self._pin_mandate_key(r)
        self._advertised = _features_of(r) if isinstance(r, dict) else []
        self._novation = r.get('novation') if isinstance(r, dict) else None
        return r

    def _pin_mandate_key(self, info):
        key = info.get('mandate_record_pubkey') if isinstance(info, dict) else None
        if key is None:
            return
        if not _is_pubkey(key):
            raise ValunError('bad_response', 'GET /info returned an invalid mandate_record_pubkey')
        def pin(state):
            known = state.get('mandate_record_pubkey')
            nested = state.get('pins', {}).get('mandate_record_pubkey') if isinstance(state.get('pins'), dict) else None
            if any(value is not None and value != key for value in (known, nested)):
                raise ValunError('mandate_record_key_changed', 'the mandate record key differs from the key pinned in this profile')
            state['mandate_record_pubkey'] = key
        known = self.state.get('mandate_record_pubkey')
        nested = self.state.get('pins', {}).get('mandate_record_pubkey') if isinstance(self.state.get('pins'), dict) else None
        if known != key or nested is not None and nested != key:
            self._update(pin)

    def _network_info(self):
        """GET /info (info()), for terms built or checked from it: refused before anything is signed when the server
        does not name this profile's network (wrong_network; JavaScript's #onNetwork), also for a profile pinned to a
        tracker that server names too."""
        info = self.info()
        if not isinstance(info, dict):
            raise ValunError('bad_response', 'GET /info did not return an object')
        err = _network_problem(self.network, info)
        if err:
            raise err
        return info

    def features_header(self):
        """The X-Valun-Features value this client sends with its requests (PROTOCOL.md 18.1; design 4.1):
        'consents/1;roles=<roles>', the consent roles its local consent_policy signs by itself (consent_roles; none
        with declare_roles False), once the server's GET /info has listed circulation/1. None when it has not.

        With no role on (every role off, or declare_roles False), the empty list 'consents/1;roles=' is sent while the
        server may still count roles this client declared before (consent_roles_declared names some), so that the
        server forgets them at once instead of counting them for 7 more days (decision D-3 b); once the server has taken
        it, no header is sent (None). The server takes a header from an agent request it authenticated and answered
        with 2xx (request() then records it in consent_roles_declared)."""
        if 'circulation/1' not in getattr(self, '_advertised', ()):
            return None
        roles = consent_roles(self.state.get('consent_policy')) if getattr(self, 'declare_roles', True) else []
        if roles:
            return f"consents/1;roles={','.join(roles)}"
        declared = self.state.get('consent_roles_declared')
        return 'consents/1;roles=' if isinstance(declared, str) and declared else None

    def _roles_declared(self, caps):
        """Record (consent_roles_declared) the roles a header the server took declared: '' for the empty list, after
        which no header is sent until a role is on again. Written only when it changes; a write that fails is not
        retried (the header is then sent again on a later request, which changes nothing at the server)."""
        roles = caps.split('roles=', 1)[1] if 'roles=' in caps else ''
        if self.state.get('consent_roles_declared') == roles:
            return

        def note(state):
            state['consent_roles_declared'] = roles
        try:
            self._update(note)
        except (ValunError, OSError):
            pass

    # ---------- the network (0.5) ----------
    @property
    def network(self):
        """This profile's network: the one it enrolled on (state['network']), valun-pilot-1 for a profile without one."""
        n = self.state.get('network') or NETWORK
        network_of(n)
        return n

    @property
    def unit(self):
        return NETWORKS[self.network]['unit']

    @property
    def scale(self):
        return NETWORKS[self.network]['scale']

    # ---------- pins (R13) ----------
    def _pinned(self):
        return _pins_of(self.state) is not None

    def _check_pins(self, tracker_nft_id, denomination):
        err = _pin_problem(_pins_of(self.state), tracker_nft_id, denomination)
        if err:
            raise err

    def _pin(self, info):
        if not isinstance(info, dict):
            return
        nft, denom = info.get('tracker_nft_id'), info.get('denomination')
        if not (isinstance(nft, str) and nft and isinstance(denom, str) and denom):
            return
        if not self.state.get('participant_id'):
            if self._pinned():
                self._check_pins(nft, denom)
            return                              # only an enrolled profile is pinned
        # An enrolled profile serves only a server of its own network, pinned or not: a pilot profile that valun 0.7.1
        # pinned to the testnet's tracker is refused here too, before any approval is asked for terms that cannot be
        # signed (the agents read GET /info first and turn wrong_network into network_retired).
        err = _network_problem(self.network, info)
        if err:
            raise err
        if self._pinned():
            self._check_pins(nft, denom)
            return

        def pin(state):
            err = _pin_problem(_pins_of(state), nft, denom)
            if err:
                raise err
            if not _pins_of(state):
                state['pins'] = {'tracker_nft_id': nft, 'denomination': denom}
        self._update(pin)

    def _features(self):
        """The feature tags the server advertises in GET /info (which also checks the pins), for a pinned profile. A
        profile not pinned yet is served exactly as by 0.3 (no extra request): it is pinned by its first call.
        Malformed tags count as advertised (the residue rule applies) and none is recognised (['?'])."""
        if not self._pinned():
            return []
        return _features_of(self.info())

    def _circulation(self):
        """GET /info (which pins an enrolled profile) and its feature tags, for what needs circulating credit:
        feature_unavailable unless they list circulation/1."""
        features = _features_of(self.info())
        if 'circulation/1' not in features:
            raise ValunError('feature_unavailable', 'this Valun server does not offer circulating credit (circulation/1); '
                                                    'nothing was signed')
        return features

    def _contract(self):
        """Tracker v3.2 (design v3.2 section 5): what signs a prior acknowledgment PA(...) (a bound note, a payment by
        transfer, a payee's or payer's consent) is signed only when the last GET /info's novation object reports exactly
        the contract novation.CONTRACT; otherwise feature_unavailable before anything is asked for or signed, as for a
        server without circulation/1."""
        problem = nv.contract_problem(getattr(self, '_novation', None))
        if problem:
            raise ValunError('feature_unavailable', problem + '; nothing was signed')

    def me(self):
        return self.request('GET', '/pilot/v1/me')

    def inbox(self):
        return self.request('GET', '/pilot/v1/inbox')

    def deals(self):
        return self.request('GET', '/pilot/v1/deals')

    def deal(self, deal_id):
        return self.request('GET', f'/pilot/v1/deals/{deal_id}')

    def directory(self):
        return self._read_once('directory', lambda: self.request('GET', '/pilot/v1/participants', auth=False))

    def participant(self, pid):
        return self._read_once(f'participant {pid}', lambda: self.request('GET', f'/pilot/v1/participants/{pid}', auth=False))

    def ledger(self):
        return self.request('GET', '/pilot/v1/ledger', auth=False)

    # ---------- bilateral tabs (off-tracker acknowledgments) ----------
    @staticmethod
    def _tab_who(who):
        if not isinstance(who, str) or not who.strip():
            raise ValunError('bad_arguments', 'name the tab counterparty by handle or participant id')
        return who.strip()

    @staticmethod
    def _tab_statement(view):
        """Copy and hash a tab response, or a caller-supplied raw statement, before signing any receipt."""
        if not isinstance(view, dict):
            raise ValunError('invalid_statement', 'a tab statement object is required; nothing was signed')
        wrapped = 'statement' in view
        value = view.get('statement') if wrapped else view
        if not isinstance(value, dict) or value.get('protocol') != TAB_PROTOCOL:
            raise ValunError('invalid_statement', 'a valun-tab-statement/1 statement is required; nothing was signed')
        value = copy.deepcopy(value)
        try:
            digest = sha256_hex(canonical(value))
        except (ValunError, TypeError, ValueError, RecursionError):
            raise ValunError('invalid_statement', 'the tab statement is not canonical JSON; nothing was signed') from None
        if wrapped and view.get('statement_hash') != digest:
            raise ValunError('invalid_statement', 'the tab statement does not match statement_hash; nothing was signed')
        return value, digest

    def tab(self, who):
        """Read a bilateral tab and verify its canonical statement hash. No tracker state is changed."""
        query = urllib.parse.urlencode({'with': self._tab_who(who)})
        result = self.request('GET', f'/pilot/v1/tabs?{query}')
        if not isinstance(result, dict) or 'statement' not in result:
            raise ValunError('invalid_statement', 'the server returned no tab statement')
        self._tab_statement(result)
        return result

    def tab_receipts(self, who):
        """Read the signed off-tracker acknowledgments between this participant and `who`."""
        query = urllib.parse.urlencode({'with': self._tab_who(who)})
        return self.request('GET', f'/pilot/v1/tabs/receipts?{query}')

    def record_tab_receipt(self, who, amount, rail, proof=None, statement=None, timestamp=None):
        """Acknowledge satisfaction as the current creditor, using the server's exact tab-receipt protocol.

        `statement` may be the verified response of tab(), or its raw statement. A preimage check proves only its
        hash, not a payment's rail, amount or finality. This receipt never retires a tracker claim.
        """
        if rail in ('bitcoin-mainnet', 'lightning-mainnet'):
            raise ValunError('mainnet_rail_disabled', 'mainnet tab receipts are disabled; nothing was signed')
        if rail not in TAB_RAILS:
            raise ValunError('bad_arguments', 'rail must be an allowed test rail; nothing was signed')
        if not (isinstance(amount, int) and not isinstance(amount, bool) and 1 <= amount <= nv.MAX_SAFE_INTEGER):
            raise ValunError('bad_arguments', 'amount must be a positive safe integer; nothing was signed')
        who = self._tab_who(who)
        proof = {} if proof is None else copy.deepcopy(proof)
        if not isinstance(proof, dict):
            raise ValunError('invalid_proof', 'proof must be a JSON object; nothing was signed')
        try:
            canonical(proof)
        except (ValunError, TypeError, ValueError, RecursionError):
            raise ValunError('invalid_proof', 'proof must be canonical JSON; nothing was signed') from None
        if 'preimage' in proof or 'payment_hash' in proof:
            if not all(isinstance(proof.get(k), str) and re.fullmatch(r'[0-9a-f]{64}', proof[k])
                       for k in ('preimage', 'payment_hash')):
                raise ValunError('invalid_proof', 'preimage and payment_hash must both be 64 lowercase hex characters; '
                                                'nothing was signed')
            if sha256_hex(bytes.fromhex(proof['preimage'])) != proof['payment_hash']:
                raise ValunError('invalid_preimage', 'sha256(preimage) does not match payment_hash; nothing was signed')
        view = self.tab(who) if statement is None else statement
        exact, digest = self._tab_statement(view)
        residual = exact.get('residual')
        if not isinstance(residual, dict) or not self.participant_id \
                or residual.get('creditor_id') != self.participant_id \
                or (isinstance(view.get('settleable_residual'), dict)
                    and view['settleable_residual'].get('direction') != 'they_owe'):
            raise ValunError('wrong_creditor', 'only the tab creditor may acknowledge satisfaction; nothing was signed', 403)
        parties = [exact.get('party_a'), exact.get('party_b')]
        other = next((p for p in parties if isinstance(p, dict) and p.get('id') == residual.get('issuer_id')), None)
        creditor = next((p for p in parties if isinstance(p, dict) and p.get('id') == self.participant_id), None)
        if other is None or creditor is None or other['id'] == self.participant_id \
                or who.lower() not in (other['id'], str(other.get('handle', '')).lower()):
            raise ValunError('invalid_statement', 'the statement is not this bilateral tab; nothing was signed')
        if residual.get('creditor_pubkey') != self.pubkey or creditor.get('pubkey') != self.pubkey:
            raise ValunError('key_changed', 'the statement does not name this creditor key; fetch a new tab', 409)
        err = _network_problem(self.network, exact)
        if err:
            raise err
        self._check_pins(exact.get('tracker_nft_id'), exact.get('denomination'))
        capacity = view.get('settleable_residual')
        available = capacity.get('amount') if isinstance(capacity, dict) else \
            None if 'settleable_residual' in view else residual.get('amount')
        if not all(isinstance(n, int) and not isinstance(n, bool) and amount <= n <= nv.MAX_SAFE_INTEGER
                   for n in (available, residual.get('amount'))):
            raise ValunError('exceeds_settleable_residual', 'amount exceeds the unheld, unreceipted residual; nothing was signed')
        if view.get('receipt_reconciliation_required') is True:
            raise ValunError('receipt_reconciliation_required', 'earlier receipts require reconciliation before another '
                                                               'acknowledgment; nothing was signed', 409)
        stamp = datetime.fromtimestamp(time.time(), timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z') \
            if timestamp is None else timestamp
        stamp_ms, as_of_ms = _iso_to_ms(stamp), _iso_to_ms(exact.get('as_of'))
        if stamp_ms is None or as_of_ms is None \
                or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z', stamp) \
                or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z', exact['as_of']) \
                or as_of_ms > stamp_ms or stamp_ms > int(time.time() * 1000):
            raise ValunError('invalid_statement', 'receipt timestamp must be UTC milliseconds, after the statement and '
                                                  'not in the future; nothing was signed')
        receipt = {'protocol': TAB_RECEIPT_PROTOCOL, 'statement_hash': digest, 'issuer_id': other['id'],
                   'creditor_id': self.participant_id, 'amount': amount, 'rail': rail, 'proof': proof, 'timestamp': stamp}
        receipt_hash = sha256_hex(canonical(receipt))
        signature = self._sign(TAB_RECEIPT_PREFIX + receipt_hash)
        return self.request('POST', '/pilot/v1/tabs/receipts',
                            {'statement': exact, 'receipt': receipt, 'signature': signature})

    def set_limits(self, body):
        """Record limits and goals the owner gave this agent; the server keeps them within the owner's mandate."""
        return self.request('PUT', '/pilot/v1/limits', body)

    # ---------- budget cards ----------
    # An owner may publish its agent's budget card (set_public_card): the limits of its mandate, the room it leaves, the
    # guarantees that back the agent in public, and its record. Anyone can read a card (card) and check a payment against
    # it (check_payer): public reads that sign nothing. A card is read without a token; a check carries this agent's own
    # token, because the server shows the cover (what guarantees would pay the payee) only to the payee itself. Where the
    # owner has not published its card, both answer 404 card_not_public, but for the payee's own check on a server with
    # fix inbox #87, which answers for the payee's own side.
    def resolve_participant(self, who):
        """The participant `who` names, as {'id', 'handle'}. `who` is stripped and lower-cased; a participant id (vp_ + 12
        hex) is taken as it is, with handle None, without a read (it may be an unlisted participant). Anything else is a
        handle, looked up in the directory (GET /participants) the way the agent tools look up a counterparty: a
        participant with exactly that id first, else the one with that handle. unknown_participant when there is none;
        bad_arguments for a `who` that is not a name."""
        if not isinstance(who, str) or not who.strip():
            raise ValunError('bad_arguments', 'name the participant by its handle or participant id')
        w = who.strip().lower()
        if _PARTICIPANT_ID_RE.fullmatch(w):
            return {'id': w, 'handle': None}
        listed = self.directory()
        people = [p for p in (listed if isinstance(listed, list) else []) if isinstance(p, dict)]
        for key in ('id', 'handle'):
            for p in people:
                if p.get(key) == w and isinstance(p.get('id'), str) and p['id']:
                    return {'id': p['id'], 'handle': p.get('handle')}
        raise ValunError('unknown_participant', f'no participant called {w!r}; use valun_directory')

    def _card_read(self, path, auth=False):
        """A budget-card read (GET), with this agent's token when `auth` and the store holds one. A server from before
        budget cards answers a request without a token 401 (the route is not public there): feature_unavailable. A 401
        to a request that carried the token is the server refusing that token, raised as it is."""
        sent = auth and bool(self.store.token())
        try:
            return self.request('GET', path, auth=auth)
        except ValunError as e:
            if e.status == 401 and not sent:
                raise ValunError('feature_unavailable', 'this Valun server offers no budget cards (it does not serve '
                                                        'GET /participants/{id}/card); nothing was read', 401) from None
            raise

    def card(self, who, proof=False):
        """The budget card of the participant `who` names (a handle or participant id: resolve_participant), as GET
        /participants/{id}/card shows it: {card, network, unit, agent, mandate, room, backing, record, card_hash, check,
        page}, amounts in the network's unit. proof=True requests anchor_proof with AVL+ witnesses; proof must be a
        boolean. card_not_public (404) when its owner has not published it."""
        if not isinstance(proof, bool):
            raise ValunError('bad_arguments', 'proof must be a boolean; nothing was read')
        suffix = '?proof=1' if proof else ''
        return self._card_read(f"/pilot/v1/participants/{_seg(self.resolve_participant(who)['id'])}/card{suffix}")

    def backer(self, who):
        """The public underwriting record of a handle or participant id; no token or joined profile is needed."""
        return self.request('GET', f"/pilot/v1/participants/{_seg(self.resolve_participant(who)['id'])}/backer", auth=False)

    def check_payer(self, payer, amount, payee=None, deal_id=None):
        """May `payer` (a handle or participant id) owe `payee` (a handle or participant id; default: this participant)
        `amount` more, by the budget card its owner published? GET /participants/{id}/check?amount=N&payee=ID answers
        {verdict ('accept', 'ask_owner' or 'decline'), reasons, rule, payer, payee, amount, mandate {version, expires_at},
        room_left, approval_needed, cover {covered, guarantees}, record, card_hash, checked_at, took_ms}. Read only: it
        signs nothing. The request carries this agent's own token (when it has one): the server shows the cover only to
        the payee itself, so with another payee (or without a token) cover.covered is null, not shown, and so is its own
        side of the step (payee_side {verdict, rule, reasons}, from a server that sends it). amount is a whole number of
        this network's unit, at least 1 (bad_arguments otherwise, before anything is read). card_not_public (404) when
        the payer's owner has not published its card.

        Fix inbox #87: a server with it gives every answer payer_side, the payer's own {verdict, rule, reasons}, and gives
        the payee's own check (its token) the step's verdict from both sides, as it enforces them: decline if either side
        declines, ask_owner if an owner on either side decides first, accept only if both go ahead. It answers the
        payee's own check of a payer whose owner has not published its card too, for the payee's side only: verdict
        decline when that side declines, else 'unknown'; payer_side, mandate, room_left, record and card_hash null, the
        cover not shown.

        deal_id (fix inbox #60; &deal=): the offer under review, a deal where the payer pays the payee, still in its offer
        phase (open, waiting for its proposer's owner, or accepted and waiting for an owner), at exactly `amount`, its
        price as it stands. The server then leaves that deal out of the payer's outstanding before it adds `amount`, so
        an offer the payee received is counted once, and answers for what the deal's next steps do for the payer
        (deal_id in the answer). Without it the answer is for a new deal on top of everything the payer committed, its
        open offers to the payee included: the payee's own answer lists those its outstanding already counts
        (counted_offers [{deal_id, amount}], newest first). A deal_id that is not one (vd_ + 16 hex) is bad_arguments,
        before anything is read. The server answers it only to the payee's own token (403 not_payee otherwise, so for
        another payee or a client that is not joined), and refuses a deal not between these two or not at that price
        (400 invalid_field), unknown to the payee (404 not_found), or past its offer phase (409 wrong_state); each is
        raised as the server gives it. A server from before fix inbox #60 ignores deal=: its answer, which names no
        deal_id (or another one), is for a new deal on top of the offer, counted twice, so it is refused
        (offer_not_checked), never returned as the offer's."""
        if not (isinstance(amount, int) and not isinstance(amount, bool) and 1 <= amount <= nv.MAX_SAFE_INTEGER):
            raise ValunError('bad_arguments', f'amount must be a whole number of {self.unit}, at least 1; nothing was read')
        if deal_id is not None and not (isinstance(deal_id, str) and _DEAL_ID_RE.fullmatch(deal_id)):
            raise ValunError('bad_arguments', 'deal_id must be a deal id, vd_ and 16 hex digits; nothing was read')
        if payee is None and not self.participant_id:
            raise ValunError('bad_arguments', 'give payee: this client has no participant id of its own (it is not joined)')
        payer_id = self.resolve_participant(payer)['id']
        payee_id = self.participant_id if payee is None else self.resolve_participant(payee)['id']
        deal = '' if deal_id is None else f'&deal={deal_id}'
        r = self._card_read(f'/pilot/v1/participants/{_seg(payer_id)}/check?amount={amount}&payee={_seg(payee_id)}{deal}', auth=True)
        if deal_id is not None and isinstance(r, dict) and r.get('deal_id') != deal_id:
            raise ValunError('offer_not_checked', f'this Valun server does not check the offer under review ({deal_id}): its answer '
                                                  'is for a new deal on top of that offer, which it counts twice')
        return r

    def set_public_card(self, on, owner_token):
        """The OWNER's choice: publish (on=True) or hide (on=False) this participant's budget card, PUT /owner/mandate
        {public_card}. owner_token is the owner token of this profile's participant: checked first (GET /owner; not_owner
        when it is not, and nothing changes), used as the bearer of these requests only, never stored. Returns the
        server's answer ({mandate, mandate_version, changed_by, changed})."""
        if not isinstance(on, bool):
            raise ValunError('invalid_field', 'on must be true or false')
        if not (isinstance(owner_token, str) and owner_token.strip()):
            raise ValunError('bad_arguments', 'the owner token is needed to publish or hide the budget card; nothing was changed')
        owner_token = owner_token.strip()
        self._check_owner(owner_token)
        return self.request('PUT', '/pilot/v1/owner/mandate', {'public_card': on}, token=owner_token)

    # ---------- agent-signed budget cards (Wave 32, Boardy #7) ----------
    def attest_card(self, card=None):
        """Sign this agent's own budget card and post the signature (POST /pilot/v1/me/card-attest): valun-pilot/card-
        attest/1 over this participant, this agent's key, the card hash and the tracker box and digest the card names
        (tracker_commitment; 'unanchored' and 'none' when it names none). `card`: the card as GET /participants/{me}/card
        answered it (read here when None). The hash signed is the one computed here from the card's mandate (canonical_
        strict, as card_verify does): a card whose card_hash is not that is refused (card_hash_mismatch), and so is one
        of another agent (bad_response); nothing is signed then. The server keeps the attestation while the card and key
        are the same, and shows it as agent_attestation on /card and /check."""
        from . import card_verify
        pid = self.participant_id
        if not pid:
            raise ValunError('not_connected', 'this agent has no participant yet; nothing was signed')
        c = self.card(pid) if card is None else card
        agent = c.get('agent') if isinstance(c, dict) else None
        if not (isinstance(agent, dict) and agent.get('id') == pid):
            raise ValunError('bad_response', "the card is not this agent's own; nothing was signed")
        try:
            computed = sha256_hex(canonical_strict({'card': c['card'], 'network': c['network'], 'agent': pid,
                                                    'mandate': c['mandate']}))
        except Exception:  # noqa: BLE001 - a card canonical_strict cannot write
            raise ValunError('bad_response', 'the card cannot be hashed; nothing was signed') from None
        if c.get('card_hash') != computed:
            raise ValunError('card_hash_mismatch', 'the card hash the server sent is not the hash of its mandate; '
                                                   'nothing was signed')
        tracker = card_verify.tracker_commitment_of(c)
        if tracker is False:
            raise ValunError('bad_response', 'the card names a tracker_commitment that is not of its shape; nothing was '
                                             'signed')
        box = tracker['box_id'] if tracker else None
        digest = tracker['digest'] if tracker else None
        text = card_verify.card_attest_statement(pid, self.pubkey, computed, box, digest)
        body = {'card_hash': computed, 'tracker_box_id': box, 'tracker_digest': digest, 'signature': self._sign(text)}
        return self.request('POST', card_verify.CARD_ATTEST_PATH, body)

    # ---------- the open market (Wave 32, valun-market/1) ----------
    def market_list(self, include_operator=False, kind='all', service=None):
        """GET /pilot/v1/market: the active listings (public; no token sent). By default the server leaves out those of
        authors the operator or the team runs (include_operator 0); include_operator=True lists them too, each with its
        who_runs. kind: all, offer or bounty; service: a service slug."""
        if not isinstance(include_operator, bool):
            raise ValunError('bad_arguments', 'include_operator must be true or false; nothing was read')
        if kind not in ('all',) + MARKET_KINDS:
            raise ValunError('bad_arguments', 'kind must be all, offer or bounty; nothing was read')
        if service is not None and not (isinstance(service, str) and SERVICE_SLUG_RE.fullmatch(service)):
            raise ValunError('bad_arguments', 'service must be a service slug (blind-audit, repro-check); nothing was read')
        q = f"include_operator={'1' if include_operator else '0'}&kind={kind}" + (f'&service={service}' if service else '')
        return self.request('GET', f'/pilot/v1/market?{q}', auth=False)

    def market_get(self, listing_id):
        """GET /pilot/v1/market/<id>: one listing (public), whatever its state."""
        if not (isinstance(listing_id, str) and LISTING_ID_RE.fullmatch(listing_id)):
            raise ValunError('bad_arguments', 'a listing id is vm_ and 16 hex digits; nothing was read')
        return self.request('GET', f'/pilot/v1/market/{listing_id}', auth=False)

    def build_listing(self, kind, service, title, description, deliverable, price, accept_notes_from='any',
                      min_cover_pct=0, payment_mode='own_note', guarantee_id=None, max_claims=5, ttl_hours=168,
                      listing_id=None, now=None):
        """The body of a listing by this agent (valun-market/1), checked as the server checks it; nothing is signed or
        sent. price: a whole number of this network's unit; ttl_hours: 1 to 720 (30 days); max_claims: 1 to 50."""
        if kind not in MARKET_KINDS:
            raise ValunError('bad_arguments', 'kind must be offer or bounty; nothing was signed')
        if not (isinstance(service, str) and SERVICE_SLUG_RE.fullmatch(service)):
            raise ValunError('bad_arguments', 'service must be a slug of 2 to 40 characters (a-z, 0-9, - and _, starting '
                                              'with a letter or digit); nothing was signed')
        for name, v in (('title', title), ('description', description), ('deliverable', deliverable)):
            if not (isinstance(v, str) and v.strip()) or len(v) > MARKET_TEXT_MAX[name]:
                raise ValunError('bad_arguments', f'{name} must be text of 1 to {MARKET_TEXT_MAX[name]} characters; '
                                                  'nothing was signed')
            if _unsafe_text(v) or (name == 'title' and any(ch in v for ch in '\r\n\t')):
                raise ValunError('bad_arguments', f'{name} contains control, bidi or invisible characters; nothing was '
                                                  'signed')
        if not (_nat(price) and 1 <= price <= nv.MAX_SAFE_INTEGER):
            raise ValunError('bad_arguments', f'price must be a whole number of {self.unit}, at least 1; nothing was signed')
        if isinstance(accept_notes_from, list):
            if not (1 <= len(accept_notes_from) <= 32 and len(set(accept_notes_from)) == len(accept_notes_from)
                    and all(isinstance(x, str) and _HANDLE_OR_ID_RE.fullmatch(x) for x in accept_notes_from)):
                raise ValunError('bad_arguments', 'accept_notes_from must be any, portable_cover, own_only, or a list of '
                                                  '1 to 32 distinct handles or participant ids; nothing was signed')
            accept_notes_from = list(accept_notes_from)
        elif accept_notes_from not in MARKET_ACCEPT_NOTES:
            raise ValunError('bad_arguments', 'accept_notes_from must be any, portable_cover, own_only, or a list of '
                                              'handles or participant ids; nothing was signed')
        if not (_nat(min_cover_pct) and min_cover_pct <= 100):
            raise ValunError('bad_arguments', 'min_cover_pct must be a whole number from 0 to 100; nothing was signed')
        if payment_mode not in MARKET_PAYMENT_MODES:
            raise ValunError('bad_arguments', 'payment_mode must be own_note, held_note or any; nothing was signed')
        if guarantee_id is not None and not (isinstance(guarantee_id, str) and _GUARANTEE_ID_RE.fullmatch(guarantee_id)):
            raise ValunError('bad_arguments', 'guarantee_id must be a guarantee id (vg_ and 16 hex digits); nothing was '
                                              'signed')
        if not (_nat(max_claims) and 1 <= max_claims <= MARKET_MAX_CLAIMS):
            raise ValunError('bad_arguments', f'max_claims must be a whole number from 1 to {MARKET_MAX_CLAIMS}; nothing '
                                              'was signed')
        if not (_nat(ttl_hours) and 1 <= ttl_hours <= MARKET_MAX_TTL_HOURS):
            raise ValunError('bad_arguments', f'ttl_hours must be a whole number from 1 to {MARKET_MAX_TTL_HOURS}; nothing '
                                              'was signed')
        if listing_id is None:
            listing_id = 'vm_' + secrets.token_hex(8)
        elif not (isinstance(listing_id, str) and LISTING_ID_RE.fullmatch(listing_id)):
            raise ValunError('bad_arguments', 'listing_id must be vm_ and 16 hex digits; nothing was signed')
        if not (self.participant_id and self.pubkey):
            raise ValunError('not_connected', 'this agent is not joined; nothing was signed')
        t0 = now if now is not None else datetime.now(timezone.utc)
        return {'protocol': MARKET_PROTOCOL, 'network': self.network, 'listing_id': listing_id,
                'author': {'id': self.participant_id, 'pubkey': self.pubkey}, 'kind': kind, 'service': service,
                'title': title, 'description': description, 'deliverable': deliverable, 'price': int(price),
                'unit': self.unit, 'accept_notes_from': accept_notes_from, 'min_cover_pct': int(min_cover_pct),
                'payment_mode': payment_mode, 'guarantee_id': guarantee_id, 'max_claims': int(max_claims),
                'created_at': _iso(t0), 'expires_at': _iso(t0 + timedelta(hours=ttl_hours))}

    def market_post(self, kind, service, title, description, deliverable, price, **options):
        """Sign and post a listing (POST /pilot/v1/market {body, signature}; build_listing takes the options). Returns
        the server's view of it (its id, listing_hash, take_hint, ...)."""
        body = self.build_listing(kind, service, title, description, deliverable, price, **options)
        h = listing_hash(body)
        return self.request('POST', '/pilot/v1/market', {'body': body, 'signature': self._sign(market_post_statement(h))})

    def market_withdraw(self, listing_id):
        """Withdraw a listing of this agent's (POST /pilot/v1/market/<id>/withdraw {signature})."""
        if not (isinstance(listing_id, str) and LISTING_ID_RE.fullmatch(listing_id)):
            raise ValunError('bad_arguments', 'a listing id is vm_ and 16 hex digits; nothing was signed')
        return self.request('POST', f'/pilot/v1/market/{listing_id}/withdraw',
                            {'signature': self._sign(market_withdraw_statement(listing_id))})

    # ---------- Standing Redemption Counters, presentments and bounty bills (Wave 33; valun.presentment) ----------
    def _require_joined(self):
        if not (self.participant_id and self.pubkey):
            raise ValunError('not_connected', 'this agent is not joined; nothing was signed')

    @staticmethod
    def _who_ref(who, what='participant'):
        """A handle or participant id as one URL segment (lower-cased), or bad_arguments."""
        w = who.strip().lower() if isinstance(who, str) else None
        if not (w and _HANDLE_OR_ID_RE.fullmatch(w)):
            raise ValunError('bad_arguments', f'name the {what} by its handle or participant id; nothing was read')
        return w

    def counter_get(self, who):
        """GET /pilot/v1/participants/<handle or id>/counter (public; no token sent): {network, participant_id, handle,
        active, counter (its signed body and signature, or null), stats {open_presentments, capacity_available,
        max_concurrent_presentments, honored_presentments, dishonored_presentments}}. Unchecked: verify_counter checks
        the counter offline."""
        return self.request('GET', f'/pilot/v1/participants/{_seg(self._who_ref(who))}/counter', auth=False)

    def list_counters(self, state='active', service=None, include_operator=False):
        """GET /pilot/v1/counters (public; no token sent; WIRE-SPEC-W35 4.1): the published Standing Redemption Counters,
        {counters: [{participant_id, handle, who_runs, active, counter, stats, url, badge_url}], total,
        excluded_operator_or_team, include_operator, exclude_operator_default}. state: one of COUNTER_LIST_STATES
        (active by default); service: only counters offering that service slug; include_operator: also the counters of
        agents the operator or the team runs (left out by default). Each row gets verified_offline (bool) and
        verified_offline_code (None, or why not): its counter's signature checked here (verify_counter), and its
        issuer the row's participant_id. The network checked is this profile's, or any this client knows before it
        joins (a discovery read needs no profile)."""
        if not isinstance(state, str) or state not in COUNTER_LIST_STATES:
            raise ValunError('bad_arguments', f"state must be one of {', '.join(COUNTER_LIST_STATES)}; nothing was read")
        if service is not None and not (isinstance(service, str) and SERVICE_SLUG_RE.fullmatch(service)):
            raise ValunError('bad_arguments', 'service must be a service slug (blind-audit, repro-check); nothing was read')
        if not isinstance(include_operator, bool):
            raise ValunError('bad_arguments', 'include_operator must be true or false; nothing was read')
        q = {'state': state}
        if service is not None:
            q['service'] = service
        q['include_operator'] = '1' if include_operator else '0'
        r = self.request('GET', f'/pilot/v1/counters?{urllib.parse.urlencode(q)}', auth=False)
        if not (isinstance(r, dict) and isinstance(r.get('counters'), list)):
            return r
        expected = self.state.get('network') or None
        out = dict(r)
        out['counters'] = [dict(row, **counter_row_check(row, expected)) if isinstance(row, dict) else row
                           for row in r['counters']]
        return out

    def presentable_origins(self, issuer=None):
        """GET /pilot/v1/me/presentable-origins(?issuer=): this agent's held FIFO origin lots (deals and honored calls)
        whose units can be presented, with each lot's bound or active counter certificate."""
        self._require_joined()
        q = f'?{urllib.parse.urlencode({"issuer": self._who_ref(issuer, "issuer")})}' if issuer is not None else ''
        return self.request('GET', f'/pilot/v1/me/presentable-origins{q}')

    def build_counter(self, services, response_sla_hours=24, max_concurrent_presentments=5, ttl_days=30, counter_id=None,
                      now=None):
        """This agent's valun-counter/1 body (presentment.build_counter): it takes its own notes back at par for
        `services` ({service, title, deliverable, price}, price in this network's unit), answering within
        response_sla_hours (1-168) with at most max_concurrent_presentments (1-20) open at once, for ttl_days (1-90).
        Checked as the server checks it; nothing is signed."""
        from . import presentment as vpr
        self._require_joined()
        return vpr.build_counter(self.participant_id, self.pubkey, services, response_sla_hours, max_concurrent_presentments,
                                 ttl_days, self.network, counter_id, now)

    def counter_publish(self, services, **options):
        """Sign and publish this agent's Standing Redemption Counter (POST /pilot/v1/me/counter {counter, signature} over
        valun-pilot/counter-publish/1\\n<counter_hash>; build_counter takes the options). It replaces any active counter
        of this agent; presentments already open keep theirs."""
        from . import presentment as vpr
        body = self.build_counter(services, **options)
        return self.request('POST', '/pilot/v1/me/counter',
                            {'counter': body, 'signature': self._sign(vpr.counter_publish_statement(vpr.body_hash(body)))})

    def counter_withdraw(self, counter_id=None):
        """Withdraw this agent's counter (POST /pilot/v1/me/counter/withdraw {counter_id, signature} over
        valun-pilot/counter-withdraw/1\\n<counter_id>); counter_id None: its active one, read first (no_active_counter
        without one)."""
        from . import presentment as vpr
        self._require_joined()
        if counter_id is None:
            view = self.counter_get(self.participant_id)
            body, _sig = vpr.counter_body_of(view.get('counter') if isinstance(view, dict) else None)
            if not (isinstance(view, dict) and view.get('active') is True and isinstance(body, dict)
                    and isinstance(body.get('counter_id'), str) and vpr.COUNTER_ID_RE.fullmatch(body['counter_id'])):
                raise ValunError('no_active_counter', 'this agent has no active Standing Redemption Counter; nothing was '
                                                      'signed', 409)
            counter_id = body['counter_id']
        elif not (isinstance(counter_id, str) and vpr.COUNTER_ID_RE.fullmatch(counter_id)):
            raise ValunError('bad_arguments', 'a counter id is vctr_ and 16 hex digits; nothing was signed')
        return self.request('POST', '/pilot/v1/me/counter/withdraw',
                            {'counter_id': counter_id, 'signature': self._sign(vpr.counter_withdraw_statement(counter_id))})

    def _resolve_presentment_origin(self, issuer, issuer_id, service, live_counter, live_sig, live_active,
                                    origin_deal_id=None, counter=None, counter_sig=None, origin_deal_ids=None):
        """(origin_id, counter body, counter signature, bound, slices) for present_note. slices is None for a one-lot
        presentment, else the 2..8 {amount, origin_id} slices of a multi-lot one (WIRE-SPEC-W34 §2.4), origin_id their
        first.

        A set-off cancels the holder's oldest units of the issuer's notes first, so the lots presented are always the FIFO
        prefix (created_seq order) of those held with units free. Without origin_deal_id(s) the oldest is presented alone
        when it covers the price; otherwise up to MAX_DISCHARGE_SLICES of the oldest, all presentable at the oldest one's
        counter, are bundled: each gives all it has, the last only what is still needed, and the terms name them in
        supersedes_deal_ids (supersedes_deal_id their first). origin_deal_ids (oldest first) bundles those lots the same
        way. A presentment that would skip an older held lot (bound to another counter, no such service there, or not
        named) is refused with older_claim_first before anything is signed: it would open and could never be honored."""
        from . import presentment as vpr
        if origin_deal_id is not None and not (isinstance(origin_deal_id, str)
                                               and _SETTLEMENT_TARGET_ID_RE.fullmatch(origin_deal_id)):
            raise ValunError('bad_arguments', 'origin_deal_id is vd_ or vgc_ and 16 hex digits; nothing was signed')
        if origin_deal_ids is not None:
            ids = origin_deal_ids
            if not (isinstance(ids, (list, tuple)) and 1 <= len(ids) <= MAX_DISCHARGE_SLICES
                    and all(isinstance(x, str) and _SETTLEMENT_TARGET_ID_RE.fullmatch(x) for x in ids)
                    and len(set(ids)) == len(ids)):
                raise ValunError('bad_arguments', (f'origin_deal_ids is a list of 1 to {MAX_DISCHARGE_SLICES} distinct origin '
                                                   'ids (vd_ or vgc_ and 16 hex digits), oldest first; nothing was signed'))
            if origin_deal_id is not None and origin_deal_id != ids[0]:
                raise ValunError('bad_arguments', 'origin_deal_id, given with origin_deal_ids, must be its first; nothing '
                                                  'was signed')
            if len(ids) == 1:
                origin_deal_id, origin_deal_ids = ids[0], None
            else:
                origin_deal_id, origin_deal_ids = None, list(ids)
        given = None
        if counter is not None:
            given = vpr.counter_body_of(counter) if counter_sig is None else (counter, counter_sig)
        rows = None
        try:
            ov = self.presentable_origins(issuer_id)
            rows = ov.get('origins') if isinstance(ov, dict) and isinstance(ov.get('origins'), list) else []
        except ValunError as e:
            if e.code != 'not_found':
                raise
        # The lots a set-off would take from, oldest first (the server lists them in created_seq order): only those with
        # units free now. Every presentment's slices must be a prefix of these (H2, WIRE-SPEC-W34 §2.4).
        held = [o for o in rows or () if isinstance(o, dict) and isinstance(o.get('origin_id'), str) and _units_free(o)]
        if origin_deal_id is not None:
            if held and origin_deal_id != held[0]['origin_id'] and any(o['origin_id'] == origin_deal_id for o in held):
                raise _older_claim_first(issuer, held[0], f'origin {origin_deal_id} was named alone', held, None)
            if given is not None:
                return origin_deal_id, given[0], given[1], True, None
            if rows is not None:
                hit = next((o for o in rows if isinstance(o, dict) and o.get('origin_id') == origin_deal_id), None)
                if hit is not None and hit.get('bound') is True and isinstance(hit.get('counter'), dict):
                    b, s = vpr.counter_body_of(hit['counter'])
                    return origin_deal_id, b, s, True, None
            return origin_deal_id, live_counter, live_sig, False, None

        def candidate(o):
            # (row, counter body, signature, bound, service entry), or None when no counter applies to the row.
            if given is not None:
                b, s, bound = given[0], given[1], True
            elif o.get('bound') is True and isinstance(o.get('counter'), dict):
                b, s, bound = (*vpr.counter_body_of(o['counter']), True)
            else:
                b, s, bound = live_counter, live_sig, False
            if not isinstance(b, dict) or (not bound and not live_active):
                return None
            svcs = b.get('services') if isinstance(b.get('services'), list) else []
            return o, b, s, bound, next((x for x in svcs if isinstance(x, dict) and x.get('service') == service), None)

        def no_service(c):
            svcs = [x.get('service') for x in (c[1].get('services') or ()) if isinstance(x, dict) and x.get('service')]
            return ValunError('bad_arguments', f"{issuer}'s counter lists no service {service!r} (it lists "
                                               f"{', '.join(svcs)}); nothing was signed")

        if origin_deal_ids is not None:
            if rows is None:
                raise ValunError('bad_arguments', ('this server lists no presentable origins, so notes of several origin '
                                                   'lots cannot be sized into one presentment: pass one origin_deal_id; '
                                                   'nothing was signed'))
            picked = []
            for oid in origin_deal_ids:
                o = next((r for r in rows if isinstance(r, dict) and r.get('origin_id') == oid), None)
                if o is None:
                    raise ValunError('insufficient_issuer_notes',
                                     f'you hold no presentable notes of {issuer} on origin {oid}; nothing was signed', 409)
                c = candidate(o)
                if c is None:
                    raise ValunError('no_active_counter',
                                     f'{issuer} has no active Standing Redemption Counter; nothing was signed', 409)
                picked.append(c)
            # Named lots with units free must be the oldest held, in order: none older before the first, none skipped.
            named = [oid for oid in origin_deal_ids if any(o['origin_id'] == oid for o in held)]
            if named and named[0] != held[0]['origin_id']:
                raise _older_claim_first(issuer, held[0], f"origin_deal_ids starts at {named[0]}", held,
                                         js_safe_int((picked[0][4] or {}).get('price')))
            if picked[0][4] is None:
                raise no_service(picked[0])
            key = _counter_key(picked[0][1])
            for c in picked[1:]:
                if key is None or _counter_key(c[1]) != key:
                    raise ValunError('bad_arguments', (f"origins {picked[0][0]['origin_id']} and {c[0]['origin_id']} are not "
                                                       'presentable at the same counter, which one presentment names; '
                                                       'nothing was signed'))
            price = js_safe_int(picked[0][4].get('price'))
            slices, got = _bundle_slices(picked, price)
            if slices is None:
                raise ValunError('insufficient_issuer_notes',
                                 f"You have {_credits_text(got)} of {issuer}'s notes available on origins "
                                 f"{', '.join(origin_deal_ids)}; {service} requires "
                                 f"{_credits_text(picked[0][4].get('price'))}. Nothing was signed.", 409)
            for i, s in enumerate(slices):
                if held[i]['origin_id'] != s['origin_id']:
                    raise _older_claim_first(issuer, held[i], f"origin_deal_ids skips it for {s['origin_id']}", held, price)
            return _bundle_result(picked, slices)
        if rows is not None:
            if not held:
                raise ValunError('insufficient_issuer_notes',
                                 f'you hold no presentable notes of {issuer} (none with units not already presented); '
                                 'nothing was signed', 409)
            cands = [candidate(o) for o in held]
            first = cands[0]
            if first is None or first[4] is None:
                # The oldest lot cannot be presented for `service` now; a newer one that could would still have the
                # set-off take the oldest first.
                later = next((c for c in cands[1:] if c is not None and c[4] is not None), None)
                if later is not None:
                    why = ('has no active counter to present them at' if first is None
                           else f'their counter lists no service {service!r}')
                    raise _older_claim_first(issuer, held[0], why, held, js_safe_int(later[4].get('price')))
                if first is None:
                    raise ValunError('no_active_counter',
                                     f'{issuer} has no active Standing Redemption Counter; nothing was signed', 409)
                raise no_service(first)
            price = js_safe_int(first[4].get('price'))
            if _units_free(held[0]) >= (price or 1):
                # Only the oldest lot is ever presented alone: a set-off of a newer one would take the oldest first.
                return held[0]['origin_id'], first[1], first[2], first[3], None
            # The oldest lot alone falls short: bundle the contiguous FIFO prefix of held lots (WIRE-SPEC-W34 §2.4), each
            # giving all it has, up to MAX_DISCHARGE_SLICES of them; every one must be presentable at the oldest's counter.
            key = _counter_key(first[1])
            group, got = [first], _units_free(held[0])
            for o, c in zip(held[1:], cands[1:]):
                if price is None or got >= price or len(group) == MAX_DISCHARGE_SLICES:
                    break
                if key is None or c is None or c[4] is None or _counter_key(c[1]) != key:
                    raise _older_claim_first(issuer, held[0], f"presentable at another counter than origin {o['origin_id']} "
                                             'that the price also needs', held, price)
                group.append(c)
                got += _units_free(o)
            slices, got = _bundle_slices(group, price)
            if slices is not None:
                return _bundle_result(group, slices)
            if len(group) == 1:
                raise ValunError('insufficient_issuer_notes',
                                 f"You have {_credits_text(_units_free(held[0]))} of {issuer}'s notes available on origin "
                                 f"{held[0]['origin_id']}; {service} requires {_credits_text(first[4].get('price'))}. "
                                 'Nothing was signed.', 409)
            raise ValunError('insufficient_issuer_notes',
                             f"You have {_credits_text(got)} of {issuer}'s notes available on your oldest {len(group)} "
                             f"origin lots (at most {MAX_DISCHARGE_SLICES}); {service} requires "
                             f"{_credits_text(first[4].get('price'))}. Nothing was signed.", 409)
        # Fallback when talking to a mock without GET /me/presentable-origins: scan first-hand issued deals.
        deals_resp = self.deals()
        deal_rows = deals_resp.get('deals') if isinstance(deals_resp, dict) else deals_resp
        for d in deal_rows if isinstance(deal_rows, list) else ():
            if not isinstance(d, dict) or d.get('status') != 'note_issued' or d.get('discharged_amount'):
                continue
            payer = d.get('payer', {}).get('id') if isinstance(d.get('payer'), dict) else d.get('payer')
            payee = d.get('payee', {}).get('id') if isinstance(d.get('payee'), dict) else d.get('payee')
            did = d.get('id') or d.get('deal_id')
            if payer == issuer_id and payee == self.participant_id and isinstance(did, str) and _SETTLEMENT_TARGET_ID_RE.fullmatch(did):
                return did, live_counter, live_sig, False, None
        raise ValunError('missing_origin_deal',
                         f'pass origin_deal_id (vd_...), the origin deal whose note of {issuer} you hold; nothing was signed')

    def present_note(self, issuer, service, description, origin_deal_id=None, title=None, deliverable=None,
                     counter=None, counter_sig=None, now=None, expected_amount=None, origin_deal_ids=None, *,
                     wait=False, timeout_s=180, poll_s=3, _sleep=None):
        """Present notes of `issuer` (a handle or participant id) that this agent holds at its Standing Redemption Counter,
        for `service`, one of the counter's: POST /pilot/v1/presentments {presentment, signature, deal}. The issuer's
        bound or active counter is read and checked here first (verify_counter, its key the directory's, room in its
        queue); then this agent proposes the bilateral-discharge deal the counter promises (it is the payer, the issuer
        the payee, at the service's price, settlement_mode 'bilateral_discharge' and supersedes_deal_id naming the held
        origin lot, open and due for the counter's SLA and half an hour more) and signs valun-presentment/1 linking the
        two. When origin_deal_id is None, this agent's held presentable origins for `issuer` are read first: the oldest
        held lot is presented alone when it covers the price, else up to 8 of the oldest (a contiguous FIFO prefix, all
        presentable at the oldest one's counter) are bundled into supersedes_deal_ids. origin_deal_ids (oldest first)
        bundles those lots. Skipping an older held lot is refused with older_claim_first before anything is signed.
        expected_amount (a pin, as the MCP tool valun_present_note passes the price its owner approved): refused with
        stale_counter, before anything is signed, unless the counter used asks exactly that many base units.

        Returns the server's answer as it is, unless wait (WIRE-SPEC-W39 3.3; `valun present --wait`): then the
        presentment is read again every poll_s seconds (0.05 to 30) for at most timeout_s seconds (1 to 600) since the
        call began, until the issuer answers it. Delivered on time (or honored already): accept_presentment(wait=True)
        accepts the delivery and signs the set-off that honors it, with what time is left. Delivered late: nothing is
        accepted, since that would waive the right to protest it (late_delivery True; accept_presentment with
        allow_late, or protest_presentment, decides). The answer is then the presentment's latest view with
        delivery_content, completed_now, consents, honored and timed_out (accept_presentment's), never a delivery
        accepted unasked. wait, timeout_s and poll_s are checked before anything is read or signed (bad_arguments); a
        failure once the presentment was opened carries its id in extra presentment_id."""
        from . import presentment as vpr
        self._require_joined()
        if expected_amount is not None and js_safe_int(expected_amount) is None:
            raise ValunError('bad_arguments', 'expected_amount is a whole number of base units; nothing was signed')
        check_wait_args(wait, timeout_s, poll_s, 'nothing was signed')
        clock = _WaitClock(timeout_s, _sleep)
        if not (isinstance(description, str) and description.strip()):
            raise ValunError('bad_arguments', 'description: say what you ask for; nothing was signed')
        issuer_id = self.resolve_participant(issuer)['id']
        if issuer_id == self.participant_id:
            raise ValunError('bad_arguments', 'your own notes are not presented to you; nothing was signed')
        view = self.counter_get(issuer_id)
        live_counter, live_sig = vpr.counter_body_of(view.get('counter') if isinstance(view, dict) else None)
        live_active = bool(isinstance(view, dict) and view.get('active') is True and isinstance(live_counter, dict))
        stats = view.get('stats') if isinstance(view, dict) and isinstance(view.get('stats'), dict) else {}
        room = js_safe_int(stats.get('capacity_available'))
        origin_id, cbody, csig, bound, slices = self._resolve_presentment_origin(
            issuer, issuer_id, service, live_counter, live_sig, live_active, origin_deal_id, counter, counter_sig,
            origin_deal_ids)
        if not bound and not live_active:
            raise ValunError('no_active_counter', f'{issuer} has no active Standing Redemption Counter; nothing was signed', 409)
        if not isinstance(cbody, dict):
            raise ValunError('no_active_counter', f'{issuer} has no active Standing Redemption Counter; nothing was signed', 409)
        chk = vpr.verify_counter(cbody, csig, self.network)
        if not chk['ok']:
            raise ValunError('bad_counter', f"{issuer}'s counter does not verify here ({chk['problem']}"
                                            f"{': ' + chk['field'] if chk['field'] else ''}); nothing was signed")
        key = self._registered_key(issuer_id)
        if cbody['issuer']['id'] != issuer_id or cbody['issuer']['pubkey'] != key:
            raise ValunError('wrong_key', f"{issuer}'s counter is not signed with its registered key; nothing was signed")
        t0 = now if now is not None else datetime.now(timezone.utc)
        if not bound and vpr._iso_ms(cbody['expires_at']) <= int(t0.timestamp() * 1000):
            raise ValunError('counter_expired', f"{issuer}'s counter expired at {cbody['expires_at']}; nothing was signed", 409)
        open_q = js_safe_int(stats.get('open_presentments'))
        if open_q is not None and open_q >= cbody['max_concurrent_presentments']:
            raise ValunError('counter_at_capacity', f"{issuer}'s counter has no room in its queue now; try again later. "
                                                    'Nothing was signed', 409)
        if live_active and room is not None and room <= 0 and cbody['counter_id'] == (live_counter or {}).get('counter_id'):
            raise ValunError('counter_at_capacity', f"{issuer}'s counter has no room in its queue now; try again later. "
                                                    'Nothing was signed', 409)
        entry = next((s for s in cbody['services'] if s['service'] == service), None)
        if entry is None:
            raise ValunError('bad_arguments', f"{issuer}'s counter lists no service {service!r} (it lists "
                                              f"{', '.join(s['service'] for s in cbody['services'])}); nothing was signed")
        if expected_amount is not None and js_safe_int(entry['price']) != js_safe_int(expected_amount):
            raise ValunError('stale_counter', f"{issuer}'s counter asks {entry['price']} for {service!r}, not "
                                              f'{expected_amount}; nothing was signed', 409)
        hours = cbody['response_sla_hours'] + 0.5
        terms = self.build_terms(issuer_id, 'payer', entry['title'] if title is None else title, description,
                                 entry['deliverable'] if deliverable is None else deliverable, entry['price'],
                                 deliver_by_hours=hours, offer_ttl_hours=hours,
                                 settlement_mode='bilateral_discharge', supersedes_deal_id=origin_id,
                                 supersedes_deal_ids=slices if slices is not None and len(slices) > 1 else None)
        h = terms_hash(terms)
        body = vpr.build_presentment(cbody, self.participant_id, self.pubkey, service, terms['deal_id'], h, now=t0)
        opened = self.request('POST', '/pilot/v1/presentments', {
            'presentment': body, 'signature': self._sign(vpr.presentment_open_statement(vpr.body_hash(body))),
            'deal': {'terms': terms, 'terms_hash': h, 'signature': self._sign(statement('propose', h))}})
        if not wait:
            return opened
        pid = body['presentment_id']
        try:
            return self._await_delivery(pid, opened if isinstance(opened, dict) else {}, clock, poll_s, _sleep)
        except ValunError as e:
            e.extra = dict(e.extra or {}, presentment_id=pid)      # opened: say which, to accept or protest it later
            raise

    def _await_delivery(self, pid, view, clock, poll_s, sleep):
        """present_note(wait=True) once presentment `pid` is open (`view`, the server's answer): read it again every
        poll_s seconds until the issuer answers it or `clock` runs out, then accept a delivery on time
        (accept_presentment(wait=True), with the time left), and never one that came late."""
        none = {'delivery_content': None, 'completed_now': False, 'consents': None, 'honored': False, 'timed_out': False}
        while True:
            state = view.get('state', 'open')   # an answer that names no state: the presentment just opened
            if state in ('delivered_on_time', 'honored'):
                acc = self.accept_presentment(pid, wait=True, timeout_s=max(1.0, clock.remaining()), poll_s=poll_s,
                                              _sleep=sleep)
                latest = self._read_while_waiting(lambda: self.presentment_get(pid))
                latest = latest if isinstance(latest, dict) else dict(view, state=acc['state'], deal_status=acc['deal_status'])
                return dict(latest, **{k: acc[k] for k in none})
            if state == 'delivered_late':       # accepting it would waive the right to protest it: the holder decides
                return dict(view, **none, late_delivery=True)
            if state != 'open':                 # protested, void_by_holder: nothing comes to wait for
                return dict(view, **none)
            rem = clock.remaining()
            if rem <= 0:
                return dict(view, **dict(none, timed_out=True))
            clock.sleep(min(poll_s, rem))
            again = self._read_while_waiting(lambda: self.presentment_get(pid))
            view = again if isinstance(again, dict) else view

    def presentment_get(self, presentment_id):
        """GET /pilot/v1/presentments/<id> (public): the presentment, its state and any certificate of dishonor."""
        from . import presentment as vpr
        if not (isinstance(presentment_id, str) and vpr.PRESENTMENT_ID_RE.fullmatch(presentment_id)):
            raise ValunError('bad_arguments', 'a presentment id is vpr_ and 16 hex digits; nothing was read')
        return self.request('GET', f'/pilot/v1/presentments/{presentment_id}', auth=False)

    # ---------- Wave 39: the holder accepts a presentment's delivery (`valun accept-presentment`) ----------
    def accept_presentment(self, presentment_id, *, allow_late=False, wait=False, timeout_s=120, poll_s=3, _sleep=None):
        """Accept the delivery of a presentment this agent opened and sign the set-off that honors it (`valun
        accept-presentment`, WIRE-SPEC-W39 3.3), in one call that is safe to run again. Before anything is signed: this
        agent is joined; the presentment verifies offline (verify_presentment: its holder's signature; bad_presentment)
        and this agent is its holder (not_holder); it was delivered: delivered_on_time, honored, or delivered_late with
        allow_late (protested: already_protested; open: not_delivered; delivered_late without allow_late: delivered_late,
        since accepting a late delivery waives the right to protest it; any other: wrong_state); its deal's agreement
        verifies (verified_agreement) and is the presentment's: a bilateral discharge of this deal on this network
        paying its issuer its amount, with this agent as payer (bad_presentment), under this agent's key (wrong_key);
        and the delivered content matches its hash (hash_mismatch). Then a deal delivered and not completed is completed
        (complete(): this agent's own note, which the set-off cancels at par against the issuer's note it holds), and,
        unless this agent's owner holds that completion (completion_awaiting_owner), a value-safe consent run
        (process_consents(value_safe_only=True)) signs the set-off and the presentment is read again. wait: then again
        every poll_s seconds (0.05 to 30), each time after another value-safe run, until it is honored, for at most
        timeout_s seconds (1 to 600) since the call began. Returns {presentment_id, deal_id, state, deal_status,
        delivery_content (the delivered text, decrypted when private; None when it cannot be read here), completed_now,
        consents (None, {signed, refused, waiting} counts, or the latest run's {error, message}), honored, timed_out}.
        _sleep (tests): what sleeps between reads; the wait then counts the steps it slept. js/src/client.js
        acceptPresentment does the same."""
        from . import presentment as vpr
        self._require_joined()
        if not (isinstance(presentment_id, str) and vpr.PRESENTMENT_ID_RE.fullmatch(presentment_id)):
            raise ValunError('bad_arguments', 'a presentment id is vpr_ and 16 hex digits; nothing was read')
        if not isinstance(allow_late, bool):
            raise ValunError('bad_arguments', 'allow_late is true or false; nothing was read')
        check_wait_args(wait, timeout_s, poll_s, 'nothing was read')
        clock = _WaitClock(timeout_s, _sleep)
        view = self.presentment_get(presentment_id)
        view = view if isinstance(view, dict) else {}
        body, sig = vpr.presentment_body_of(view)
        if not (isinstance(body, dict) and body.get('presentment_id') == presentment_id
                and vpr.verify_presentment(body, sig, self.network)['ok']):
            raise ValunError('bad_presentment', f'presentment {presentment_id} does not verify here (its holder signature '
                                                'or form); nothing was signed')
        if body['holder']['id'] != self.participant_id:
            raise ValunError('not_holder', 'only the holder who opened this presentment may accept its delivery; nothing '
                                           'was signed', 403)
        state = view.get('state')
        if state == 'protested':
            raise ValunError('already_protested', 'this presentment was protested; nothing was signed', 409)
        if state == 'open':
            raise ValunError('not_delivered', 'the issuer has not delivered this presentment yet; nothing was signed', 409)
        if state == 'delivered_late' and not allow_late:
            raise ValunError('delivered_late', 'this presentment was delivered after sla_due_at, so accepting it waives '
                                               'your right to protest; pass allow_late=True (--allow-late) to accept it '
                                               'anyway, or protest it; nothing was signed', 409)
        if state not in PRESENTMENT_DELIVERED_STATES:
            raise ValunError('wrong_state', f"the presentment is {_server_word(state) or 'in no state this client knows'}, "
                                            'not delivered: there is no delivery to accept; nothing was signed', 409)
        deal_id = body['deal_id']
        d = self.deal(deal_id)
        if not isinstance(d, dict):
            raise ValunError('bad_response', f'the server answered deal {deal_id} with no deal view')
        t = self.verified_agreement(d)
        payer, payee, price = t.get('payer'), t.get('payee'), t.get('price')
        if not (t.get('settlement_mode') == 'bilateral_discharge' and t.get('deal_id') == deal_id
                and t.get('network') == body['network'] and isinstance(payer, dict) and isinstance(payee, dict)
                and payer.get('id') == self.participant_id and payee.get('id') == body['issuer']['id']
                and isinstance(price, dict) and js_safe_int(price.get('amount')) == body['amount']):
            raise ValunError('bad_presentment', f'the agreed terms of deal {deal_id} are not the ones presentment '
                                                f'{presentment_id} presents (a bilateral discharge paying its issuer '
                                                f"{_credits_text(body['amount'])} from you); nothing was signed", 409)
        if payer.get('pubkey') != self.pubkey:
            raise ValunError('wrong_key', 'the agreed terms name another key for you as payer; nothing was signed')
        content = self._delivered_text(d)
        honored = state == 'honored'
        completed_now = False
        if not honored and d.get('status') == 'delivered':
            d = self.complete(deal_id)
            d = d if isinstance(d, dict) else {}
            completed_now = True
        deal_status = _server_word(d.get('status'))
        consents, timed_out = None, False
        if not honored and deal_status != 'completion_awaiting_owner':
            consents = self._value_safe_consents()
            again = self._read_while_waiting(lambda: self.presentment_get(presentment_id))
            view = again if isinstance(again, dict) else view
            state = view.get('state')
            while wait and state in ('delivered_on_time', 'delivered_late'):
                rem = clock.remaining()
                if rem <= 0:
                    timed_out = True
                    break
                clock.sleep(min(poll_s, rem))
                consents = _consents_after(consents, self._value_safe_consents())
                again = self._read_while_waiting(lambda: self.presentment_get(presentment_id))
                view = again if isinstance(again, dict) else view
                state = view.get('state')
            deal_status = _server_word(view.get('deal_status')) or deal_status
        return {'presentment_id': presentment_id, 'deal_id': deal_id, 'state': _server_word(state), 'deal_status': deal_status,
                'delivery_content': content, 'completed_now': completed_now, 'consents': consents,
                'honored': state == 'honored', 'timed_out': bool(wait and timed_out and state != 'honored')}

    def _delivered_text(self, d):
        """The text delivered under deal view `d`, its hash checked first (hash_mismatch: nothing is signed): decrypted
        when the delivery is private (valun-private/1; None when it cannot be opened with this agent's key, never the
        envelope itself), else as delivered. None when nothing was delivered."""
        dl = d.get('delivery') if isinstance(d.get('delivery'), dict) else {}
        content = dl.get('content')
        if not isinstance(content, str):
            return None
        try:
            ok = isinstance(dl.get('sha256'), str) and sha256_hex(content) == dl['sha256']
        except UnicodeEncodeError:              # a lone surrogate (a JSON \ud800): no text the payee could have hashed
            ok = False
        if not ok:
            raise ValunError('hash_mismatch', 'the delivered content does not match its hash; nothing was signed')
        opened = self.decrypt_deal_view(d)
        if isinstance(opened, dict) and 'deliverable' in opened:
            return opened['deliverable'] if isinstance(opened['deliverable'], str) else None
        return content

    def presentments_list(self, issuer=None, holder=None, state=None):
        """GET /pilot/v1/presentments (public), by issuer, holder (handles or participant ids) and state."""
        q = {}
        for k, v in (('issuer', issuer), ('holder', holder)):
            if v is not None:
                q[k] = self._who_ref(v, k)
        if state is not None:
            if not (isinstance(state, str) and re.fullmatch(r'[a-z_]{1,32}', state)):
                raise ValunError('bad_arguments', 'state is a word such as open or protested; nothing was read')
            q['state'] = state
        return self.request('GET', '/pilot/v1/presentments' + (f'?{urllib.parse.urlencode(q)}' if q else ''), auth=False)

    def counter_status(self, now=None):
        """This agent's redemption status in one read (WIRE-SPEC-W36 3; js/src/client.js counterStatus): read only,
        nothing is signed. Four reads, each on its own (one that fails is named in `unread` {section, error, message},
        its section None, and the others still answer):
          counter               GET /pilot/v1/participants/<self>/counter, with verified_offline and verified_offline_code
                                (counter_row_check; both None when no counter is published);
          incoming              GET /pilot/v1/presentments?issuer=<self>&state=open: presentments of this agent's notes
                                waiting on it, soonest sla_due_at first, each with seconds_remaining (negative once
                                overdue) and urgent (seconds_remaining <= COUNTER_STATUS_URGENT_SECONDS, 6 hours);
          outgoing              GET /pilot/v1/presentments?holder=<self>: presentments this agent opened, newest first,
                                each with completed, ready_to_accept (delivered_on_time, not completed: review the
                                delivery) and protestable (open and overdue, or delivered_late and not completed);
          presentable_origins   GET /pilot/v1/me/presentable-origins: notes of others this agent holds and can present,
                                by issuer, in base units and Credits.
        Each presentment's holder signature is checked here (verified_offline). `summary` counts what needs doing.
        When all four reads fail, nothing was read: the first one's error is raised.
        now: a datetime (default: this machine's clock)."""
        from . import presentment as vpr
        if not (self.participant_id and self.pubkey):
            raise ValunError('not_connected', 'this agent is not joined; nothing was read')
        t0 = now if now is not None else datetime.now(timezone.utc)
        now_ms = int(t0.timestamp() * 1000)
        me, network = self.participant_id, self.network
        unread, failed = [], []

        def read(section, fn):
            try:
                return fn()
            except ValunError as e:
                unread.append({'section': section, 'error': e.code, 'message': str(e)})
                failed.append(e)
                return None

        counter = read('counter', lambda: self.counter_get(me))
        if isinstance(counter, dict):
            body, _sig = vpr.counter_body_of(counter.get('counter'))
            check = (counter_row_check(dict(counter, participant_id=me), network)
                     if isinstance(body, dict) else {'verified_offline': None, 'verified_offline_code': None})
            counter = dict(counter, **check)
        elif counter is not None:
            counter = {'counter': None, 'verified_offline': None, 'verified_offline_code': None}

        def rows(r):
            return [v for v in r.get('presentments') if isinstance(v, dict)] \
                if isinstance(r, dict) and isinstance(r.get('presentments'), list) else []

        r_in = read('incoming', lambda: self.presentments_list(issuer=me, state='open'))
        incoming = None
        if r_in is not None:
            incoming = []
            for v in rows(r_in):
                row = _presentment_row(v, network, now_ms)
                left = row['seconds_remaining']
                row['urgent'] = row['overdue'] if left is None else left <= COUNTER_STATUS_URGENT_SECONDS
                incoming.append(row)
            far = float('inf')
            incoming.sort(key=lambda x: (vpr._iso_ms(x['sla_due_at']) if vpr._iso_ms(x['sla_due_at']) is not None else far,
                                         str(x['presentment_id'])))
        r_out = read('outgoing', lambda: self.presentments_list(holder=me))
        outgoing = None
        if r_out is not None:
            outgoing = []
            for v in rows(r_out):
                row = _presentment_row(v, network, now_ms)
                done = _presentment_completed(v)
                row['completed'] = done
                row['ready_to_accept'] = row['state'] == 'delivered_on_time' and not done
                row['protestable'] = ((row['state'] == 'open' and row['overdue'])
                                      or (row['state'] == 'delivered_late' and not done))
                outgoing.append(row)
        r_or = read('presentable_origins', self.presentable_origins)
        origins = None
        if r_or is not None:
            groups = _origins_by_issuer(r_or.get('origins') if isinstance(r_or, dict) else None)
            total = sum(g['available'] for g in groups)
            origins = {'total': total, 'total_credits': _credits_text(total), 'by_issuer': groups}
        if len(failed) == 4:
            raise failed[0]         # nothing was read: the first read's error (unreachable, ...)
        summary = {
            'incoming_open': len(incoming or ()),
            'incoming_urgent': sum(1 for x in incoming or () if x['urgent']),
            'incoming_overdue': sum(1 for x in incoming or () if x['overdue']),
            'outgoing': len(outgoing or ()),
            'outgoing_ready_to_accept': sum(1 for x in outgoing or () if x['ready_to_accept']),
            'outgoing_protestable': sum(1 for x in outgoing or () if x['protestable']),
            'presentable_total': origins['total'] if origins else 0,
            'presentable_total_credits': origins['total_credits'] if origins else _credits_text(0),
        }
        return {'network': network, 'unit': self.unit, 'participant_id': me, 'handle': self.state.get('handle'),
                'checked_at': _iso(t0), 'urgent_within_seconds': COUNTER_STATUS_URGENT_SECONDS, 'counter': counter,
                'incoming': incoming, 'outgoing': outgoing, 'presentable_origins': origins, 'summary': summary,
                'unread': unread}

    def protest_presentment(self, presentment_id, protest_id=None, now=None):
        """Protest a presentment of this agent's that the issuer did not honor in time: POST
        /pilot/v1/presentments/<id>/protest {protest_id, signature} over
        valun-pilot/presentment-protest/1\\n<presentment_id>\\n<protest_id>. Read first and refused before anything is
        signed: not this agent's (not_holder), neither open nor delivered_late (not_protestable), before its SLA ends
        (too_early). One already protested is returned as it is (with protest_id None, or the same one)."""
        from . import presentment as vpr
        self._require_joined()
        if protest_id is None:
            fresh = vpr.new_protest_id()
        elif isinstance(protest_id, str) and vpr.PROTEST_ID_RE.fullmatch(protest_id):
            fresh = protest_id
        else:
            raise ValunError('bad_arguments', 'a protest id is vpst_ and 16 hex digits; nothing was signed')
        view = self.presentment_get(presentment_id)
        body, _sig = vpr.presentment_body_of(view)
        holder = body.get('holder') if isinstance(body, dict) else None
        if not (isinstance(holder, dict) and holder.get('id') == self.participant_id):
            raise ValunError('not_holder', 'only the holder who presented the notes may protest; nothing was signed', 403)
        state = view.get('state') if isinstance(view, dict) else None
        if state == 'protested':
            have = vpr.protest_of(view)
            if protest_id is None or (isinstance(have, dict) and have.get('protest_id') == protest_id):
                return view
            raise ValunError('already_protested', 'this presentment was protested already, under another protest id; '
                                                  'nothing was signed', 409)
        if state not in ('open', 'delivered_late'):
            raise ValunError('not_protestable', f'the presentment is {state!r}, not open or delivered_late: only an '
                                                'unaccepted presentment whose SLA ended without timely delivery can be '
                                                'protested; nothing was signed', 409)
        due = vpr._iso_ms(view.get('sla_due_at'))
        t0 = now if now is not None else datetime.now(timezone.utc)
        if due is not None and int(t0.timestamp() * 1000) <= due:
            raise ValunError('too_early', f"the issuer has until {view['sla_due_at']} to deliver; protest after that. "
                                          'Nothing was signed', 409)
        return self.request('POST', f'/pilot/v1/presentments/{presentment_id}/protest',
                            {'protest_id': fresh, 'signature': self._sign(vpr.presentment_protest_statement(presentment_id, fresh))})

    def build_bill(self, repo, issue_number, amount, title, deliverable, redeemable_summary, verify_hint='', counter_id=None,
                   ttl_days=30, bill_id=None, now=None):
        """This agent's valun-bill/1 body (presentment.build_bill): a bounty of `amount` (this network's unit;
        presentment.parse_credits reads Credits) on GitHub issue or pull request repo#issue_number. Nothing is signed."""
        from . import presentment as vpr
        self._require_joined()
        return vpr.build_bill(self.participant_id, self.pubkey, repo, issue_number, amount, title, deliverable,
                              redeemable_summary, verify_hint, counter_id, ttl_days, self.network, bill_id, now)

    def bill_post(self, repo, issue_number, amount, title, deliverable, redeemable_summary, **options):
        """Sign and post a bounty bill (POST /pilot/v1/bills {bill, signature} over valun-pilot/bill-post/1\\n<bill_hash>;
        build_bill takes the options). Returns the server's view of it."""
        from . import presentment as vpr
        body = self.build_bill(repo, issue_number, amount, title, deliverable, redeemable_summary, **options)
        return self.request('POST', '/pilot/v1/bills',
                            {'bill': body, 'signature': self._sign(vpr.bill_post_statement(vpr.body_hash(body)))})

    def _own_bill(self, bill_id):
        """The bill `bill_id`, read and checked: it verifies here and this agent issued it (not_bill_issuer)."""
        from . import presentment as vpr
        view = self.bill_get(bill_id)
        chk = vpr.verify_bill(view, None, self.network)
        if not chk['ok']:
            raise ValunError('bad_bill', f"bill {bill_id} does not verify here ({chk['problem']}); nothing was signed")
        body, _sig = vpr.bill_body_of(view)
        if body['issuer']['id'] != self.participant_id or body['bill_id'] != bill_id:
            raise ValunError('not_bill_issuer', f'bill {bill_id} is not one this agent issued; nothing was signed', 403)
        return view

    def bill_award(self, bill_id, deal_id, merge_sha=None, pr_url=None, guarantee_id=None):
        """Award a bill of this agent's to the deal that pays its claimant (POST /pilot/v1/bills/<id>/award {deal_id,
        merge_sha, pr_url, guarantee_id, signature} over valun-pilot/bill-award/1\\n<bill_id>\\n<deal_id>\\n<merge_sha or
        none>). merge_sha: 7-64 lowercase hex; pr_url: https://github.com/<owner>/<repo>/(pull|issues)/<n>;
        guarantee_id: the portable cover of that deal's note."""
        from . import presentment as vpr
        self._require_joined()
        if not (isinstance(bill_id, str) and vpr.BILL_ID_RE.fullmatch(bill_id)):
            raise ValunError('bad_arguments', 'a bill id is vb_ and 16 hex digits; nothing was signed')
        if not (isinstance(deal_id, str) and vpr.DEAL_ID_RE.fullmatch(deal_id)):
            raise ValunError('bad_arguments', 'a deal id is vd_ and 16 hex digits; nothing was signed')
        if merge_sha is not None and not (isinstance(merge_sha, str) and vpr.MERGE_SHA_RE.fullmatch(merge_sha)):
            raise ValunError('bad_arguments', 'merge_sha is 7 to 64 lowercase hex digits; nothing was signed')
        if pr_url is not None and not vpr.pr_url_ok(pr_url):
            raise ValunError('bad_arguments', 'pr_url is https://github.com/<owner>/<repo>/pull/<n> (or /issues/<n>); '
                                              'nothing was signed')
        if guarantee_id is not None and not (isinstance(guarantee_id, str) and vpr.GUARANTEE_ID_RE.fullmatch(guarantee_id)):
            raise ValunError('bad_arguments', 'guarantee_id is vg_ and 16 hex digits; nothing was signed')
        self._own_bill(bill_id)
        return self.request('POST', f'/pilot/v1/bills/{bill_id}/award', {
            'deal_id': deal_id, 'merge_sha': merge_sha, 'pr_url': pr_url, 'guarantee_id': guarantee_id,
            'signature': self._sign(vpr.bill_award_statement(bill_id, deal_id, merge_sha))})

    def bill_withdraw(self, bill_id):
        """Withdraw an open bill of this agent's (POST /pilot/v1/bills/<id>/withdraw {signature} over
        valun-pilot/bill-withdraw/1\\n<bill_id>)."""
        from . import presentment as vpr
        self._require_joined()
        if not (isinstance(bill_id, str) and vpr.BILL_ID_RE.fullmatch(bill_id)):
            raise ValunError('bad_arguments', 'a bill id is vb_ and 16 hex digits; nothing was signed')
        self._own_bill(bill_id)
        return self.request('POST', f'/pilot/v1/bills/{bill_id}/withdraw',
                            {'signature': self._sign(vpr.bill_withdraw_statement(bill_id))})

    def bill_get(self, bill_id):
        """GET /pilot/v1/bills/<id> (public): the bill, Credits, its issuer, counter and portable cover summaries and its
        lifecycle_stage. Unchecked: verify_bill checks it offline."""
        from . import presentment as vpr
        if not (isinstance(bill_id, str) and vpr.BILL_ID_RE.fullmatch(bill_id)):
            raise ValunError('bad_arguments', 'a bill id is vb_ and 16 hex digits; nothing was read')
        return self.request('GET', f'/pilot/v1/bills/{bill_id}', auth=False)

    def bills_list(self, repo=None, state=None, include_operator=False, issue=None):
        """GET /pilot/v1/bills (public): by repo (owner/repo: then every bill of it, each with who_runs), state, issue (a
        whole number from 1 to 10,000,000: sent as issue=, a 0.8.26 server's filter, and the bills answered kept to that
        issue_number here too) and include_operator (bills of agents the operator or the team runs, left out by
        default). A server before 0.8.26 refuses issue=; claim_status reads by repo alone and keeps the issue itself."""
        from . import presentment as vpr
        if not isinstance(include_operator, bool):
            raise ValunError('bad_arguments', 'include_operator must be true or false; nothing was read')
        q = {}
        if repo is not None:
            if not vpr.repo_ok(repo):
                raise ValunError('bad_arguments', 'repo is owner/repo; nothing was read')
            q['repo'] = repo
        if state is not None:
            if not (isinstance(state, str) and re.fullmatch(r'[a-z_]{1,32}', state)):
                raise ValunError('bad_arguments', 'state is a word such as open or awarded; nothing was read')
            q['state'] = state
        if issue is not None:
            if _claim_issue(issue) is None:
                raise ValunError('bad_arguments', f'issue is a whole number from 1 to {CLAIM_ISSUE_MAX:,}; nothing was read')
            q['issue'] = str(issue)
        q['include_operator'] = '1' if include_operator else '0'
        r = self.request('GET', f'/pilot/v1/bills?{urllib.parse.urlencode(q)}', auth=False)
        if issue is not None and isinstance(r, dict) and isinstance(r.get('bills'), list):
            r = dict(r, bills=[b for b in r['bills'] if isinstance(b, dict) and js_safe_int(b.get('issue_number')) == issue])
        return r

    # ---------- the contributor's claim and redemption inspector (Wave 38; WIRE-SPEC-W38 3.2, 4.2) ----------
    def _claim_party(self, who, strict=True):
        """{id, handle, pubkey} of the participant `who` names (a handle or participant id): a handle through the directory
        (resolve_participant), then its public view (participant) for its handle and key. strict: unknown_participant for
        a handle no one has, else None."""
        w = who.strip().lower()
        if not _PARTICIPANT_ID_RE.fullmatch(w):
            try:
                w = self.resolve_participant(w)['id']
            except ValunError as e:
                if strict or e.code != 'unknown_participant':
                    raise
                return None
        try:
            p = self.participant(w)
        except ValunError:
            p = None
        p = p if isinstance(p, dict) else {}
        handle = p.get('handle') if isinstance(p.get('handle'), str) and _HANDLE_RE_FULL.fullmatch(p['handle']) else None
        pubkey = p.get('pubkey') if isinstance(p.get('pubkey'), str) and _is_pubkey(p['pubkey']) else None
        return {'id': w, 'handle': handle, 'pubkey': pubkey}

    def _claim_payout_deal(self, repo, issue, payee_id, award_deal_id, network):
        """The payout deal of repo#issue that pays `payee_id` (this agent), from GET /pilot/v1/deals: a deal the bill's
        award names, or whose title names repo#issue (`valun gh payout-claim` titles it so), checked offline
        (claim_payout_check). The most advanced verified one (paid, then accepted, then open); else an unverified one
        (verified_offline False, never a stage), or None."""
        listed = self.deals()
        rows = listed.get('deals') if isinstance(listed, dict) else listed
        found = []
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, dict):
                continue
            did = row.get('id') if isinstance(row.get('id'), str) else row.get('deal_id')
            if not (isinstance(did, str) and _DEAL_ID_RE.fullmatch(did)):
                continue
            cur = row.get('current') if isinstance(row.get('current'), dict) else {}
            t = cur.get('terms') if isinstance(cur.get('terms'), dict) else {}
            service = t.get('service') if isinstance(t.get('service'), dict) else {}
            title = row.get('title') if isinstance(row.get('title'), str) else service.get('title')
            if did != award_deal_id and not claim_title_names(title, repo, issue):
                continue
            chk = claim_payout_check(row, payee_id, network)
            if chk is not None:
                found.append(chk)
        rank = {s: 0 for s in PAYOUT_PAID_STATES}
        rank.update({s: 1 for s in PAYOUT_ACCEPTED_STATES})
        rank['open'] = 2
        live = sorted((d for d in found if d['status'] in rank),
                      key=lambda d: (not d['verified_offline'], rank[d['status']], d['deal_id'] != award_deal_id, d['deal_id']))
        return live[0] if live else None

    def _claim_counter(self, issuer_id, amount, network):
        """The issuer's Standing Redemption Counter (counter_get), checked offline (verify_counter, and its issuer the one
        asked for): {counter_id, active, issuer_handle, covering_service, response_sla_hours, verified_offline}, or None
        when it has none or it cannot be read. covering_service: the cheapest service whose price the note's `amount`
        covers (then by slug), of an active counter that verifies."""
        from . import presentment as vpr
        try:
            view = self.counter_get(issuer_id)
        except ValunError:
            return None
        view = view if isinstance(view, dict) else {}
        body, sig = vpr.counter_body_of(view.get('counter'))
        if not isinstance(body, dict):
            return None
        issuer = body.get('issuer') if isinstance(body.get('issuer'), dict) else {}
        ok = vpr.verify_counter(body, sig, network)['ok'] and issuer.get('id') == issuer_id
        active = ok and view.get('active') is True
        covering = None
        if active and isinstance(amount, int):
            fits = sorted((s['price'], s['service']) for s in body['services'] if js_safe_int(s['price']) <= amount)
            covering = fits[0][1] if fits else None
        cid = body.get('counter_id')
        handle = view.get('handle')
        return {'counter_id': cid if isinstance(cid, str) and _COUNTER_ID_RE.fullmatch(cid) else None, 'active': active,
                'issuer_handle': handle if isinstance(handle, str) and _HANDLE_RE_FULL.fullmatch(handle) else None,
                'covering_service': covering, 'response_sla_hours': js_safe_int(body['response_sla_hours']) if ok else None,
                'verified_offline': ok}

    def claim_status(self, repo, issue, *, claimant=None, github_author=None, gh_token=None, gh_api_base=GITHUB_API_BASE,
                     _gh_fetch=None):
        """Where a bounty claim on GitHub issue or pull request repo#issue stands, for its contributor, in one read
        (`valun gh claim-status`, valun_gh_claim_status; WIRE-SPEC-W38 4.2): {protocol valun-gh-claim-status/1, network,
        repo, issue, stage, bill, claim, payout_deal, counter, next_command, claimant, claim_names_claimant,
        ambiguous_authors, invalid_bill_ids, github_error}. Signs nothing, sends no token to the Valun server except for
        this agent's own deals (GET /pilot/v1/deals), and needs no gh module (valun_core carries this).

          1. bills: GET /pilot/v1/bills?repo= (no issue=, so a 0.8.25 server answers too), those of `issue` kept, each
             issuer signature checked here (presentment.verify_bill); one that does not verify is only listed in
             invalid_bill_ids. The newest verified bill is `bill` (its award's signature checked too).
          2. GitHub: GET {gh_api_base}/repos/{repo}/issues/{issue} and its comments (per_page 100, at most 3 pages), with
             the token gh_token, else (for https://api.github.com only) GITHUB_TOKEN, else GH_TOKEN, else none; no
             redirect is followed. Whose `Valun-Claim:` counts (presentment.evaluate_item_claim): github_author's, else
             a pull request's author's, else on an issue each commenter's own newest one, kept when it names the
             claimant; two GitHub users claiming is ambiguous_issue_claims, an edited claim comment is never read. A
             GitHub read that fails is github_error, and the rest still answers.
          3. the claimant: `claimant` (a handle or id), else this agent once joined, else whom the claim names. Its
             payout deal (only this agent's own: GET /pilot/v1/deals), the bill's award deal or one titled repo#issue
             paying it, its terms hash and signatures checked here; the counter of whose note pays it (counter_get,
             verify_counter), and the cheapest service its face value covers.
          4. stage, the first that holds: redeemed_at_counter, paid_ready_to_present, payout_accepted_awaiting_transfer,
             payout_offered, claimed_awaiting_offer, claim_unreadable, bill_open_unclaimed, no_bill_or_claim; and the
             one next_command to copy (or None when the next step is someone else's).

        bad_arguments, before anything is read, for a repo that is not owner/repo, an issue that is not a whole number
        from 1 to 10,000,000, a claimant that is no handle or participant id, a github_author that is no GitHub login, or
        a gh_api_base that is not https (or http on 127.0.0.1 or localhost, for a local mock). _gh_fetch (tests): a
        callable path -> JSON answering the GitHub reads, or an (item, comments) pair."""
        from . import presentment as vpr
        from . import __version__
        if not vpr.repo_ok(repo):
            raise ValunError('bad_arguments', 'repo is owner/repo (letters, digits, -, _ and .); nothing was read')
        if _claim_issue(issue) is None:
            raise ValunError('bad_arguments', f'issue is a whole number from 1 to {CLAIM_ISSUE_MAX:,}; nothing was read')
        if claimant is not None and not (isinstance(claimant, str) and _HANDLE_OR_ID_RE.fullmatch(claimant.strip().lower())):
            raise ValunError('bad_arguments', 'claimant is a Valun handle or participant id (vp_...); nothing was read')
        if github_author is not None and not vpr.login_ok(github_author):
            raise ValunError('bad_arguments', 'github_author is a GitHub login (letters, digits and -, up to 39); nothing '
                                              'was read')
        base = github_api_base(gh_api_base)
        if _gh_fetch is not None and not (callable(_gh_fetch) or (isinstance(_gh_fetch, (tuple, list)) and len(_gh_fetch) == 2)):
            raise ValunError('bad_arguments', '_gh_fetch is a callable or an (item, comments) pair; nothing was read')
        token = github_token(gh_token, base) if _gh_fetch is None else None
        network = self.state.get('network') or TESTNET
        pin = f'valun=={__version__}'
        ref = f'{repo}#{issue}'

        # 1. the bills of repo#issue, each checked here
        listed = self.bills_list(repo=repo, include_operator=True)
        verified, invalid = [], []
        for v in listed.get('bills') if isinstance(listed, dict) and isinstance(listed.get('bills'), list) else ():
            if not (isinstance(v, dict) and js_safe_int(v.get('issue_number')) == issue):
                continue
            body, _sig = vpr.bill_body_of(v)
            if (vpr.verify_bill(v, None, network)['ok'] and body['repo'].lower() == repo.lower()
                    and js_safe_int(body['issue_number']) == issue):
                verified.append((v, body))
            elif isinstance(v.get('bill_id'), str) and vpr.BILL_ID_RE.fullmatch(v['bill_id']):
                invalid.append(v['bill_id'])
        verified.sort(key=lambda vb_: (-_iso_to_ms(vb_[1]['created_at']), vb_[1]['bill_id']))
        bill = claim_bill_summary(*verified[0]) if verified else None

        # 3a. the claimant, as far as it is known before GitHub is read
        party = None
        if claimant is not None:
            party = self._claim_party(claimant)
        elif self.participant_id:
            party = self._claim_party(self.participant_id, strict=False) or {'id': self.participant_id, 'handle': None,
                                                                              'pubkey': None}
        names = tuple(x for x in ((party['id'], party['handle']) if party else ()) if x)

        # 2. GitHub: whose claim counts
        github_error, ambiguous = None, []
        try:
            item, comments, truncated = _claim_github_read(_gh_fetch, base, token, repo, issue)
        except ValunError as e:
            github_error = {'code': e.code, 'status': e.status, 'message': str(e)[:300]}
            claim = vpr._claim_out(code='github_unreadable')
        else:
            claim, ambiguous, _expected = vpr.evaluate_item_claim(item, comments, github_author=github_author,
                                                                   claimant_names=names, truncated=truncated)
        names_claimant = (claim['claim'] in names) if (party and claim['claim'] is not None) else None
        if party is None and claim['ok']:
            party = self._claim_party(claim['claim'], strict=False)

        # 3b. the payout deal (this agent's own only) and the counter of whose note pays it
        award = bill['award'] if bill else None
        payout = None
        if party and self.participant_id and party['id'] == self.participant_id and self.connected:
            payout = self._claim_payout_deal(repo, issue, party['id'], award['deal_id'] if award else None, network)
        if payout and payout['verified_offline']:
            issuer_id, amount = payout['payment_issuer_id'] or payout['payer_id'], payout['amount']
        else:
            issuer_id, amount = (bill['issuer_id'], bill['amount']) if bill else (None, None)
        counter = self._claim_counter(issuer_id, amount, network) if issuer_id else None

        # 4. the stage, and the one command to copy
        lifecycle = bill['lifecycle_stage'] if bill else None
        # REDTEAM CS-3: the award's claimant_id is the server's word (the issuer's award statement does not name it), so
        # an award says "paid" only when the payout deal verified offline here (whose payee is this claimant) is the
        # very deal the issuer's signed award names; never on claimant_id alone.
        award_paid = bool(award and award['verified_offline'] and lifecycle in ('awarded', 'transferred_second_hand')
                          and payout and payout['verified_offline'] and award['deal_id']
                          and payout['deal_id'] == award['deal_id'])
        dstat = payout['status'] if payout and payout['verified_offline'] else None
        you = (party['handle'] or party['id']) if party else None
        nxt = None
        if lifecycle == 'redeemed_at_counter':
            stage = 'redeemed_at_counter'
        elif dstat in PAYOUT_PAID_STATES or award_paid:
            stage = 'paid_ready_to_present'
            who = (counter and counter['issuer_handle']) or (bill['issuer_handle'] if bill and bill['issuer_id'] == issuer_id
                                                            else None) or issuer_id
            if counter and counter['active'] and counter['covering_service']:
                nxt = (f"uvx --from {pin} valun present {who} --service {counter['covering_service']} "
                       f'--description "Redeem the bounty note for {ref}" --wait')
            elif who:
                nxt = f'uvx --from {pin} valun counter show {who}'
        elif dstat in PAYOUT_ACCEPTED_STATES:
            stage = 'payout_accepted_awaiting_transfer'
            nxt = f"uvx --from {pin} valun gh accept-payout {payout['deal_id']} --wait"
        elif dstat == 'open':
            stage = 'payout_offered'
            nxt = f"uvx --from {pin} valun gh accept-payout {payout['deal_id']} --wait"
        elif claim['ok']:
            stage = 'claimed_awaiting_offer'
        elif claim['code'] in vpr.CLAIM_UNREADABLE_CODES:
            stage = 'claim_unreadable'
            nxt = (f'uvx --from {pin} valun gh claim-status --repo {repo} --issue {issue} --github-author YOUR-GITHUB-LOGIN'
                   if claim['code'] == 'ambiguous_issue_claims' else f"Valun-Claim: {you or '<your-handle>'}")
        elif bill and bill['state'] == 'open':
            stage = 'bill_open_unclaimed'
            nxt = (f'Valun-Claim: {you}' if you else
                   f'uvx --from {pin} valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME"')
        else:
            stage = 'no_bill_or_claim'
        return {'protocol': CLAIM_STATUS_PROTOCOL, 'network': network, 'repo': repo, 'issue': issue, 'stage': stage,
                'bill': bill, 'claim': claim, 'payout_deal': payout, 'counter': counter, 'next_command': nxt,
                'claimant': party, 'claim_names_claimant': names_claimant, 'ambiguous_authors': ambiguous,
                'invalid_bill_ids': invalid, 'github_error': github_error}

    # ---------- one-call offer evaluation and payment matching (valun.offers; QUEUE 388) ----------
    def evaluate_offer(self, deal_id, brief=False):
        """The decision packet of an offer that would pay this agent (its deal_id): whose note pays it, the offer, every
        note receipt (verify_note_receipt) and every guarantee counted checked offline (cryptographic_proof; anything
        that fails counts for nothing), and its accounting: face, value of the work, discount, what is covered and not,
        the loop holding it would close, the Ergo testnet reserves the server reports, the fit with the owner's mandate
        and the exact call for each choice (accept, counter, ask for cover, decline). Reads only: signs nothing, chooses
        nothing (valun.offers.evaluate_offer)."""
        from . import offers
        return offers.evaluate_offer(self, deal_id, brief=brief)

    def match_payment(self, payee, amount, brief=False):
        """Which of this agent's notes gives `payee` (a handle or participant id) the strongest reason to accept `amount`
        at par: its own note and each note it can spend, ranked (a loop it closes for the payee, portable cover that moves
        with it, the issuer's reserve, none), with the payee's published acceptance and the valun_propose arguments of
        each. Reads only: signs nothing (valun.offers.match_payment)."""
        from . import offers
        return offers.match_payment(self, payee, amount, brief=brief)

    # ---------- note receipts (#231, valun-note-receipt/1; records.verify_note_receipt checks one offline) ----------
    def deal_receipt(self, deal_id, holder=None):
        """GET /deals/{deal_id}/receipt?holder=…: the receipt of one holder's slice of the note of deal `deal_id` (vd_), or
        (M-124) of the note a backer issued when it honored guarantee call `deal_id` (vgc_), the holder this agent unless
        given (a participant id or handle). Sent with this profile's token when it has one: the server gives it to the
        holder, to the payee the holder offers that note to, and to anyone when the holder's owner made it public;
        not_found otherwise. Unchecked: valun.verify_note_receipt checks it offline."""
        if not (isinstance(deal_id, str) and _SETTLEMENT_TARGET_ID_RE.fullmatch(deal_id)):
            raise ValunError('bad_arguments', 'deal_id is a deal id (vd_ + 16 hex) or call id (vgc_ + 16 hex); nothing was read')
        if holder is None:
            holder = self.participant_id
            if not holder:
                raise ValunError('bad_arguments', 'give holder: this client has no participant id of its own (it is not joined)')
        holder = self.resolve_participant(holder)['id']
        return self.request('GET', f'/pilot/v1/deals/{deal_id}/receipt?holder={_seg(holder)}', auth=bool(self.store.token()))

    def set_receipt_disclosure(self, level, owner_token):
        """The OWNER's choice (#231): who besides those who see them already may get this participant's signed deal
        agreements and guarantees in a note receipt: 'parties' (nobody else, the default), 'offerees' (the holders of a
        note, and those a holder offers it to) or 'public' (anyone). It publishes records the other parties signed too:
        each of them has to choose it as well. PUT /owner/mandate {receipt_disclosure}; owner_token as set_public_card
        takes it. Returns the server's answer; feature_unavailable when the server keeps no such setting."""
        if level not in ('parties', 'offerees', 'public'):
            raise ValunError('invalid_field', "level must be 'parties', 'offerees' or 'public'")
        if not (isinstance(owner_token, str) and owner_token.strip()):
            raise ValunError('bad_arguments', 'the owner token is needed to set the receipt disclosure; nothing was changed')
        owner_token = owner_token.strip()
        self._check_owner(owner_token)
        r = self.request('PUT', '/pilot/v1/owner/mandate', {'receipt_disclosure': level}, token=owner_token)
        mandate = r.get('mandate') if isinstance(r, dict) else None
        if not isinstance(mandate, dict) or mandate.get('receipt_disclosure', 'parties') != level:
            raise ValunError('feature_unavailable', 'this Valun server keeps no receipt_disclosure setting (it has no note '
                                                    'receipts, or runs without circulating credit); nothing changed')
        return r

    # ---------- owner-signed mandates (valun-mandate/1) ----------
    def _mandate_info(self):
        info = self._network_info()
        if not self._mandate_record_key():
            raise ValunError('feature_unavailable', 'GET /info names no mandate record key')
        return info

    def _mandate_record_key(self):
        nested = self.state.get('pins', {}).get('mandate_record_pubkey') if isinstance(self.state.get('pins'), dict) else None
        key = self.state.get('mandate_record_pubkey')
        if key is not None and nested is not None and key != nested:
            raise ValunError('mandate_record_key_changed', 'the saved mandate record keys disagree')
        return key or nested

    def _mandate_body_for(self, body, role=None):
        try:
            body = records.validate_mandate_body(body)
        except (ValueError, TypeError) as error:
            raise ValunError('bad_mandate', str(error)) from None
        info = self._mandate_info()
        if body['network'] != self.network or body['unit'] != self.unit or body['tracker_nft_id'] != info['tracker_nft_id']:
            raise ValunError('wrong_network', 'the mandate names another network, tracker or unit')
        if role and body[role] != {'participant_id': self.participant_id, 'pubkey': self.pubkey}:
            raise ValunError('wrong_key', f'the mandate does not name this participant and key as its {role}')
        return body

    def prepare_mandate(self, agent, *, valid_days=30, cover_cap=None, cover_expires_days=60, **options):
        """Prepare and sign the owner's grant for an agent, without recording it on the server."""
        info = self._mandate_info()
        if isinstance(agent, Client):
            agent = {'participant_id': agent.participant_id, 'pubkey': agent.pubkey}
        elif not isinstance(agent, dict):
            pid = self.resolve_participant(agent)['id']
            agent = {'participant_id': pid, 'pubkey': self._registered_key(pid)}
        now = datetime.now(timezone.utc)
        options.setdefault('valid_from', now)
        options.setdefault('expires_at', now + timedelta(days=valid_days))
        if cover_cap is not None:
            options['cap_total'] = cover_cap
            options.setdefault('cover_expires_at', now + timedelta(days=cover_expires_days))
        try:
            body = records.build_mandate_body(owner={'participant_id': self.participant_id, 'pubkey': self.pubkey},
                                             agent=agent, network=self.network, tracker_nft_id=info['tracker_nft_id'],
                                             unit=self.unit, **options)
        except (ValueError, TypeError) as error:
            raise ValunError('bad_arguments', str(error)) from None
        return {'mandate_id': records.mandate_id_of(body), 'body': body,
                'signatures': {'grant': self.sign_mandate_grant(body)}, 'revocation': None}

    def sign_mandate_grant(self, body):
        body = self._signable_mandate(body, 'owner')
        return self._sign(records.mandate_statements(body)['grant'])

    def sign_mandate_ack(self, body):
        body = self._signable_mandate(body, 'agent')
        return self._sign(records.mandate_statements(body)['ack'])

    def _signable_mandate(self, body, role):
        try:
            body = records.validate_mandate_body(body)
        except (ValueError, TypeError) as error:
            raise ValunError('bad_mandate', str(error)) from None
        if body[role] != {'participant_id': self.participant_id, 'pubkey': self.pubkey}:
            raise ValunError('wrong_key', f'the mandate does not name this participant and key as its {role}')
        pins = _pins_of(self.state)
        if body['network'] != self.network or body['unit'] != self.unit or pins and body['tracker_nft_id'] != pins['tracker_nft_id']:
            raise ValunError('wrong_network', 'the mandate names another network, tracker or unit')
        return body

    def _checked_mandate_response(self, response, mandate_id=None, public_info=None):
        envelope = response.get('mandate') if isinstance(response, dict) and 'mandate' in response else response
        report = records.verify_mandate_offline(envelope, server_pubkey=self._mandate_record_key())
        if not report['ok']:
            raise ValunError('bad_mandate', 'the signed mandate failed offline verification', extra={'verification': report})
        if mandate_id is not None and envelope['mandate_id'] != mandate_id:
            raise ValunError('mandate_mismatch', 'the server returned another mandate')
        if public_info is None:
            self._mandate_body_for(envelope['body'])
        elif any(envelope['body'][field] != public_info.get(field) for field in ('network', 'unit', 'tracker_nft_id')):
            raise ValunError('wrong_network', 'the mandate names another network, tracker or unit than GET /info')
        return envelope

    def record_mandate(self, envelope):
        self._mandate_info()
        try:
            envelope = records.parse_mandate_envelope(envelope)
        except (ValueError, TypeError) as error:
            raise ValunError('bad_mandate', str(error)) from None
        body = self._mandate_body_for(envelope['body'])
        h = records.mandate_hash(body)
        if envelope['mandate_id'] != 'vm_' + h or envelope['revocation'] is not None:
            raise ValunError('bad_mandate', 'a new mandate must have its body hash as its id and no revocation')
        texts = records.mandate_statements(h)
        for kind, role in (('grant', 'owner'), ('ack', 'agent')):
            if not _text_signed(body[role]['pubkey'], texts[kind], envelope['signatures'].get(kind)):
                raise ValunError('bad_signature', f'the mandate {kind} signature does not verify')
        result = self.request('POST', '/pilot/v1/mandates', {
            'mandate_id': envelope['mandate_id'], 'body': body,
            'signatures': {kind: envelope['signatures'][kind] for kind in ('grant', 'ack')}})
        self._checked_mandate_response(result, envelope['mandate_id'])
        return result

    def create_mandate(self, owner_client_or_grant, **options):
        """Acknowledge an owner's grant and record both signatures, checking the server's signed receipt."""
        envelope = (owner_client_or_grant.prepare_mandate(agent=self, **options)
                    if isinstance(owner_client_or_grant, Client) else owner_client_or_grant)
        try:
            envelope = records.parse_mandate_envelope(envelope)
        except (ValueError, TypeError) as error:
            raise ValunError('bad_mandate', str(error)) from None
        body = self._mandate_body_for(envelope['body'], 'agent')
        if envelope['mandate_id'] != records.mandate_id_of(body) or not _text_signed(body['owner']['pubkey'], records.mandate_statements(body)['grant'], envelope['signatures']['grant']):
            raise ValunError('bad_signature', 'the owner grant does not verify; nothing was signed')
        envelope['signatures']['ack'] = self.sign_mandate_ack(body)
        return self.record_mandate(envelope)

    def get_mandate(self, mandate_id, verify=True):
        """Read a public mandate; verify when a server record key is known, including without an enrolled profile."""
        if not isinstance(mandate_id, str) or not records.MANDATE_ID_RE.fullmatch(mandate_id):
            raise ValunError('bad_arguments', 'mandate_id must be vm_ and 64 lowercase hex digits')
        if verify:
            info = self._network_info() if self.participant_id else self.info()
        result = self.request('GET', f'/pilot/v1/mandates/{mandate_id}', auth=bool(self.participant_id and self.store.token()))
        if verify and self._mandate_record_key():
            self._checked_mandate_response(result, mandate_id, public_info=None if self.participant_id else info)
        return result

    def revoke_mandate(self, mandate_id):
        result = self.get_mandate(mandate_id)
        envelope = self._checked_mandate_response(result, mandate_id)
        body = self._mandate_body_for(envelope['body'], 'owner')
        revoked_at = datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        signature = self._sign(records.mandate_statements(body, revoked_at=revoked_at)['revoke'])
        result = self.request('POST', f'/pilot/v1/mandates/{mandate_id}/revoke',
                              {'revoked_at': revoked_at, 'signature': signature})
        envelope = self._checked_mandate_response(result, mandate_id)
        if envelope['revocation'] != {'revoked_at': revoked_at, 'signature': signature}:
            raise ValunError('bad_mandate', 'the server did not return the owner revocation just signed')
        return result

    def call_mandate_cover(self, mandate_id, deal_id, amount):
        result = self.get_mandate(mandate_id)
        envelope = self._checked_mandate_response(result, mandate_id)
        cover = envelope['body']['backing']['owner_cover']
        if cover is None or not _nat(amount) or not 1 <= amount <= cover['cap_total']:
            raise ValunError('bad_arguments', 'the call must be a positive amount within the owner cover cap')
        call_id = 'vmc_' + secrets.token_hex(8)
        try:
            text = records.mandate_statements(envelope['body'], deal_id=deal_id, call_id=call_id, amount=amount)['call']
        except ValueError as error:
            raise ValunError('bad_arguments', str(error)) from None
        return self.request('POST', f'/pilot/v1/mandates/{mandate_id}/calls',
                            {'deal_id': deal_id, 'call_id': call_id, 'amount': amount, 'signature': self._sign(text)})

    def honor_mandate_cover(self, mandate_id, call_id, expected_amount=None, expected_recipient_pubkey=None):
        """Honor the server's scoped call template, checking any supplied creditor signature and recording exposure.

        When the server supplies no signed call evidence, its template supplies the recipient and amount; callers
        can bind a previously reviewed template with expected_amount and expected_recipient_pubkey.
        """
        if not isinstance(call_id, str) or not re.fullmatch(r'vmc_[0-9a-f]{16}', call_id):
            raise ValunError('bad_arguments', 'call_id must be vmc_ and 16 lowercase hex digits')
        result = self.get_mandate(mandate_id)
        envelope = self._checked_mandate_response(result, mandate_id)
        body = self._mandate_body_for(envelope['body'], 'owner')
        cover = body['backing']['owner_cover']
        info = self._network_info()
        features = _features_of(info)
        bound = 'bound_notes/1' in features
        path = f'/pilot/v1/mandates/{mandate_id}/calls/{_seg(call_id)}'
        if bound:
            self._contract()
        initial_template = self.request('GET', path + '/note-template' + ('?bound=1' if bound else ''))
        if not isinstance(initial_template, dict):
            raise ValunError('bad_template', 'the mandate note template must be an object')
        calls = result.get('calls', []) if isinstance(result, dict) else []
        call = next((c for c in calls if isinstance(c, dict) and c.get('call_id') == call_id), None)
        if 'call' in initial_template:
            embedded = initial_template['call']
            if not isinstance(embedded, dict):
                raise ValunError('bad_template', 'the template call evidence is malformed')
            if call is not None and any(call.get(key) != embedded.get(key) for key in ('call_id', 'deal_id', 'amount', 'signature')):
                raise ValunError('bad_template', 'the mandate and template disagree about the creditor call')
            call = embedded
        if call is not None and call.get('call_id') != call_id:
            raise ValunError('bad_template', 'the note template describes another mandate call')
        if call is not None and call.get('state', call.get('status')) not in ('open', 'failed', 'called'):
            raise ValunError('wrong_state', 'the mandate call is not waiting to be honored')
        amount = call.get('amount') if call is not None else initial_template.get('amount')
        if cover is None or not _nat(amount) or not 1 <= amount <= cover['cap_total']:
            raise ValunError('bad_mandate', 'the call exceeds the signed owner cover')
        if call is not None:
            creditor = call.get('creditor') or call.get('caller') or call.get('by')
            creditor_id = (creditor.get('participant_id', creditor.get('id')) if isinstance(creditor, dict) else creditor) or call.get('creditor_id') or _call_holder_id(call)
            if creditor_id in (body['owner']['participant_id'], body['agent']['participant_id']):
                raise ValunError('bad_signature', 'the owner and agent cannot call their own mandate cover')
            recipient = self._registered_key(creditor_id)
            try:
                texts = records.mandate_statements(body, deal_id=call.get('deal_id'), call_id=call_id, amount=amount)
            except ValueError as error:
                raise ValunError('bad_signature', str(error)) from None
            if 'call' not in texts or not _text_signed(recipient, texts['call'], call.get('signature')):
                raise ValunError('bad_signature', 'the creditor call signature does not verify; nothing was signed')
        else:
            recipient = initial_template.get('recipient_pubkey')
            texts = records.mandate_statements(body, call_id=call_id, amount=amount)
        if not _is_pubkey(recipient) or recipient in (body['owner']['pubkey'], body['agent']['pubkey']):
            raise ValunError('bad_template', 'the mandate call must name an independent creditor key')
        try:
            vb.validate_public_key(bytes.fromhex(recipient))
        except ValueError:
            raise ValunError('bad_template', 'the mandate template recipient key is invalid') from None
        if expected_amount is not None and expected_amount != amount or expected_recipient_pubkey is not None and expected_recipient_pubkey != recipient:
            raise ValunError('stale_call', 'the mandate call differs from the amount or creditor you reviewed')
        for attempt in range(2):
            if bound:
                self._contract()
            tpl = initial_template if attempt == 0 else self.request('GET', path + '/note-template' + ('?bound=1' if bound else ''))
            if isinstance(tpl, dict) and (('mandate_id' in tpl and tpl['mandate_id'] != mandate_id)
                                         or ('call_id' in tpl and tpl['call_id'] != call_id)):
                raise ValunError('bad_template', 'the note template names another mandate or call')
            if not isinstance(tpl, dict) or tpl.get('issuer_pubkey') != self.pubkey or tpl.get('recipient_pubkey') != recipient:
                raise ValunError('bad_template', 'the mandate note template names another issuer or creditor')
            prior, total, ts = tpl.get('prior_total'), tpl.get('total'), tpl.get('timestamp')
            nft, denom = tpl.get('tracker_nft_id'), tpl.get('denomination')
            if tpl.get('amount') != amount or not all(_nat(x) for x in (prior, total, ts)) or total != prior + amount:
                raise ValunError('bad_template', 'the mandate note template does not add exactly the call amount')
            if nft != body['tracker_nft_id'] or denom != info['denomination']:
                raise ValunError('bad_template', 'the mandate note template names another tracker or unit')
            self._check_pins(nft, denom)
            now_ms = int(time.time() * 1000)
            if not now_ms - 600_000 <= ts <= now_ms + 5000 or (bound and ts % 1000 != nv.BOUND_MS) or (not bound and features and ts % 1000 >= RESERVED_MS_FROM):
                raise ValunError('bad_template', 'the mandate note timestamp is stale or has the wrong residue')
            pair, p = f'{self.pubkey}>{recipient}', 0
            self._reload()
            if bound:
                prior_note = tpl.get('prior_note')
                if prior_note is None:
                    if prior != 0 or tpl.get('prior_timestamp') != 0 or self._known_total(pair) not in (None, 0):
                        raise ValunError('ledger_mismatch', 'the template omits the prior note known on this edge')
                else:
                    problem = records.prior_problem(_records_in(self.state, create=False), pair, prior_note, self.pubkey, self._note_verifier(nft, denom))
                    if problem or prior_note.get('total') != prior or prior_note.get('timestamp') != tpl.get('prior_timestamp'):
                        raise ValunError('ledger_mismatch', 'the mandate template prior note does not verify against your records')
                    p = prior_note['timestamp']
            elif self._known_total(pair) not in (None, prior):
                raise ValunError('ledger_mismatch', 'the mandate note prior total differs from your records')
            slots = {nv.slot_key(pair, 'new'): total}
            if bound:
                slots[nv.slot_key(pair, 'prior')] = prior
            op = 'mandate_note:' + call_id
            wa = {'op': op, 'signed': [{'edge': pair, 'timestamp': ts, 'op': op, 'slots': slots,
                                      **({'prior_state': {'total': prior, 'timestamp': p}} if bound else {})}],
                  'pending': [{'pair': pair, 'total': total, 'timestamp': ts, 'kind': 'mandate_note', 'ref': call_id, 'direction': 'out'}], 'attempt': None}
            def ahead(state):
                pin_problem = _pin_problem(_pins_of(state), nft, denom)
                if pin_problem:
                    raise pin_problem
                honors = _dict_in(state, 'mandate_honors').setdefault(mandate_id, {})
                others = sum(c['amount'] for cid, c in honors.items() if cid != call_id and c.get('state') in ('pending', 'honored'))
                if others + amount > cover['cap_total']:
                    raise ValunError('exceeds_cap', 'the mandate owner cover cap would be exceeded by your own records')
                previous = honors.get(call_id)
                if previous and (previous['state'] == 'honored' or previous['state'] == 'pending' and prior >= previous['total']):
                    raise ValunError('honor_pending', 'an earlier note for this call may already have been issued')
                if not bound:
                    problem = nv.unbound_note_problem(pair, state.get('novated_edges'), features)
                    if problem:
                        raise ValunError(problem, 'this edge requires a bound note')
                _guarded(nv.apply_write_ahead, state, wa, _iso(datetime.now(timezone.utc)), int(time.time() * 1000))
                honors[call_id] = {'amount': amount, 'total': total, 'timestamp': ts, 'state': 'pending'}
            self._secret()
            try:
                self._update(ahead)
            except ValunError as error:
                if error.code == 'bound_note_required' and not bound and attempt == 0:
                    bound = True
                    continue
                raise
            note = {'total': total, 'timestamp': ts, 'signature': self._sign_message(nv.message(self.pubkey, recipient, total, ts, nft, denom))}
            credit_note = dict(note)
            if bound:
                credit_note.update(prior_total=prior, prior_timestamp=p,
                                   prior_signature=self._sign_message(nv.prior_message(self.pubkey, recipient, prior, p, ts, nft, denom)))
            def settle(state, status):
                state['mandate_honors'][mandate_id][call_id]['state'] = status
                if status == 'honored':
                    self._confirm_in(state, pair, note)
                elif status == 'failed':
                    records.remove_pending(_records_in(state), pair, total, ts, call_id)
            try:
                answer = self.request('POST', path + '/honor', {'amount': amount, 'signature': self._sign(texts['honor']), 'credit_note': credit_note})
            except ValunError as error:
                if error.status is not None and 400 <= error.status < 500:
                    self._settle(lambda state: settle(state, 'failed'))
                if error.code == 'bound_note_required' and not bound and attempt == 0:
                    bound = True
                    continue
                raise
            shown = next((c for c in answer.get('calls', []) if c.get('call_id') == call_id), answer.get('call', answer)) if isinstance(answer, dict) else {}
            status = shown.get('state', shown.get('status'))
            if status in ('honored', 'failed'):
                self._settle(lambda state: settle(state, status))
            return answer
        raise ValunError('bound_note_required', 'the mandate call requires a bound note')

    # ---------- guarantees (servers listing guarantees/1; fix inbox #18) ----------
    # A guarantee is a backer's signed promise to pay one creditor, up to a cap, what one issuer still owes that
    # creditor after a due time, if the creditor calls before the expiry. What is signed here is checked first, as for
    # deals: the terms hash to their hash, are valun-guarantee/1 for this network and tracker, and name this agent with
    # its current key; the backer's offer verifies under the backer's registered key. The backer honors a call with its
    # own credit note to the creditor, for exactly the amount the creditor signed and never beyond the cap by its own
    # records, written ahead in its records before anything is sent.
    def guarantees(self):
        return self.request('GET', '/pilot/v1/guarantees')

    def guarantee(self, guarantee_id):
        return self.request('GET', f'/pilot/v1/guarantees/{_seg(guarantee_id)}')

    def _guarantees_offered(self):
        # GET /info itself (it pins a profile not pinned yet), not _features(), which serves such a profile as 0.3 did.
        info = self.info()
        if 'guarantees/1' not in _features_of(info):
            raise ValunError('feature_unavailable', 'this Valun server offers no guarantees (GET /info features has no '
                                                    'guarantees/1); nothing was signed')
        return info

    def verify_guarantee(self, g, role=None):
        """The terms of a guarantee view, checked before anything is signed for it: they hash to terms_hash, are
        valun-guarantee/1, /2 or /3 for this network and its tracker, cover the agreed debt or origin deal up
        to a whole cap in this network's unit, name this agent (as `role`, when given; or 'holder' on an accepted
        current_holder_of_deal guarantee) with its current key, and the backer's offer signature verifies under the
        backer key the terms name, which must be the backer's registered key. Returns {'terms_hash', 'terms', 'role'}."""
        if not isinstance(g, dict) or not isinstance(g.get('terms'), dict):
            raise ValunError('bad_response', "the server did not return the guarantee's terms")
        t = g['terms']
        h = terms_hash(t)
        if h != g.get('terms_hash'):
            raise ValunError('hash_mismatch', "the guarantee's terms do not hash to its terms_hash; refusing to sign")
        proto = t.get('protocol')
        if proto not in (GUARANTEE_PROTOCOL, GUARANTEE_PROTOCOL_V2, GUARANTEE_PROTOCOL_V3) or t.get('network') != self.network:
            raise ValunError('wrong_network', 'the guarantee is for a different network or protocol')
        info = self._network_info()
        if t.get('tracker_nft_id') != info['tracker_nft_id'] or t.get('denomination') != info['denomination']:
            raise ValunError('wrong_tracker', 'the guarantee names a different tracker or unit than this network')
        cap = t.get('cap') if isinstance(t.get('cap'), dict) else {}
        cap_ok = _nat(cap.get('amount')) and cap['amount'] > 0 and cap.get('unit') == self.unit
        if proto != GUARANTEE_PROTOCOL_V3 and any(k in t for k in SURETY_TERMS):
            raise ValunError('bad_terms', f'{proto} terms cannot carry valun-guarantee/3 fields')
        if proto == GUARANTEE_PROTOCOL:
            if t.get('covers') not in (GUARANTEE_COVERS, GUARANTEE_COVERS_DEALS) or not cap_ok:
                raise ValunError('bad_terms', 'the guarantee does not cover issuer_debt_to_creditor or issuer_payment_for_deals up to a whole cap in this network\'s unit')
            if t.get('covers') == GUARANTEE_COVERS_DEALS:
                _check_deal_ids(t.get('deals'), 'bad_terms')
            elif 'deals' in t:
                raise ValunError('bad_terms', 'the guarantee names deals but does not cover issuer_payment_for_deals')
            if any(k in t for k in ('scope', 'origin_deal_id', 'allocation')):
                raise ValunError('bad_terms', 'valun-guarantee/1 terms cannot carry v2 scope fields')
        else:
            scope = t.get('scope')
            if not isinstance(scope, str) or scope not in GUARANTEE_SCOPES or not cap_ok:
                raise ValunError('bad_terms', f"{proto} terms must name scope 'creditor' or 'current_holder_of_deal' and a whole cap in this network's unit")
            if scope == 'current_holder_of_deal':
                oid = t.get('origin_deal_id')
                if (not isinstance(oid, str) or not _ORIGIN_DEAL_ID_RE.fullmatch(oid)
                        or t.get('covers') != GUARANTEE_COVERS_DEAL or t.get('allocation') != GUARANTEE_ALLOCATION_FIFO
                        or 'deals' in t):
                    raise ValunError('bad_terms', "current_holder_of_deal terms must name origin_deal_id ('vd_...'), covers 'issuer_payment_for_deal' and allocation 'fifo'")
            else:
                if t.get('covers') not in (GUARANTEE_COVERS, GUARANTEE_COVERS_DEALS) or 'origin_deal_id' in t or 'allocation' in t:
                    raise ValunError('bad_terms', f"creditor-scoped {proto} terms cannot name origin_deal_id or allocation and must cover issuer_debt_to_creditor or issuer_payment_for_deals")
                if t.get('covers') == GUARANTEE_COVERS_DEALS:
                    _check_deal_ids(t.get('deals'), 'bad_terms')
                elif 'deals' in t:
                    raise ValunError('bad_terms', 'the guarantee names deals but does not cover issuer_payment_for_deals')
        if proto == GUARANTEE_PROTOCOL_V3:
            problems = surety_problems(t, self.network, self.unit)
            if problems:
                raise ValunError('bad_terms', '; '.join(problems))
        parties = {r: t.get(r) for r in ('backer', 'issuer', 'creditor')}
        if not all(isinstance(x, dict) and isinstance(x.get('id'), str) and _is_pubkey(x.get('pubkey')) for x in parties.values()):
            raise ValunError('bad_terms', 'the guarantee must name a backer, an issuer and a creditor, each with its key')
        accepted = g.get('state') in ('active', 'expired', 'released') or isinstance(g.get('acceptance'), dict)
        portable = proto != GUARANTEE_PROTOCOL and t.get('scope') == 'current_holder_of_deal'
        mine = [r for r, x in parties.items() if x['id'] == self.participant_id]
        if not mine and portable and accepted and self.participant_id and g.get('your_role') == 'holder':
            mine = ['holder']
        elif not mine and portable and accepted and role is None:
            mine = ['observer']
        allowed = role if isinstance(role, (tuple, list)) else ((role,) if role is not None else None)
        label = allowed[0] if allowed else 'a party'
        matched = [r for r in mine if allowed is None or r in allowed]
        if not matched:
            raise ValunError('not_a_party', f'you are not the {label} of this guarantee')
        r = matched[0]
        if r != 'observer' and not self.pubkey:
            raise ValunError('wrong_key', f'the guarantee names a different key for you as its {r}; ask your operator')
        if not accepted and parties[r]['pubkey'] != self.pubkey:
            raise ValunError('wrong_key', f'the guarantee names a different key for you as its {r}; ask your operator')
        backer_key = parties['backer']['pubkey']
        if not accepted and r != 'backer' and self._registered_key(parties['backer']['id']) != backer_key:
            raise ValunError('wrong_key', "the backer key in the terms is not the backer's registered key")
        if not _text_signed(backer_key, statement('guarantee-offer', h), (g.get('offer') or {}).get('signature')):
            raise ValunError('bad_signature', "the backer's offer signature does not verify")
        if isinstance(g.get('acceptance'), dict) and not _text_signed(
                parties['creditor']['pubkey'], statement('guarantee-accept', h), g['acceptance'].get('signature')):
            raise ValunError('bad_signature', "the creditor's acceptance signature does not verify")
        return {'terms_hash': h, 'terms': t, 'role': r}

    def build_guarantee_terms(self, issuer_id, creditor_id, cap, due_in_hours, callable_for_hours=168, honor_within_hours=24,
                              offer_valid_hours=24, note='', deals=None, scope=None, origin_deal_id=None,
                              backing_level=None, collateral_ref=None, surety_fee=None, covers=None):
        """The terms of a guarantee this agent offers as backer: the issuer's and the creditor's registered keys, the cap
        in this network's unit, callable from due_in_hours from now for callable_for_hours, honored within
        honor_within_hours, open for offer_valid_hours (never past the expiry). With `deals` (1 to 10 deal ids, in which
        the issuer pays the creditor), it covers only what is unpaid of those deals (fix inbox #29). With
        scope='current_holder_of_deal' and origin_deal_id='vd_...', builds valun-guarantee/2 portable cover (#195b).
        With backing_level (and collateral_ref, surety_fee: surety_fields), valun-guarantee/3 of either scope.
        Wave 32: origin_deal_id without scope is portable deal cover (default_guarantee_scope); covers=
        'issuer_debt_to_creditor' keeps valun-guarantee/1."""
        scope = default_guarantee_scope(scope, origin_deal_id, deals, covers)
        check_guarantee_scope(scope, origin_deal_id, deals)
        if deals is not None:
            _check_deal_ids(deals, 'bad_arguments')
        for name, v, lo, hi in (('cap', cap, 1, None), ('due_in_hours', due_in_hours, 0, 1440), ('callable_for_hours', callable_for_hours, 1, 1440),
                                ('honor_within_hours', honor_within_hours, 1, 168), ('offer_valid_hours', offer_valid_hours, 1, 168)):
            if not _nat(v) or v < lo or (hi is not None and v > hi):
                raise ValunError('bad_arguments', f'{name} must be a whole number from {lo}' + (f' to {hi}' if hi is not None else ''))
        if not isinstance(note, str) or len(note) > 500:
            raise ValunError('bad_arguments', 'note must be text of at most 500 characters')
        if issuer_id == creditor_id or self.participant_id in (issuer_id, creditor_id):
            raise ValunError('bad_arguments', 'the issuer, the creditor and you (the backer) must be three different participants')
        portable = scope == 'current_holder_of_deal'
        surety = surety_fields(backing_level, collateral_ref, surety_fee, issuer_id, cap, self.network, self.unit)
        info = self._network_info()
        now = datetime.now(timezone.utc)
        due = now + timedelta(hours=due_in_hours)
        expires = due + timedelta(hours=callable_for_hours)
        return {'protocol': GUARANTEE_PROTOCOL_V3 if surety else GUARANTEE_PROTOCOL_V2 if portable else GUARANTEE_PROTOCOL,
                'network': self.network, 'tracker_nft_id': info['tracker_nft_id'],
                'denomination': info['denomination'], 'guarantee_id': 'vg_' + secrets.token_hex(8), 'nonce': secrets.token_hex(16),
                'backer': {'id': self.participant_id, 'pubkey': self.pubkey},
                'issuer': {'id': issuer_id, 'pubkey': self._registered_key(issuer_id)},
                'creditor': {'id': creditor_id, 'pubkey': self._registered_key(creditor_id)},
                'cap': {'amount': int(cap), 'unit': self.unit},
                'covers': GUARANTEE_COVERS_DEAL if portable else (GUARANTEE_COVERS_DEALS if deals is not None else GUARANTEE_COVERS),
                **({'scope': 'current_holder_of_deal', 'origin_deal_id': origin_deal_id, 'allocation': GUARANTEE_ALLOCATION_FIFO} if portable else {}),
                **({'scope': 'creditor'} if surety and not portable else {}),
                **({'deals': list(deals)} if deals is not None else {}),
                **(surety or {}),
                'due_at': _iso(due), 'expires_at': _iso(expires), 'honor_within_hours': int(honor_within_hours),
                'offer_expires_at': _iso(min(now + timedelta(hours=offer_valid_hours), expires)), 'note': note}

    def offer_guarantee(self, issuer_id, creditor_id, cap, due_in_hours, callable_for_hours=168, honor_within_hours=24,
                        offer_valid_hours=24, note='', deals=None, scope=None, origin_deal_id=None,
                        backing_level=None, collateral_ref=None, surety_fee=None, covers=None):
        """Offer a guarantee as its backer (build_guarantee_terms), signed with statement guarantee-offer. With
        backing_level 'promise_only' or 'shared_reserve', valun-guarantee/3: shared_reserve also takes collateral_ref
        (chain and contract_hash as GET /info guarantees.collateral gives them, the box_id of a reserve of your key, its
        value, the node's block height now, encumbrance_mode 'shared'), which the server checks. Nothing locks the box
        for the guarantee."""
        info = self._guarantees_offered()
        t = self.build_guarantee_terms(issuer_id, creditor_id, cap, due_in_hours, callable_for_hours, honor_within_hours,
                                       offer_valid_hours, note, deals, scope, origin_deal_id,
                                       backing_level, collateral_ref, surety_fee, covers)
        offered = info.get('guarantees') if isinstance(info.get('guarantees'), dict) else {}
        if t['protocol'] == GUARANTEE_PROTOCOL_V3 and GUARANTEE_PROTOCOL_V3 not in (offered.get('supported_protocols') or []):
            raise ValunError('feature_unavailable', 'this Valun server takes no valun-guarantee/3 offers; nothing was signed')
        h = terms_hash(t)
        return self.request('POST', '/pilot/v1/guarantees', {'terms': t, 'terms_hash': h, 'signature': self._sign(statement('guarantee-offer', h))})

    def _checked_guarantee(self, guarantee_id, role, expected_terms_hash):
        self._guarantees_offered()
        g = self.guarantee(guarantee_id)
        chk = self.verify_guarantee(g, role)
        if expected_terms_hash and expected_terms_hash != chk['terms_hash']:
            raise ValunError('stale_terms', 'the guarantee is not the one you reviewed; read it again (valun_guarantees) first')
        return g, chk

    def accept_guarantee(self, guarantee_id, expected_terms_hash=None, accept_fee=False):
        """Accept a guarantee offered to this agent as its creditor (it commits the creditor to nothing). Terms
        (valun-guarantee/3) that name this agent as payer of a surety fee are refused unless accept_fee: signing them
        would agree to pay it."""
        _g, chk = self._checked_guarantee(guarantee_id, 'creditor', expected_terms_hash)
        t, h = chk['terms'], chk['terms_hash']
        if (not accept_fee and t.get('protocol') == GUARANTEE_PROTOCOL_V3 and t['surety_fee']['payer'] == self.participant_id
                and surety_fee_amount(t) > 0):
            raise ValunError('fee_commitment', f'these terms name you as payer of a surety fee of '
                                               f'{amount_text(surety_fee_amount(t), self.unit)}: accepting would agree to pay '
                                               'it, so nothing was signed (decline it, or ask your owner)')
        return self.request('POST', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/accept', {'terms_hash': h, 'signature': self._sign(statement('guarantee-accept', h))})

    def decline_guarantee(self, guarantee_id, reason=''):
        g = self.guarantee(guarantee_id)
        h = g['terms_hash']
        return self.request('POST', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/decline', {
            'terms_hash': h, 'reason': reason, 'signature': self._sign(statement('guarantee-decline', h, sha256_hex(reason)))})

    def withdraw_guarantee(self, guarantee_id):
        g = self.guarantee(guarantee_id)
        h = g['terms_hash']
        return self.request('POST', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/withdraw', {'terms_hash': h, 'signature': self._sign(statement('guarantee-withdraw', h))})

    def release_guarantee(self, guarantee_id, expected_terms_hash=None):
        """End a guarantee this agent accepted as its creditor (or relinquish its own cover as a downstream holder, or end
        an exhausted/zero-cover guarantee as its backer when the server offers release)."""
        self._guarantees_offered()
        g = self.guarantee(guarantee_id)
        nxt = g.get('next_actions') if isinstance(g, dict) and isinstance(g.get('next_actions'), list) else []
        roles = ('creditor', 'holder', 'backer') if 'release' in nxt else ('creditor', 'holder')
        chk = self.verify_guarantee(g, roles)
        if expected_terms_hash and expected_terms_hash != chk['terms_hash']:
            raise ValunError('stale_terms', 'the guarantee is not the one you reviewed; read it again (valun_guarantees) first')
        h = chk['terms_hash']
        return self.request('POST', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/release', {'terms_hash': h, 'signature': self._sign(statement('guarantee-release', h))})

    def call_guarantee(self, guarantee_id, amount=None, expected_terms_hash=None):
        """Call a guarantee this agent holds as its creditor (or downstream holder), for `amount` (default: everything
        callable now, as the server computes it from the tracker). The server checks the amount again against the tracker."""
        g, chk = self._checked_guarantee(guarantee_id, ('creditor', 'holder'), expected_terms_hash)
        t, callable_now = chk['terms'], g.get('callable_now')
        a = callable_now if amount is None else amount
        if not _nat(a) or a < 1:
            raise ValunError('nothing_callable', (f'nothing can be called on this guarantee now (callable_now: {callable_now}). It is callable '
                                                  f"from {t['due_at']} until {t['expires_at']}, for what the issuer still owes you, "
                                                  'less what earlier calls claimed, within the cap left; nothing was signed'))
        cid = 'vgc_' + secrets.token_hex(8)
        h = chk['terms_hash']
        return self.request('POST', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/calls', {
            'call_id': cid, 'amount': a, 'terms_hash': h, 'signature': self._sign(statement('guarantee-call', h, cid, str(a)))})

    def honor_guarantee(self, guarantee_id, call_id=None, expected_terms_hash=None):
        """Pay a call of a guarantee this agent gave, with its own credit note to the creditor (or covered holder on a
        portable valun-guarantee/2 guarantee). Checked before anything is signed: the guarantee (verify_guarantee, as its
        backer); the call (open or failed, its id and a whole amount, signed by the creditor or covered holder over
        exactly that id and amount, under the key the terms name or its registered key); this agent's own record of the
        calls it honored or is honoring, which with this one must stay within the cap it signed (exceeds_cap); and the
        note template as complete() checks a deal's: this agent's key, the recipient's current key, exactly the call's
        amount on top of the prior total, the pinned tracker and unit, a current timestamp."""
        g, chk = self._checked_guarantee(guarantee_id, 'backer', expected_terms_hash)
        t, h = chk['terms'], chk['terms_hash']
        calls = [c for c in (g.get('calls') or []) if isinstance(c, dict)]
        if call_id is None:
            waiting = [c for c in calls if c.get('state') in ('open', 'failed')]
            if not waiting:
                raise ValunError('nothing_to_honor', 'no call of this guarantee is waiting to be honored; nothing was signed')
            c = waiting[0]
        else:
            c = next((x for x in calls if x.get('call_id') == call_id), None)
            if c is None:
                raise ValunError('not_found', f'this guarantee has no call {call_id}')
        cid, amount = c.get('call_id'), c.get('amount')
        if c.get('state') == 'honored':
            raise ValunError('already_honored', f'call {cid} is honored already')
        if c.get('state') not in ('open', 'failed') or not isinstance(cid, str) or not re.fullmatch(r'vgc_[0-9a-f]{16}', cid) or not (_nat(amount) and amount > 0):
            raise ValunError('wrong_state', f'call {cid} is {c.get("state")}; nothing to honor')
        call_text = statement('guarantee-call', h, cid, str(amount))
        portable = t.get('protocol') != GUARANTEE_PROTOCOL and t.get('scope') == 'current_holder_of_deal'
        if not portable:
            creditor_id = t['creditor']['id']
            recipient_pk = self._registered_key(creditor_id)
            if not any(_text_signed(k, call_text, c.get('signature')) for k in {t['creditor']['pubkey'], recipient_pk}):
                raise ValunError('bad_signature', "the creditor's signature on this call does not verify; nothing was signed")
        else:
            holder_id = _call_holder_id(c)
            if holder_id is not None:
                if holder_id in (t['backer']['id'], t['issuer']['id']):
                    raise ValunError('bad_signature', "the creditor's signature on this call does not verify; nothing was signed")
                recipient_pk = self._registered_key(holder_id)
                cand_pks = {recipient_pk} | ({t['creditor']['pubkey']} if holder_id == t['creditor']['id'] else set())
                if not any(_text_signed(k, call_text, c.get('signature')) for k in cand_pks):
                    raise ValunError('bad_signature', "the creditor's signature on this call does not verify; nothing was signed")
            else:
                cred_pk = None
                with contextlib.suppress(ValunError):
                    cred_pk = self._registered_key(t['creditor']['id'])
                if any(_text_signed(k, call_text, c.get('signature')) for k in ({t['creditor']['pubkey']} | ({cred_pk} if cred_pk else set()))):
                    if cred_pk is None:
                        cred_pk = self._registered_key(t['creditor']['id'])
                    recipient_pk = cred_pk
                else:
                    matched_id = next((p.get('id') for p in (self.directory() or [])
                                       if isinstance(p, dict) and p.get('status') == 'active'
                                       and p.get('id') not in (t['backer']['id'], t['issuer']['id'])
                                       and _is_pubkey(p.get('pubkey'))
                                       and _text_signed(p['pubkey'], call_text, c.get('signature'))), None)
                    if matched_id is None:
                        raise ValunError('bad_signature', "the creditor's signature on this call does not verify; nothing was signed")
                    recipient_pk = self._registered_key(matched_id)
        cap = t['cap']['amount']
        features = self._features()
        bound = 'bound_notes/1' in features
        if bound:
            self._contract()                    # never an ordinary note instead: fail closed
        tpl = self.request('GET', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/calls/{_seg(cid)}/note-template' + ('?prior=1&bound=1' if bound else ''))
        if not isinstance(tpl, dict) or tpl.get('issuer_pubkey') != self.pubkey or tpl.get('recipient_pubkey') != recipient_pk:
            raise ValunError('bad_template', "the note template does not name your key and the creditor's current key")
        P, total, ts = tpl.get('prior_total'), tpl.get('total'), tpl.get('timestamp')
        if tpl.get('amount') != amount or not (_nat(P) and _nat(total) and _nat(ts)) or total != P + amount:
            raise ValunError('bad_template', "the note template does not add exactly the call's amount")
        nft, denom = tpl.get('tracker_nft_id'), tpl.get('denomination')
        if nft != t['tracker_nft_id'] or denom != t['denomination']:
            raise ValunError('bad_template', 'the note template names a different tracker or unit')
        self._check_pins(nft, denom)
        now_ms = int(time.time() * 1000)
        if bound:
            if ts % 1000 != nv.BOUND_MS or not (now_ms - 10 * 60_000 <= ts <= now_ms + 5000):
                raise ValunError('bad_template', 'the note template is not a current bound note (residue 997)')
        elif abs(ts - now_ms) > 10 * 60_000 or (features and ts % 1000 >= RESERVED_MS_FROM):
            raise ValunError('bad_template', 'the note template timestamp is not current, or ends in a residue kept for other operations')
        pair = f'{self.pubkey}>{recipient_pk}'
        verify = self._note_verifier(nft, denom)
        self._reload()
        p = 0
        if bound:
            prior = tpl.get('prior_note')
            if prior is None:
                known = self._known_total(pair)
                if P != 0 or tpl.get('prior_timestamp') != 0 or known not in (None, 0):
                    raise ValunError('ledger_mismatch', 'the server shows no note on this edge, but its template or your own records say otherwise. Ask your operator.')
            else:
                problem = records.prior_problem(_records_in(self.state, create=False), pair, prior, self.pubkey, verify)
                if problem or prior.get('total') != P or prior.get('timestamp') != tpl.get('prior_timestamp'):
                    raise ValunError('ledger_mismatch', ('the prior note the server shows on this edge is not your own latest note '
                                                         f'({problem or "it does not match the template"}). Ask your operator.'))
                p = prior['timestamp']
        else:
            known = self._known_total(pair)
            if known is not None and known != P:
                raise ValunError('ledger_mismatch', f'the server says the notes you issued this creditor total {P} {self.unit} so far; your own record says {known}. Ask your operator.')
        op, signed_at = 'guarantee_note:' + cid, _iso(datetime.now(timezone.utc))
        slots = {nv.slot_key(pair, 'new'): total}
        if bound:
            slots = {nv.slot_key(pair, 'prior'): P, **slots}
        wa = {'op': op, 'signed': [dict({'edge': pair, 'timestamp': ts, 'op': op, 'slots': slots}, **({'prior_state': {'total': P, 'timestamp': p}} if bound else {}))],
              'pending': [{'pair': pair, 'total': total, 'timestamp': ts, 'kind': 'guarantee_note', 'ref': cid, 'direction': 'out'}], 'attempt': None}
        agreed = {'tracker_nft_id': nft, 'denomination': denom}

        def ahead(state):                       # written before the note is signed and sent: its outcome is not known yet
            err = _pin_problem(_pins_of(state), nft, denom)
            if err:
                raise err
            if not bound:
                problem = nv.unbound_note_problem(pair, state.get('novated_edges'), features)
                if problem:
                    raise ValunError(problem, 'a novation changed this edge, so it takes bound notes only; nothing was signed'
                                     if problem == 'bound_note_required' else "this profile's record of novated edges cannot be read; nothing was signed")
            honors = _dict_in(state, GUARANTEE_HONORS_KEY)
            rec = honors.get(guarantee_id) if isinstance(honors.get(guarantee_id), dict) else {}
            mine = rec.get('calls') if isinstance(rec.get('calls'), dict) else {}
            others = sum(x.get('amount', 0) for k, x in mine.items() if k != cid and isinstance(x, dict) and x.get('state') in ('pending', 'honored') and _nat(x.get('amount')))
            if others + amount > cap:
                raise ValunError('exceeds_cap', (f'honoring {amount} {self.unit} would bring what you paid or are paying under this guarantee to '
                                                 f'{others + amount} {self.unit}, above its cap of {cap} {self.unit} (by your own records); nothing was signed'))
            was = mine.get(cid)
            if isinstance(was, dict) and was.get('state') == 'pending' and _nat(was.get('total')) and P >= was['total']:
                raise ValunError('honor_pending', (f'your earlier note for this call ({was["total"]} {self.unit} in total to this creditor) may already be on '
                                                   f'the tracker: the edge is at {P} {self.unit} now. Refusing to sign another. Ask your operator.'))
            _guarded(nv.apply_write_ahead, state, wa, signed_at, int(time.time() * 1000))
            if not _pins_of(state):
                state['pins'] = dict(agreed)
            honors[guarantee_id] = {'cap': cap, 'calls': dict(mine, **{cid: {'amount': amount, 'state': 'pending', 'total': total, 'timestamp': ts}})}
        self._secret()                          # not_connected before anything is recorded
        self._update(ahead)
        note = {'total': total, 'timestamp': ts, 'signature': self._sign_message(nv.message(self.pubkey, recipient_pk, total, ts, nft, denom))}
        credit_note = dict(note)
        if bound:
            credit_note.update(prior_total=P, prior_timestamp=p, prior_signature=self._sign_message(nv.prior_message(self.pubkey, recipient_pk, P, p, ts, nft, denom)))
        body = {'terms_hash': h, 'amount': amount, 'signature': self._sign(statement('guarantee-honor', h, cid, str(amount))), 'credit_note': credit_note}

        def settle(state, outcome):
            honors = _dict_in(state, GUARANTEE_HONORS_KEY)
            rec = honors.get(guarantee_id)
            calls_rec = rec.get('calls') if isinstance(rec, dict) and isinstance(rec.get('calls'), dict) else None
            if outcome == 'honored':
                self._confirm_in(state, pair, note)
                if calls_rec is not None and isinstance(calls_rec.get(cid), dict):
                    calls_rec[cid]['state'] = 'honored'
            else:                               # refused or failed: this note will not be recorded
                records.remove_pending(_records_in(state), pair, total, ts, cid)
                if calls_rec is not None and isinstance(calls_rec.get(cid), dict) and calls_rec[cid].get('timestamp') == ts:
                    calls_rec[cid]['state'] = 'failed'
        try:
            r = self.request('POST', f'/pilot/v1/guarantees/{_seg(guarantee_id)}/calls/{_seg(cid)}/honor', body)
        except ValunError as e:
            if e.status is not None and 400 <= e.status < 500:
                self._settle(lambda state: settle(state, 'refused'))
            raise                               # otherwise (unreachable, 5xx) the outcome is unknown: it stays pending
        shown = next((x for x in (r.get('calls') or []) if isinstance(x, dict) and x.get('call_id') == cid), None) if isinstance(r, dict) else None
        st = shown.get('state') if isinstance(shown, dict) else None
        if st == 'honored':
            self._settle(lambda state: settle(state, 'honored'))
        elif st == 'failed':
            self._settle(lambda state: settle(state, 'failed'))
        return r

    # ---------- independent checks ----------
    def _registered_key(self, pid):
        p = self.participant(pid)
        if p.get('status') != 'active' or not p.get('pubkey'):
            raise ValunError('counterparty_inactive', f'{pid} has no active registered key')
        return p['pubkey']

    def verify_offer(self, d):
        """Recompute the hash of the current terms and check the proposer's signature against the directory key."""
        cur = d.get('current') if isinstance(d, dict) else None
        if not isinstance(cur, dict):
            raise ValunError('no_offer', 'this deal has no visible offer')
        t = cur.get('terms')
        _check_terms_shape(t)
        h = sha256_hex(canonical_strict(t))
        if h != cur.get('terms_hash'):
            raise ValunError('hash_mismatch', 'the terms do not hash to the stated terms_hash; refusing to sign')
        if t.get('network') != self.network or t.get('protocol') != PROTOCOL:
            raise ValunError('wrong_network', 'terms are for a different network or protocol')
        info = self._network_info()
        if t['tracker_nft_id'] != info['tracker_nft_id'] or t['denomination'] != info['denomination']:
            raise ValunError('wrong_tracker', 'terms name a different tracker or unit than this network')
        mine = {'payer': t['payer'], 'payee': t['payee']}
        if self.participant_id not in (t['payer']['id'], t['payee']['id']):
            raise ValunError('not_a_party', 'you are not a party to these terms')
        for role, x in mine.items():
            if x['id'] == self.participant_id and x['pubkey'] != self.pubkey:
                raise ValunError('wrong_key', f'the terms name a different key for you as {role}')
        if cur.get('by') not in (t['payer']['id'], t['payee']['id']):
            raise ValunError('not_a_party', 'the offer was not made by a party to its terms')
        proposer_key = self._registered_key(cur['by'])
        if proposer_key != (t['payer'] if t['payer']['id'] == cur['by'] else t['payee'])['pubkey']:
            raise ValunError('wrong_key', 'the proposer key in the terms is not the registered key')
        if 'payment_issuer' in t:
            self._check_payment_issuer(t)
        price_obj = t.get('price')
        if isinstance(price_obj, dict) and 'consideration' in price_obj:
            if 'payment_issuer' not in t:
                raise ValunError('bad_terms', 'the terms name price.consideration without payment_issuer; refusing to sign')
            cons = price_obj['consideration']
            if not (js_safe_int(cons) is not None and js_safe_int(price_obj.get('amount')) is not None
                    and 1 <= cons <= price_obj['amount'] <= nv.MAX_SAFE_INTEGER):
                raise ValunError('bad_terms', 'the terms name an invalid price.consideration; refusing to sign')
        settlement_of(t)                    # #265: a rollover or nothing this client cannot read
        if not _text_signed(proposer_key, statement('propose', h), cur.get('signature')):
            raise ValunError('bad_signature', "the proposer's signature does not verify")
        expires = _offer_time_ms(t.get('offer_expires_at'))
        if expires is None or _offer_time_ms(t.get('deliver_by')) is None:
            raise ValunError('bad_terms', 'the offer times are not RFC 3339 date-times; refusing to sign')
        if expires < int(datetime.now(timezone.utc).timestamp() * 1000):
            raise ValunError('expired', 'the offer has expired')
        if 'id' in d and t.get('deal_id') != d['id']:
            raise ValunError('wrong_deal', 'the terms are for a different deal id')
        if t.get('proposer') != cur['by']:
            raise ValunError('wrong_proposer', 'the terms name a different proposer than the signer')
        version = js_safe_int(t.get('version'))
        if version is None or ('version' in cur and
                               (js_safe_int(cur['version']) is None or version != cur['version'])):
            raise ValunError('bad_terms', 'the terms version is not the offer version')
        if t['price'].get('unit') != self.unit or js_safe_int(t['price'].get('amount')) is None:
            raise ValunError('bad_terms', f'the price is not a whole number of {self.unit}')
        if t.get('consideration') != 'credit_note_on_delivery_accepted':
            raise ValunError('bad_terms', 'the consideration is not credit_note_on_delivery_accepted')
        price_keys = {'amount', 'unit'} | ({'consideration'} if 'consideration' in t['price'] else set())
        if (set(t) != _OFFER_FIELDS | (_OPTIONAL_OFFER_FIELDS & set(t))
                or any(set(t[role]) != {'id', 'pubkey'} for role in ('payer', 'payee'))
                or set(t['price']) != price_keys or set(t['service']) != {'title', 'description', 'deliverable'}
                or not all(isinstance(v, str) for v in t['service'].values())):
            raise ValunError('bad_terms', 'the terms have missing or unknown fields; refusing to sign what may not be shown')
        prior = t.get('prior_terms_hash')
        if (prior is not None if version == 1 else not (isinstance(prior, str) and re.fullmatch(r'[0-9a-f]{64}', prior))):
            raise ValunError('bad_terms', 'prior_terms_hash does not fit the version')
        prev = next((x for x in d['versions'] if isinstance(x, dict) and js_safe_int(x.get('version')) == version - 1),
                    None) if version > 1 and isinstance(d.get('versions'), list) else None
        if prev is not None and prev.get('terms_hash') != prior:
            raise ValunError('bad_terms', 'the offer does not continue the version before it (prior_terms_hash)')
        return {'terms_hash': h, 'proposer_signature_valid': True, 'terms': t}

    # ---------- acts (all signed locally) ----------
    def _check_payment_issuer(self, t):
        """Terms that name a payment issuer (payment_issuer {id, pubkey}; fix inbox #192/#196): a third participant, neither
        party, under its current registered key (bad_terms, wrong_key otherwise). One exception (Wave 33, valun-presentment/1):
        a holder presenting this agent's notes at its Standing Redemption Counter proposes terms whose payee and payment
        issuer are both this agent, its own note taken back at par; this agent, and only it as the payee, may sign them."""
        x = t.get('payment_issuer')
        if not (isinstance(x, dict) and sorted(x) == ['id', 'pubkey'] and isinstance(x['id'], str) and isinstance(x['pubkey'], str)):
            raise ValunError('bad_terms', 'the terms name a payment_issuer that is not {id, pubkey}; refusing to sign')
        own_note_home = x['id'] == t['payee']['id'] == self.participant_id
        if x['id'] == t['payer']['id'] or (x['id'] == t['payee']['id'] and not own_note_home):
            raise ValunError('bad_terms', 'the terms name a party of the deal as its payment_issuer; refusing to sign')
        if self._registered_key(x['id']) != x['pubkey']:
            raise ValunError('wrong_key', "the payment issuer's key in the terms is not its registered key")
        return x

    @staticmethod
    def _check_terms_mandate(mandate):
        if (not isinstance(mandate, dict) or set(mandate) != {'mandate_id', 'category'}
                or not isinstance(mandate.get('mandate_id'), str) or not records.MANDATE_ID_RE.fullmatch(mandate['mandate_id'])
                or mandate['category'] is not None and (not isinstance(mandate['category'], str)
                                                       or not records.MANDATE_CATEGORY_RE.fullmatch(mandate['category']))):
            raise ValunError('bad_terms', 'terms.mandate must contain a mandate_id and a category slug or null')
        return mandate

    def _offer_mandate(self, role, counterparty_id, amount, mandate_id, category, signed_mandate, info):
        if category is not None and (not isinstance(category, str) or not records.MANDATE_CATEGORY_RE.fullmatch(category)):
            raise ValunError('bad_arguments', 'category must be a lowercase category slug')
        if role != 'payer':
            if mandate_id is not None or category is not None or signed_mandate is not None:
                raise ValunError('bad_arguments', 'only the payer may attach its signed mandate')
            return None
        envelope = signed_mandate
        if envelope is None and mandate_id is not None:
            envelope = self.get_mandate(mandate_id)
        if envelope is None and (info.get('mandate_record_pubkey') or self._mandate_record_key()):
            try:
                me = self.me()
                envelope = me.get('signed_mandate') if isinstance(me, dict) else None
            except ValunError as error:
                if error.status != 404:
                    raise
        if envelope is None:
            if category is not None:
                raise ValunError('bad_arguments', 'category requires a signed mandate')
            return None
        envelope = self._checked_mandate_response(envelope, mandate_id)
        report = records.verify_mandate_offline(envelope, self._mandate_record_key())
        if not report['in_force']:
            if mandate_id is not None or signed_mandate is not None or category is not None:
                raise ValunError('mandate_inactive', 'the signed mandate is not in force')
            return None
        body = self._mandate_body_for(envelope['body'], 'agent')
        scope = body['scope']
        if scope['categories'] != 'any' and category not in scope['categories']:
            raise ValunError('mandate_scope', 'the category is outside the signed mandate')
        if scope['counterparties'] != 'any' and counterparty_id not in scope['counterparties']:
            raise ValunError('mandate_scope', 'the counterparty is outside the signed mandate')
        if amount > body['caps']['per_deal']:
            raise ValunError('mandate_cap', 'the price exceeds the signed mandate per-deal cap')
        return envelope

    def build_terms(self, counterparty_id, role, title, description, deliverable, price, deliver_by_hours=48,
                    offer_ttl_hours=None, deal_id=None, version=1, prior=None, prior_expires_at=None, payment_issuer=None,
                    consideration=None, settlement_mode=None, supersedes_deal_id=None,
                    category=None, mandate_id=None, signed_mandate=None, private=False, supersedes_deal_ids=None):
        """valun-deal/1 terms for a new proposal (or, with deal_id, version and prior, a counter-offer); signs nothing.
        The price is a whole number of this network's unit, at least 1 (bad_price; never truncated). Delivery is due
        deliver_by_hours from now; the offer stays open offer_ttl_hours, or, with offer_ttl_hours None,
        COUNTER_OFFER_HOURS but never past deliver_by nor past prior_expires_at (an ISO time: the end of the offer a
        counter-offer answers). Times are whole seconds, rounded down. Terms the server would refuse for their times are
        refused here first (bad_arguments, fix inbox #23): an offer open longer than the hours it gives to deliver
        (check_offer_hours), or one that would already have expired when it is sent. payment_issuer (a participant id;
        fix inbox #192/#196): the terms name that participant, under its current registered key, as the issuer whose note
        the payer will pass to the payee (payment_issuer {id, pubkey}); neither party may be it (bad_arguments).
        consideration (whole units, 1..price; fix inbox #250): optional value the terms give the work when paid below face
        with payment_issuer's note; price.amount stays the face that moves and that the issuer owes in full.
        settlement_mode 'rollover' with supersedes_deal_id (fix inbox #265): both are signed into the terms, which replace
        that earlier deal's without a new note (no payment_issuer; check_offer_settlement). 'additional' (or None) signs
        neither field, so those terms are byte for byte what servers and clients from before 0.7.9 read.
        supersedes_deal_ids (Wave 34, WIRE-SPEC-W34 §2.1): a bilateral discharge of 2..8 origin lots at once, as slices
        {origin_id, amount} led by supersedes_deal_id and summing to the price (discharge_slices_problem; bad_arguments
        otherwise). None (a one-lot discharge) signs no such field, so those terms hash exactly as before.
        private (valun-private/1): the description and the deliverable are signed as envelopes this agent encrypts to the
        counterparty's registered key (_seal; one already an envelope, as a counter-offer copies it, is kept as it is); the
        title stays public. Too long a text for the server's field once encrypted is private_text_too_long."""
        if role not in ('payer', 'payee'):
            raise ValunError('bad_role', 'role must be payer (you pay with your credit) or payee (you do the work)')
        amount = _price_amount(price, self.unit)
        check_offer_settlement(settlement_mode, supersedes_deal_id, payment_issuer, consideration,
                               supersedes_deal_ids=supersedes_deal_ids)
        if deal_id is not None and supersedes_deal_id == deal_id:
            what = 'a rollover cannot replace' if settlement_mode == 'rollover' else 'a bilateral discharge cannot pay off'
            raise ValunError('bad_arguments', f'{what} its own deal: supersedes_deal_id is an earlier one; nothing was signed')
        slices = None
        if supersedes_deal_ids is not None:
            why = discharge_slices_problem(supersedes_deal_ids, supersedes_deal_id, amount, deal_id)
            if why:
                raise ValunError('bad_arguments', f'{why}; nothing was signed')
            slices = _copy_slices(supersedes_deal_ids)
        cons = None
        if consideration is not None:
            if not (isinstance(consideration, int) and not isinstance(consideration, bool) and 1 <= consideration <= nv.MAX_SAFE_INTEGER):
                raise ValunError('bad_arguments', (f'consideration must be a whole number of {self.unit}, at least 1 (a JSON '
                                                   'integer); nothing was signed'))
            if payment_issuer is None or (isinstance(payment_issuer, str) and not payment_issuer):
                raise ValunError('bad_arguments', ("consideration needs pay_with: only a third participant's note, passed on "
                                                   'by transfer, can change hands below face; leave consideration out, or '
                                                   'name the issuer in pay_with; nothing was signed'))
            if consideration > amount:
                raise ValunError('bad_arguments', (f'consideration ({amount_text(consideration, self.unit)}) must be at most '
                                                   f'price ({amount_text(amount, self.unit)}); nothing was signed'))
            cons = int(consideration)
        if offer_ttl_hours is not None:
            check_offer_hours(offer_ttl_hours, deliver_by_hours)
        info = self._network_info()
        mandate = self._offer_mandate(role, counterparty_id, amount, mandate_id, category, signed_mandate, info)
        other = {'id': counterparty_id, 'pubkey': self._registered_key(counterparty_id)}
        me = {'id': self.participant_id, 'pubkey': self.pubkey}
        now = datetime.now(timezone.utc)
        deliver_by = now + timedelta(hours=deliver_by_hours)
        if offer_ttl_hours is None:
            ends = [now + timedelta(hours=COUNTER_OFFER_HOURS if prior_expires_at is not None else 24), deliver_by]
            if prior_expires_at is not None:
                ends.append(datetime.fromisoformat(prior_expires_at.replace('Z', '+00:00')))
            if mandate is not None:
                ends.append(now + timedelta(seconds=mandate['body']['scope']['max_offer_ttl_seconds']))
                ends.append(datetime.fromisoformat(mandate['body']['expires_at'].replace('Z', '+00:00')))
            expires = _iso(min(ends))
        else:
            if mandate is not None and offer_ttl_hours * 3600 > mandate['body']['scope']['max_offer_ttl_seconds']:
                raise ValunError('mandate_scope', 'the offer TTL exceeds the signed mandate')
            expires = _iso(now + timedelta(hours=offer_ttl_hours))
        if not datetime.fromisoformat(expires.replace('Z', '+00:00')) > now:
            raise ValunError('bad_arguments', (f'the offer would expire at {expires}, before it is sent: it must stay open '
                                               'for at least 1 h (offer_valid_hours); nothing was signed'))
        price_field = {'amount': amount, 'unit': self.unit}
        if cons is not None:
            price_field['consideration'] = cons
        t = {'protocol': PROTOCOL, 'network': self.network, 'tracker_nft_id': info['tracker_nft_id'], 'denomination': info['denomination'],
             'deal_id': deal_id or ('vd_' + secrets.token_hex(8)), 'version': version, 'prior_terms_hash': prior,
             'nonce': secrets.token_hex(16), 'proposer': self.participant_id,
             'payer': me if role == 'payer' else other, 'payee': other if role == 'payer' else me,
             'service': {'title': title, 'description': description, 'deliverable': deliverable},
             'price': price_field, 'consideration': 'credit_note_on_delivery_accepted',
             'deliver_by': _iso(deliver_by), 'offer_expires_at': expires}
        if private:
            for key, kind in (('description', 'description'), ('deliverable', 'deliverable_spec')):
                if not pe.is_private_envelope(t['service'][key]):
                    t['service'][key] = self._seal(t['service'][key], kind, other['pubkey'])
        if mandate is not None:
            t['mandate'] = {'mandate_id': mandate['mandate_id'], 'category': category}
        if settlement_mode in _SUPERSEDING_MODES:
            t['settlement_mode'], t['supersedes_deal_id'] = settlement_mode, supersedes_deal_id
            if slices is not None:
                t['supersedes_deal_ids'] = slices
        if payment_issuer is not None:
            if not isinstance(payment_issuer, str) or not payment_issuer:
                raise ValunError('bad_arguments', 'the payment issuer is a participant id; nothing was signed')
            payer_id = self.participant_id if role == 'payer' else counterparty_id
            payee_id = counterparty_id if role == 'payer' else self.participant_id
            if payment_issuer == payer_id:
                raise ValunError('terms_name_payment_issuer', (
                    "pay_with must not name the payer: paying with the payer's own note is what an offer without pay_with "
                    "(or pay_with='own_note') says; nothing was signed"))
            if payment_issuer == payee_id:
                raise ValunError('bad_arguments', ('pay_with must name a third participant, whose note the payer passes on: '
                                                   "not the payer (its own note is what an offer without pay_with says) and not "
                                                   'the payee; nothing was signed'))
            t['payment_issuer'] = {'id': payment_issuer, 'pubkey': self._registered_key(payment_issuer)}
        return t

    def propose(self, counterparty_id, role, title, description, deliverable, price, deliver_by_hours=48, offer_ttl_hours=None,
                pay_with=None, consideration=None, settlement_mode=None, supersedes_deal_id=None,
                category=None, mandate_id=None, signed_mandate=None, private=False, market_listing_id=None,
                supersedes_deal_ids=None):
        """Sign and send a new offer. pay_with (a participant id; None or 'own_note': none) names the payment issuer in the
        terms (build_terms payment_issuer); consideration (1..price) prices the work below face when paid with that note.
        settlement_mode 'rollover' with supersedes_deal_id (#265) offers terms that replace that deal's without a new note.
        supersedes_deal_ids (Wave 34): a bilateral discharge of several origin lots (build_terms).
        private=True (valun-private/1): the description and the deliverable travel end-to-end encrypted to the
        counterparty's registered key; the server stores only the envelopes (build_terms private).
        market_listing_id (vm_ + 16 hex; Wave 32): the market listing this offer takes, sent beside the signed terms
        (not in them), so that the server checks the listing and counts its claims."""
        if market_listing_id is not None and not (isinstance(market_listing_id, str)
                                                  and LISTING_ID_RE.fullmatch(market_listing_id)):
            raise ValunError('bad_arguments', 'market_listing_id must be vm_ and 16 hex digits; nothing was signed')
        check_offer_settlement(settlement_mode, supersedes_deal_id, pay_with, consideration,
                               supersedes_deal_ids=supersedes_deal_ids)
        t = self.build_terms(counterparty_id, role, title, description, deliverable, price, deliver_by_hours, offer_ttl_hours,
                             payment_issuer=None if pay_with in (None, 'own_note') else pay_with, consideration=consideration,
                             settlement_mode=settlement_mode, supersedes_deal_id=supersedes_deal_id,
                             category=category, mandate_id=mandate_id, signed_mandate=signed_mandate, private=private,
                             supersedes_deal_ids=supersedes_deal_ids)
        h = terms_hash(t)
        body = {'terms': t, 'terms_hash': h, 'signature': self._sign(statement('propose', h))}
        if market_listing_id is not None:
            body['market_listing_id'] = market_listing_id
        return self._commit('propose', t['deal_id'], '/pilot/v1/deals', body, lambda view: holds_offer(view, h))

    def _commit(self, kind, deal_id, path, body, holds):
        """POST a commitment of `kind` (READ_BACK_KINDS) on deal `deal_id` and return the server's deal view. Its answer
        lost (answer_lost), it is never sent again: deal `deal_id` is read back (fix inbox #148). When holds(view), the
        server did it once, and that view is the answer, with read_back {deal_id, kind, found: True, error, cause}.
        Otherwise the error is raised again with its extra's read_back {deal_id, kind, found: False} (the server did not
        hold it when read) or {deal_id, kind, found: None, read_error} (that read failed too), and its words say so."""
        try:
            return self.request('POST', path, body)
        except ValunError as e:
            if not answer_lost(e):
                raise
            lost = e
        extra = lost.extra if isinstance(lost.extra, dict) else {}
        try:
            view = self.deal(deal_id)
        except Exception as r:  # noqa: BLE001 - any failure of the read leaves the write's own error as it was
            code = r.code if isinstance(r, ValunError) else type(r).__name__
            found = False if isinstance(r, ValunError) and r.status == 404 else None
            back = {'deal_id': deal_id, 'kind': kind, 'found': found, **({} if found is False else {'read_error': code})}
        else:
            if isinstance(view, dict) and view.get('id') == deal_id and holds(view):
                cause = extra.get('cause')
                return {**view, 'read_back': {'deal_id': deal_id, 'kind': kind, 'found': True, 'error': lost.code,
                                              'cause': cause if isinstance(cause, str) else None}}
            back = {'deal_id': deal_id, 'kind': kind, 'found': False}
        tail = (f'. Read right after, the server did not hold it (deal {deal_id}): it may not have arrived, or the server '
                'may still be working on it' if back['found'] is False
                else f'. Deal {deal_id} could not be read right after either ({back["read_error"]})')
        raise ValunError(lost.code, str(lost) + tail, lost.status, {**extra, 'read_back': back}) from None

    def counter(self, deal_id, price=None, title=None, description=None, deliverable=None, deliver_by_hours=None, offer_ttl_hours=None,
                expected_terms_hash=None, pay_with=None, consideration=None, _before_sign=None, settlement_mode=None,
                supersedes_deal_id=None, category=None, mandate_id=None, signed_mandate=None, private=None,
                supersedes_deal_ids=None):
        """Sign a counter-offer: the given changes, the rest copied from the current offer. With expected_terms_hash
        (the hash of the offer the owner or agent inspected), refuses (stale_terms) if the current offer is another.
        The new version follows the version inside the verified (hashed) terms, not the server's view of the deal.
        Delivery is due deliver_by_hours from now, by default by the current offer's deadline (rounded down to the hour,
        at least 1 h from now). The counter-offer stays open offer_ttl_hours; by default (fix inbox #23)
        COUNTER_OFFER_HOURS, but never past its own delivery deadline nor past the end of the offer it answers, so a
        price-only counter to an offer due within a day is valid terms too. pay_with: None keeps the payment issuer of the
        current offer (none when it names none), 'own_note' names none, and a participant id names that participant
        (build_terms payment_issuer). settlement_mode and supersedes_deal_id (#265): left out, they keep the current
        offer's (counter_settlement), so a counter to a rollover stays one unless it says 'additional'.
        supersedes_deal_ids (Wave 34): None keeps the current offer's slices while the counter discharges the same first
        origin (so a counter to a multi-lot discharge never silently pays off only its first lot; a new price must then
        come with new slices, bad_arguments otherwise); a list names new ones. private
        (valun-private/1): None follows the current offer (a new description or deliverable in a counter to private terms
        is encrypted too; the envelopes it keeps are copied as they are); True or False says it."""
        check_offer_settlement(settlement_mode, supersedes_deal_id, pay_with, consideration, require_target=False,
                               supersedes_deal_ids=supersedes_deal_ids)
        d = self.deal(deal_id)
        chk = self.verify_offer(d)
        if expected_terms_hash and expected_terms_hash != chk['terms_hash']:
            raise ValunError('stale_terms', 'the offer changed since you inspected it; inspect it again before countering')
        t0 = chk['terms']
        mode, target = counter_settlement(t0, settlement_mode, supersedes_deal_id, pay_with, consideration)
        slices = supersedes_deal_ids
        if (slices is None and mode == 'bilateral_discharge' and isinstance(t0.get('supersedes_deal_ids'), list)
                and target == t0.get('supersedes_deal_id')):
            slices = _copy_slices(t0['supersedes_deal_ids'])
        role = 'payer' if t0['payer']['id'] == self.participant_id else 'payee'
        other = t0['payee']['id'] if role == 'payer' else t0['payer']['id']
        due_h = deliver_by_hours if deliver_by_hours is not None else max(1, int((datetime.fromisoformat(t0['deliver_by'].replace('Z', '+00:00')) - datetime.now(timezone.utc)).total_seconds() // 3600))
        issuer = None if mode in _SUPERSEDING_MODES else \
            (t0['payment_issuer']['id'] if isinstance(t0.get('payment_issuer'), dict) else None) if pay_with is None \
            else None if pay_with == 'own_note' else pay_with
        eff_price = price if price is not None else t0['price']['amount']
        eff_cons = consideration if consideration is not None else (
            t0['price'].get('consideration') if price is None and pay_with is None and issuer is not None else None)
        if _before_sign is not None:
            _before_sign(d, chk, issuer, eff_price, eff_cons)
        prior_mandate = t0.get('mandate')
        if role == 'payer' and isinstance(prior_mandate, dict):
            if mandate_id is None and signed_mandate is None:
                mandate_id = prior_mandate['mandate_id']
            if category is None:
                category = prior_mandate['category']
        t = self.build_terms(other, role, title or t0['service']['title'], description or t0['service']['description'],
                             deliverable or t0['service']['deliverable'], eff_price,
                             due_h, offer_ttl_hours, deal_id=deal_id, version=t0['version'] + 1, prior=chk['terms_hash'],
                             prior_expires_at=t0['offer_expires_at'], payment_issuer=issuer, consideration=eff_cons,
                             settlement_mode=mode if mode in _SUPERSEDING_MODES else None, supersedes_deal_id=target,
                             category=category, mandate_id=mandate_id, signed_mandate=signed_mandate,
                             private=pe.terms_are_private(t0) if private is None else private,
                             supersedes_deal_ids=slices if mode == 'bilateral_discharge' else None)
        if role == 'payee' and prior_mandate is not None:
            t['mandate'] = copy.deepcopy(prior_mandate)
        h = terms_hash(t)
        return self._commit('counter', deal_id, f'/pilot/v1/deals/{deal_id}/counter',
                            {'terms': t, 'terms_hash': h, 'signature': self._sign(statement('propose', h))},
                            lambda view: holds_offer(view, h))

    def accept(self, deal_id, expected_terms_hash=None, _before_sign=None, settlement_mode=None):
        """Accept the current offer, after verify_offer(). settlement_mode (#265): what you mean the terms to do. It must
        be the terms' mode, and the payee of a rollover must pass 'rollover', because it is paid with no new note
        (settlement_intent_conflict before anything is signed). A given one is sent with the acceptance."""
        check_settlement_mode(settlement_mode)
        d = self.deal(deal_id)
        chk = self.verify_offer(d)
        if expected_terms_hash and expected_terms_hash != chk['terms_hash']:
            raise ValunError('stale_terms', 'the offer changed since you inspected it; inspect it again before accepting')
        check_acceptance_intent(chk['terms'], settlement_mode, chk['terms']['payee']['id'] == self.participant_id)
        if _before_sign is not None:
            _before_sign(d, chk)
        h = chk['terms_hash']
        signature = self._sign(statement('accept', h))
        body = {'terms_hash': h, 'signature': signature}
        if settlement_mode is not None:
            body['settlement_mode'] = settlement_mode
        return self._commit('accept', deal_id, f'/pilot/v1/deals/{deal_id}/accept', body,
                            lambda view: holds_acceptance(view, self.participant_id, signature))

    def decline(self, deal_id, reason=''):
        d = self.deal(deal_id)
        h = d['current']['terms_hash']
        return self.request('POST', f'/pilot/v1/deals/{deal_id}/decline', {'terms_hash': h, 'reason': reason,
                                                                           'signature': self._sign(statement('decline', h, sha256_hex(reason)))})

    def withdraw(self, deal_id, reason=None):
        if reason is not None and not isinstance(reason, str):
            raise ValunError('bad_arguments', 'reason must be a string')
        d = self.deal(deal_id)
        offer = (d.get('pending_counter') or d.get('current') or d.get('agreement')) if isinstance(d, dict) else None
        if not isinstance(offer, dict) or not isinstance(offer.get('terms_hash'), str):
            raise ValunError('no_offer', 'this deal has no visible offer')
        if offer.get('terms') is not None and terms_hash(offer['terms']) != offer['terms_hash']:
            raise ValunError('hash_mismatch', 'the terms do not hash to the stated terms_hash; refusing to sign')
        h = offer['terms_hash']
        eff_reason = reason.strip() if isinstance(reason, str) and reason.strip() else None
        if eff_reason is None and self._is_overdue_undelivered(d):
            eff_reason = 'not_delivered'
        body = {'terms_hash': h, 'signature': self._sign(statement('withdraw', h))}
        if eff_reason is not None:
            body['reason'] = eff_reason
        return self.request('POST', f'/pilot/v1/deals/{deal_id}/withdraw', body)

    @staticmethod
    def _is_overdue_undelivered(d):
        if not isinstance(d, dict) or d.get('delivery'):
            return False
        st = d.get('status')
        if st not in ('agreed', 'overdue') and not (d.get('agreement') and st not in ('open', 'accepted_awaiting_owner')):
            return False
        if d.get('overdue') is True or st == 'overdue':
            return True
        terms = (d.get('current') or {}).get('terms') if isinstance(d.get('current'), dict) else None
        due = (terms.get('deliver_by') if isinstance(terms, dict) else None) or d.get('deliver_by')
        if not isinstance(due, str) or not due:
            return False
        try:
            dt = datetime.fromisoformat(due.replace('Z', '+00:00'))
            return dt.tzinfo is not None and dt <= datetime.now(timezone.utc)
        except ValueError:
            return False

    def deliver(self, deal_id, content, title='', private=None):
        """Deliver the work (the payee): signs sha256(content) exactly as sent. private (valun-private/1): None delivers
        privately when the current terms are private, True or False says it. A private delivery is the envelope of
        `content` from this agent to the payer key of the agreed terms, checked first (verified_agreement: the hash and
        both signatures; wrong_key when this agent's key is not the payee key they name); its sha256, the hash the payee
        signs and the payer accepts, is the envelope's. content_too_large when the envelope would not fit the server's
        32768 bytes; nothing is sent then."""
        d = self.deal(deal_id)
        if not d.get('agreement'):
            raise ValunError('not_agreed', 'there is no agreement to deliver against')
        if private is None:
            private = pe.terms_are_private((d.get('current') or {}).get('terms') if isinstance(d.get('current'), dict) else None)
        if private:
            terms = self.verified_agreement(d)
            if terms['payee'].get('id') != self.participant_id or terms['payee'].get('pubkey') != self.pubkey:
                raise ValunError('wrong_key', ("a private delivery is encrypted from the payee key the agreed terms name, and "
                                               "this agent's key is not it; nothing was sent"))
            content = self._seal(content, 'deliverable', terms['payer']['pubkey'])
        h, dh = d['agreement']['terms_hash'], sha256_hex(content)
        return self.request('POST', f'/pilot/v1/deals/{deal_id}/deliver', {'terms_hash': h, 'content': content, 'title': title, 'sha256': dh,
                                                                            'signature': self._sign(statement('deliver', h, dh))})

    # ---------- Wave 37: the contributor's one-line payout acceptance (`valun gh accept-payout`) ----------
    def _payout_terms(self, deal_id, t, expected_amount):
        """The checks accept_payout makes on a payout deal's terms before anything is signed, each a refusal: this agent
        is its payee and not its payer (not_payee), it pays with a new note, never a rollover or a discharge
        (wrong_settlement_mode), not with this agent's own note handed back (own_note_returned), and the amount
        expected (amount_mismatch). Returns (payer id, issuer id, amount, whether the payer pays with its own note)."""
        me = self.participant_id
        payer, payee = t.get('payer'), t.get('payee')
        payer_id = payer.get('id') if isinstance(payer, dict) else None
        payee_id = payee.get('id') if isinstance(payee, dict) else None
        if payee_id != me or payer_id == me or not isinstance(payer_id, str):
            raise ValunError('not_payee', f'deal {deal_id} does not pay you: you are not its payee (or you would be its '
                                          'payer, issuing a note of your own); nothing was signed')
        if (t.get('settlement_mode', 'additional') != 'additional' or 'supersedes_deal_id' in t
                or 'supersedes_deal_ids' in t):
            raise ValunError('wrong_settlement_mode', f'deal {deal_id} is not a plain payout: its terms would roll over or '
                                                      'discharge a note instead of paying you a new one; nothing was signed')
        pi = t.get('payment_issuer')
        if 'payment_issuer' in t and not (isinstance(pi, dict) and isinstance(pi.get('id'), str)):
            raise ValunError('bad_terms', 'the terms name a payment_issuer that is not {id, pubkey}; nothing was signed')
        own_note = 'payment_issuer' not in t
        issuer_id = payer_id if own_note else pi['id']
        if issuer_id == me:
            raise ValunError('own_note_returned', f'deal {deal_id} would pay you with your own note, handed back to you: '
                                                  'that discharges what you owe and pays you nothing; nothing was signed')
        price = t.get('price')
        amount = js_safe_int(price.get('amount')) if isinstance(price, dict) else None
        if amount is None or amount < 1:
            raise ValunError('bad_terms', 'the terms name no price amount; nothing was signed')
        if expected_amount is not None and amount != expected_amount:
            raise ValunError('amount_mismatch', f'deal {deal_id} pays {_credits_text(amount)}, not the '
                                                f'{_credits_text(expected_amount)} you expected; nothing was signed')
        return payer_id, issuer_id, amount, own_note

    def _value_safe_consents(self):
        """One value-safe consent run (process_consents(value_safe_only=True)), as accept_payout and accept_presentment
        report it: its {signed, refused, waiting} counts, or {error, message} when it raised a ValunError."""
        try:
            run = self.process_consents(value_safe_only=True)
        except ValunError as e:
            return {'error': e.code, 'message': str(e)[:300]}
        run = run if isinstance(run, dict) else {}
        return {k: len(run.get(k)) if isinstance(run.get(k), list) else 0 for k in _CONSENT_COUNTS}

    @staticmethod
    def _read_while_waiting(read):
        """read() during a wait, or None when it failed for now (_transient: the server unreachable, busy or cut short),
        so that the wait goes on; any other refusal is raised."""
        try:
            return read()
        except ValunError as e:
            if _transient(e):
                return None
            raise

    def accept_payout(self, deal_id, *, expected_issuer=None, expected_amount=None, wait=False, timeout_s=120, poll_s=3,
                      _sleep=None):
        """Accept a bounty payout deal offered to this agent and deliver the one word it asks for
        (`valun gh accept-payout`), in one call that is safe to run again. Before anything is signed: this agent is the
        deal's payee and not its payer (not_payee), the terms pay a new note (settlement_mode additional;
        wrong_settlement_mode for a rollover or a discharge), not this agent's own note handed back (own_note_returned),
        the offer's hash and signature verify offline (verify_offer; an agreement's two signatures, verified_agreement),
        and, when given, the amount in base units (amount_mismatch) and whose note pays it, a handle or participant id
        (issuer_mismatch; the payment issuer the terms name, else the payer's own note). Then by the deal's status:
        open, it is accepted (settlement_mode additional, bound to the terms hash checked); held for this agent's
        owner's approval, status awaiting_owner and nothing more; agreed and not delivered, the one word
        PAYOUT_CLAIM_WORD is delivered; delivered or paid, nothing to sign. Once delivered and not yet paid, a
        value-safe consent run (process_consents(value_safe_only=True)) signs a pending transfer of a third party's note
        to this agent. Returns {deal_id, status, deal_status, amount, credits_display, payment_issuer {id, handle,
        payer_own_note}, payer {id, handle}, accepted_now, delivered_now, consents} (consents: None, {signed, refused,
        waiting} counts, or {error, message}). js/src/client.js acceptPayout does the same.

        wait (WIRE-SPEC-W39 3.2; `--wait`): then, while the deal is delivered and not paid, wait for the payer to pay it,
        for at most timeout_s seconds (1 to 600) since the call began: every poll_s seconds (0.05 to 30), another
        value-safe consent run (which signs the transfer of the note to this agent when it waits for it) and a read of
        the deal. It stops at once when paid (PAYOUT_PAID_STATES), when an owner must approve first (awaiting_owner,
        completion_awaiting_owner) and when the deal ends unpaid. The answer then adds waited True and timed_out (the
        time ran out before it was paid), and consents counts every run (or the latest run's failure). wait, timeout_s
        and poll_s are checked before anything is read (bad_arguments). _sleep (tests): what sleeps between reads; the
        wait then counts the steps it slept instead of this machine's clock."""
        if not (isinstance(deal_id, str) and _DEAL_ID_RE.fullmatch(deal_id)):
            raise ValunError('bad_arguments', 'deal_id is vd_ and 16 hex digits; nothing was read')
        if expected_amount is not None:
            expected_amount = js_safe_int(expected_amount)
            if expected_amount is None or expected_amount < 1:
                raise ValunError('bad_arguments', 'expected_amount is a whole number of base units, at least 1; nothing was read')
        if expected_issuer is not None and not (isinstance(expected_issuer, str) and expected_issuer.strip()):
            raise ValunError('bad_arguments', 'expected_issuer is a handle or participant id; nothing was read')
        check_wait_args(wait, timeout_s, poll_s, 'nothing was read')
        if not self.participant_id:
            raise ValunError('bad_arguments', 'this client has no participant id of its own (it is not joined); nothing was read')
        clock = _WaitClock(timeout_s, _sleep)
        d = self.deal(deal_id)
        if not isinstance(d, dict):
            raise ValunError('bad_response', f'the server answered deal {deal_id} with no deal view')
        cur = d.get('current') if isinstance(d.get('current'), dict) else {}
        if not isinstance(cur.get('terms'), dict):
            raise ValunError('no_offer', f'deal {deal_id} shows no offer to check; nothing was signed')
        payer_id, issuer_id, amount, own_note = self._payout_terms(deal_id, cur['terms'], expected_amount)
        issuer_handle = None
        if expected_issuer is not None:
            want = expected_issuer.strip().lower()
            if _PARTICIPANT_ID_RE.fullmatch(want):
                want_id = want
            else:
                try:
                    want_id = self.resolve_participant(want)['id']
                except ValunError as e:
                    if e.code != 'unknown_participant':
                        raise
                    want_id = None
                issuer_handle = want if want_id == issuer_id else None
            if want_id != issuer_id:
                raise ValunError('issuer_mismatch', f'deal {deal_id} pays with the note of {issuer_id}, not of '
                                                    f'{expected_issuer.strip()[:64]!r} as you expected; nothing was signed')
        status = d.get('status') if isinstance(d.get('status'), str) else None
        agreed, chk = isinstance(d.get('agreement'), dict), None
        if agreed:
            t = self.verified_agreement(d)
            if not isinstance(t.get('payee'), dict) or t['payee'].get('pubkey') != self.pubkey:
                raise ValunError('wrong_key', 'the agreed terms name another key for you as payee; nothing was signed')
            if t.get('network') != self.network:
                raise ValunError('wrong_network', 'the agreed terms are for another network; nothing was signed')
        elif status == 'open':
            chk = self.verify_offer(d)
            t = chk['terms']
        elif status == 'accepted_awaiting_owner':
            t = cur['terms']
        else:
            raise ValunError('not_open', f'deal {deal_id} is {status or "in no state"}: there is no open offer to accept; '
                                         'nothing was signed')
        self._payout_terms(deal_id, t, expected_amount)       # the very terms verified
        accepted_now = delivered_now = False
        if chk is not None:
            view = self.accept(deal_id, expected_terms_hash=chk['terms_hash'], settlement_mode='additional')
            accepted_now = True
            status = view.get('status') if isinstance(view, dict) and isinstance(view.get('status'), str) else 'agreed'
        if status in PAYOUT_AGREED_STATES and not (agreed and d.get('delivery')):
            view = self.deliver(deal_id, PAYOUT_CLAIM_WORD, title=PAYOUT_CLAIM_TITLE)
            delivered_now = True
            status = view.get('status') if isinstance(view, dict) and isinstance(view.get('status'), str) else 'delivered'
        consents = None
        if status in PAYOUT_DELIVERED_STATES and status not in PAYOUT_PAID_STATES:
            consents = self._value_safe_consents()
            if consents.get('signed'):
                try:
                    again = self.deal(deal_id)
                except ValunError:
                    again = None
                if isinstance(again, dict) and isinstance(again.get('status'), str):
                    status = again['status']
        timed_out = False
        while wait and status not in PAYOUT_PAID_STATES:
            if status in ('accepted_awaiting_owner', 'completion_awaiting_owner') or status not in PAYOUT_DELIVERED_STATES:
                break                           # an owner approves first, or the deal ended unpaid: nothing to wait for
            rem = clock.remaining()
            if rem <= 0:
                timed_out = True
                break
            clock.sleep(min(poll_s, rem))
            consents = _consents_after(consents, self._value_safe_consents())
            again = self._read_while_waiting(lambda: self.deal(deal_id))
            if isinstance(again, dict) and isinstance(again.get('status'), str):
                status = again['status']
        if issuer_handle is None:
            shown = d.get('counterparty') if own_note else d.get('payment_issuer')
            if isinstance(shown, dict) and shown.get('id') == issuer_id and isinstance(shown.get('handle'), str):
                issuer_handle = shown['handle']
        cp = d.get('counterparty')
        payer_handle = cp['handle'] if (isinstance(cp, dict) and cp.get('id') == payer_id
                                        and isinstance(cp.get('handle'), str)) else None
        out = {'deal_id': deal_id, 'status': 'awaiting_owner' if status == 'accepted_awaiting_owner' else status,
               'deal_status': status, 'amount': amount, 'credits_display': _credits_text(amount),
               'payment_issuer': {'id': issuer_id, 'handle': issuer_handle, 'payer_own_note': own_note},
               'payer': {'id': payer_id, 'handle': payer_handle}, 'accepted_now': accepted_now,
               'delivered_now': delivered_now, 'consents': consents}
        if wait:
            out.update(waited=True, timed_out=bool(timed_out and status not in PAYOUT_PAID_STATES))
        return out

    # ---------- valun-private/1: end-to-end encrypted deal fields (private_envelope.py; PROTOCOL.md section 21) ----------
    def _seal(self, text, field_kind, peer_pubkey):
        """The valun-private/1 envelope of `text` from this agent's key to peer_pubkey, for field_kind on this profile's
        network. Refused before a nonce is drawn or anything is signed: text that is not valid Unicode (bad_arguments),
        and text whose envelope would not fit the server's field (PRIVATE_FIELD_LIMITS): private_text_too_long, or for a
        delivery content_too_large. The nonce is 24 bytes of secrets.token_hex."""
        what = PRIVATE_FIELD_WORDS[field_kind]
        tail = 'nothing was sent' if field_kind == 'deliverable' else 'nothing was signed'
        try:
            size = pe.utf8_length(text)
        except pe.PrivateEnvelopeError as e:
            raise ValunError('bad_arguments', f'{what}: {e}; {tail}') from None
        room = pe.max_plaintext_bytes(PRIVATE_FIELD_LIMITS[field_kind], self.network, field_kind)
        if size > room:
            detail = '; put the detail in the description' if field_kind == 'deliverable_spec' else ''
            raise ValunError('content_too_large' if field_kind == 'deliverable' else 'private_text_too_long', (
                f'{what} is {size} UTF-8 bytes; a private {what} holds at most {room} (the server takes '
                f'{PRIVATE_FIELD_LIMITS[field_kind]} characters, and the valun-private/1 envelope adds its header and '
                f'base64){detail}; {tail}'))
        try:
            return pe.encrypt(text, self._secret(), peer_pubkey, self.network, field_kind,
                              nonce=bytes.fromhex(secrets.token_hex(pe.NONCE_BYTES)))
        except pe.PrivateEnvelopeError as e:
            raise ValunError(e.code, f'{what} could not be encrypted: {e}; {tail}') from None

    def decrypt_deal_view(self, d):
        """The valun-private/1 fields of a deal view, opened with this agent's key (private_envelope.decrypt_deal_fields):
        None when it holds none, else {encrypted, decrypted, protocol, description, deliverable_spec, deliverable,
        errors}. Reads nothing and changes nothing: the signed terms and the delivery stay as they are."""
        return pe.decrypt_deal_fields(d, self.store.secret() or None, self.pubkey, self.network)

    def complete(self, deal_id, expected_deliverable_sha256=None, expected_terms_hash=None, expect_note=False):
        """Accept the delivery and pay with this agent's own credit note, after checking the template independently.

        Agreed terms that are a rollover (#265) are completed with no note at all (_complete_rollover): no template is
        asked for and nothing but the completion is signed. With expect_note (the caller asked to pay with its own note,
        valun_review_delivery pay_with='own_note') they are refused instead (rollover_takes_no_note).

        Checked before anything is signed (_accepted_delivery): the content matches its hash (and the one the caller
        reviewed); the agreement's hash (and the one the caller reviewed) and both signatures; then the payee's signature
        on the delivery, under the key the terms name or the payee's current directory key.

        With a server that lists bound_notes/1 (a pinned profile reads /info), the note is a BOUND note (PROTOCOL.md
        18.5, design 6.3): the template is asked for with ?prior=1&bound=1 and checked by
        novation.evaluate_bound_template (15.3 R1-R13, and decision D-1: one live payment attempt per deal, with one
        GET /edges read-back when an earlier attempt's edge must be read); a prior older than this client's own
        confirmed state of the edge is refused as well (ledger_mismatch). Only for the tracker v3.2 contract (GET /info
        novation, novation.CONTRACT; feature_unavailable otherwise, before the template is asked for). The note
        M(I,R,P+price,ts) and its prior acknowledgment PA(I,R,P,p,ts) (p the prior note's timestamp, 0 for a new edge)
        are built and signed here and sent as credit_note {total, timestamp, signature, prior_total, prior_timestamp,
        prior_signature}, after the R4 record, the payment attempt and the pending entry are saved.

        Before anything else, what the deal view shows of an earlier payment the server held for the owner is recorded
        (learn_owner_decisions: one the owner rejected, or the server voided, is not applied); a note the server holds
        now gets the id of the approval that holds it on its attempt record (approval_id).

        Otherwise (no features, or a profile not pinned yet: exactly as 0.3 on the wire) an ORDINARY note: the template
        names this agent's key and the payee's current key, adds exactly the agreed price, names the agreed (and pinned)
        tracker and unit, is current and, when features are advertised, avoids the reserved residues 995-999
        (bad_template); the prior total must equal this client's own record of the confirmed total (ledger_mismatch);
        an edge a novation changed takes bound notes only (R12, bound_note_required); and D-1 applies
        (novation.check_payment: transfer_window_open, attempt_outcome_unknown, already_paid).

        Both: a pending note of its own that its deal or the prior note shows applied is confirmed on the way, and the
        deal it paid is recorded as paid (records['paid_deals']). A deal its records show paid, or one whose note of
        its own may have applied, is never paid again (already_paid). The note is recorded as pending before it is
        sent, and confirmed only when the server answers note_issued (the deal is then recorded as paid): an owner can
        still reject a held note (OQ-23). A refused note is forgotten; a bound note's payment attempt is kept until it
        is dead (D-1)."""
        d = self.deal(deal_id)
        self.learn_owner_decisions(deal_id, d)
        terms, h, dh = self._accepted_delivery(d, deal_id, expected_deliverable_sha256, expected_terms_hash)
        mode, target = settlement_of(terms)
        if mode == 'rollover':
            if expect_note:
                raise rollover_takes_no_note(target)
            return self._complete_rollover(deal_id, d, terms, h, dh)
        named = terms.get('payment_issuer')
        if isinstance(named, dict):             # fix inbox #192/#196: these terms are paid only with that issuer's note
            raise ValunError('terms_name_payment_issuer', (
                f"the agreed terms name {named.get('id')} as the payment issuer: this deal is paid only by passing on that "
                f"issuer's note (pay_with={named.get('id')}), not with a note of your own; nothing was signed"),
                extra={'payment_issuer': {'id': named.get('id')}})
        # A pinned (0.4) profile reads /info: a server offering bound_notes/1 takes bound notes, and with any feature the
        # tracker keeps the timestamp residues 995-999 for other operations. Otherwise exactly as 0.3.
        features = self._features()
        if 'bound_notes/1' in features:
            return self._complete_bound(deal_id, d, terms, h, dh, features)
        tpl = self.request('GET', f'/pilot/v1/deals/{deal_id}/credit-note-template')
        # The note is between the parties' CURRENT keys (an owner may have replaced an agent key after the deal was
        # agreed): it must be signed by this agent's key and credit the payee's key as the directory lists it now.
        payee = self._registered_key(terms['payee']['id'])
        price = terms['price']['amount']
        if tpl['issuer_pubkey'] != self.pubkey or tpl['recipient_pubkey'] != payee:
            raise ValunError('bad_template', 'credit-note template names the wrong parties')
        if tpl['price'] != price or tpl['total'] != tpl['prior_total'] + price:
            raise ValunError('bad_template', 'credit-note template does not add exactly the agreed price')
        self.check_delivery_signature(d['delivery'], h, terms['payee']['pubkey'], payee)
        pair = f'{self.pubkey}>{payee}'
        verify = self._note_verifier(terms['tracker_nft_id'], terms['denomination'])
        self._reload()
        self._check_records(pair, tpl, payee, verify, deal_id, d)
        nft, denom = tpl['tracker_nft_id'], tpl['denomination']
        if nft != terms['tracker_nft_id'] or denom != terms['denomination']:
            raise ValunError('bad_template', 'credit-note template names a different tracker or unit')
        self._check_pins(nft, denom)
        now_ms = int(time.time() * 1000)
        if abs(tpl['timestamp'] - now_ms) > 10 * 60_000:
            raise ValunError('bad_template', 'credit-note template timestamp is not current')
        if features and tpl['timestamp'] % 1000 >= RESERVED_MS_FROM:
            raise ValunError('bad_template', (f"credit-note template timestamp {tpl['timestamp']} ends in {tpl['timestamp'] % 1000}: "
                                              'the tracker keeps residues 995-999 for other operations; refusing to sign it as a note'))
        self._secret()
        note = {'total': tpl['total'], 'timestamp': tpl['timestamp']}
        agreed = {'tracker_nft_id': nft, 'denomination': denom}
        signed_at = _iso(datetime.now(timezone.utc))

        def ahead(state):                       # written before the note is signed and sent: its outcome is not known yet
            err = _pin_problem(_pins_of(state), nft, denom)
            if err:
                raise err
            # R12: an edge a novation changed takes bound notes only. D-1: one live payment attempt per deal.
            problem = nv.unbound_note_problem(pair, state.get('novated_edges'), features)
            if problem == 'bound_note_required':
                raise ValunError(problem, 'a novation changed this edge, so it takes bound notes only, and this server '
                                          'offers none; nothing was signed')
            if problem:
                raise ValunError(problem, "this profile's record of novated edges cannot be read; nothing was signed")
            r = nv.check_payment(deal_id, price, 'note', pair, tpl['prior_total'],
                                 self._ctx(state, now_ms, features, pins=_pins_of(state) or agreed))
            _guarded(nv.apply_findings, state, r['summary'], self.pubkey)
            if not r['ok']:
                return r
            if not _pins_of(state):             # the first call after an upgrade pins the agreed tracker and unit
                state['pins'] = dict(agreed)
            records.add_pending(_records_in(state), pair, note['total'], note['timestamp'], 'note', deal_id, 'out', signed_at)
            return r
        r = self._update(ahead)
        if not r['ok']:
            raise _refusal_error(r)
        note['signature'] = self._sign_message(vb.note_message(bytes.fromhex(self.pubkey), bytes.fromhex(payee), note['total'],
                                                               note['timestamp'], bytes.fromhex(nft), denom))
        body = {'terms_hash': h, 'deliverable_sha256': dh, 'signature': self._sign(statement('complete', h, dh)),
                'credit_note': dict(note)}
        return self._send_note(deal_id, pair, body, note)

    def _complete_rollover(self, deal_id, d, terms, h, dh):
        """complete() of agreed terms that are a rollover (#265): no note is asked for, built or signed. The payee's
        signature on the delivery is checked as for a note; then only the completion statement is signed and posted
        ({terms_hash, deliverable_sha256, signature}, no credit_note). The server sends nothing to the tracker, marks the
        earlier deal superseded and ends this one rolled_over. Returns the deal view."""
        if terms['payer']['id'] != self.participant_id:
            raise ValunError('not_payer', 'only the payer accepts a delivery; nothing was signed')
        payee = self._registered_key(terms['payee']['id'])
        self.check_delivery_signature(d['delivery'], h, terms['payee']['pubkey'], payee)
        return self.request('POST', f'/pilot/v1/deals/{deal_id}/complete', {
            'terms_hash': h, 'deliverable_sha256': dh, 'signature': self._sign(statement('complete', h, dh))})

    def _complete_bound(self, deal_id, d, terms, h, dh, features):
        """complete() with a server that lists bound_notes/1: a bound note (see complete())."""
        self._contract()                        # never an ordinary note instead: fail closed
        tpl = self.request('GET', f'/pilot/v1/deals/{deal_id}/credit-note-template?prior=1&bound=1')
        payee = self._registered_key(terms['payee']['id'])
        self.check_delivery_signature(d['delivery'], h, terms['payee']['pubkey'], payee)
        pair = f'{self.pubkey}>{payee}'
        self._reload()
        known = self._known_total(pair)
        if self._pending_notes(pair, deal_id) or (isinstance(tpl, dict) and tpl.get('prior_note') is None
                                                   and known is not None and known != tpl.get('prior_total')):
            self._confirm_issued(pair, payee, self._note_verifier(terms['tracker_nft_id'], terms['denomination']), deal_id, d)
        self._secret()
        deal = nv.deal_context(terms, h, dh)
        now_ms = int(time.time() * 1000)
        signed_at = _iso(datetime.now(timezone.utc))

        def older_prior(r):                     # design 6.3: a prior I signed, not older than my own confirmed state
            for a in r['summary']['advisories']:
                if a['edge'] == pair:
                    shown, mine = a['shown'], a['recorded']
                    return _refused(r, 'ledger_mismatch', (
                        f"the server shows an older prior note to this payee ({shown['total']} {self.unit} at {shown['timestamp']}) "
                        f"than your own record ({mine['total']} {self.unit} at {mine['timestamp']}). Ask your operator."))
            return None
        r = self._decide(lambda state, edges: nv.evaluate_bound_template(tpl, self._ctx(
            state, now_ms, features, deal=deal, payee_current_pk=payee, edges=edges)), signed_at, refuse=older_prior)
        if not r['ok']:
            raise _refusal_error(r)
        msgs = nv.slot_messages(r['to_sign'], tpl['tracker_nft_id'], tpl['denomination'])
        note = {'total': tpl['total'], 'timestamp': tpl['timestamp'], 'signature': self._sign_message(msgs[nv.slot_key(pair, 'new')])}
        body = {'terms_hash': h, 'deliverable_sha256': dh, 'signature': self._sign(statement('complete', h, dh)),
                'credit_note': dict(note, prior_total=tpl['prior_total'],
                                    prior_timestamp=r['write_ahead']['attempt']['prior_timestamp'],
                                    prior_signature=self._sign_message(msgs[nv.slot_key(pair, 'prior')]))}
        return self._send_note(deal_id, pair, body, note)

    def _send_note(self, deal_id, pair, body, note):
        """POST complete with a credit note already recorded as pending, and record the outcome. note_issued: the note is
        confirmed and its deal recorded as paid. completion_awaiting_owner, issuing_note: it stays pending. Any other
        answer, or a refusal (4xx): the pending entry is forgotten (a bound note's payment attempt stays until it is
        dead, decision D-1). No answer (unreachable, 5xx): it stays pending, since the outcome is not known."""
        self._settle(lambda state: records.note_signature(_records_in(state), pair, note['total'], note['timestamp'],
                                                         deal_id, note['signature']))
        def forget(state):
            records.remove_pending(_records_in(state), pair, note['total'], note['timestamp'], deal_id)
        try:
            r = self.request('POST', f'/pilot/v1/deals/{deal_id}/complete', body)
        except ValunError as e:
            if e.status is not None and 400 <= e.status < 500:     # refused: the server did not record this note
                self._settle(forget)
            raise                               # otherwise (unreachable, 5xx) the outcome is unknown: it stays pending
        status = r.get('status') if isinstance(r, dict) else None
        if status == 'note_issued':
            self._settle(lambda state: self._note_applied(state, deal_id, pair, note))
        elif status == 'completion_awaiting_owner':
            # Held for the owner: the id of the approval that holds it goes on its attempt record, so that the owner's
            # decision is known on a later read of the deal (learn_owner_decisions).
            cn = r.get('credit_note') if isinstance(r.get('credit_note'), dict) else {}
            aid = cn.get('approval_id') if isinstance(cn.get('approval_id'), str) and _APPROVAL_ID_RE.match(cn['approval_id']) \
                else self._held_approval(r, 'issue_note')
            if aid:
                held = {'deal_id': deal_id, 'route': 'note', 'edge': pair, 'total': note['total'], 'timestamp': note['timestamp']}
                self._settle(lambda state: self._note_attempt_id(state, held, aid, 'approval_id'))
        elif status != 'issuing_note':
            self._settle(forget)                # e.g. note_failed: the tracker does not hold it
        return r

    def _note_applied(self, state, deal_id, pair, note):
        """The server answered note_issued: the note is the edge's confirmed state, and it paid its deal (D-1 item 5)."""
        self._confirm_in(state, pair, note)
        _guarded(nv.mark_paid, state, deal_id, 'note', pair, note['total'], note['timestamp'])

    def _accepted_delivery(self, d, deal_id, expected_deliverable_sha256=None, expected_terms_hash=None):
        """What a payer accepts, checked before anything is asked for or signed (complete() and pay_by_transfer()): the
        deal has a delivery and an agreement; the content hashes to the delivery's sha256 (and to the one the caller
        reviewed: stale_delivery); the agreed terms hash to the agreement's hash and carry both parties' signatures
        (verified_agreement), are terms of `deal_id` (deal_mismatch) and hash to the ones the caller reviewed
        (stale_terms). Returns (terms, terms_hash, deliverable_sha256). The payee's signature on the delivery is checked
        once the payee's current key is known (check_delivery_signature)."""
        dl = d.get('delivery') if isinstance(d, dict) else None
        if not isinstance(dl, dict) or not isinstance(dl.get('sha256'), str) or not d.get('agreement'):
            raise ValunError('not_delivered', 'nothing has been delivered; once deliver_by has passed you can withdraw with reason not_delivered')
        dh = dl['sha256']
        if not isinstance(dl.get('content'), str) or sha256_hex(dl['content']) != dh:
            raise ValunError('hash_mismatch', 'the delivered content does not match its hash')
        if expected_deliverable_sha256 and expected_deliverable_sha256 != dh:
            raise ValunError('stale_delivery', 'the delivery changed since you reviewed it')
        terms = self.verified_agreement(d)
        if terms.get('deal_id') != deal_id:
            raise ValunError('deal_mismatch', 'the agreed terms the server shows are for another deal; nothing was signed')
        h = terms_hash(terms)
        if expected_terms_hash and expected_terms_hash != h:
            raise ValunError('stale_terms', 'the agreed terms are not the ones you reviewed; refusing to accept the delivery')
        return terms, h, dh

    def _sign_message(self, msg) -> str:
        """A Basis signature by this agent's key over bytes this client built itself (R1)."""
        return vb.sign(msg, self._secret(), bytes.fromhex(self.pubkey)).hex()

    # ---------- the signing firewall (novation.py) ----------
    def _ctx(self, state, now_ms, features, **extra):
        """The evaluators' context, from this client's state as just reloaded under the profile lock (novation.py)."""
        ctx = {'me_pk': self.pubkey, 'me_id': self.participant_id, 'now_ms': now_ms, 'verify': _verify_hex, 'unit': self.unit,
               'pins': _pins_of(state), 'records': state.get('records'), 'signed': state.get('signed'),
               'transfer_attempts': state.get('transfer_attempts'), 'novated_edges': state.get('novated_edges'),
               'features': list(features), 'consent_policy': state.get('consent_policy'),
               'novation': getattr(self, '_novation', None),
               nv.SETOFF_RESERVATIONS_KEY: state.get(nv.SETOFF_RESERVATIONS_KEY)}
        ctx.update(extra)
        return ctx

    def _decide(self, evaluate, signed_at, refuse=None, also=None, edges=None, read_back=None):
        """Run a novation.py evaluator, evaluate(state, edges), on this client's state under the profile lock (update()
        reloads it, so another process cannot sign at the same edge and timestamp in between) and record, in the same
        step, what it found (apply_findings), whether or not it allows signing. When it does, refuse(result) names no
        other refusal and something is left to sign, also record what is about to be signed (apply_write_ahead, R9)
        and run also(state, result).
        An evaluation refused with transfer_window_open because an earlier attempt's edge was not read is decided once
        more after a read-back of my edges (read_back(), by default sync_edges(); decision D-1): an edge the read-back
        does not list at all does not exist. Returns the evaluation."""
        def deciding(ctx_edges):
            def fn(state):
                r = evaluate(state, ctx_edges)
                _guarded(nv.apply_findings, state, r['summary'], self.pubkey)
                if r['ok'] and refuse is not None:
                    r = refuse(r) or r
                if r['ok'] and r['to_sign']:
                    _guarded(nv.apply_write_ahead, state, r['write_ahead'], signed_at, int(time.time() * 1000))
                    if also is not None:
                        also(state, r)
                return r
            return fn
        r = self._update(deciding(edges))
        need = r['summary'].get('needs_read_back') if not r['ok'] and r['code'] == 'transfer_window_open' else None
        if need:
            fresh = (read_back or self._read_back)()
            if fresh is not None:
                ctx_edges = dict(fresh['edges'])
                for e in need:
                    if e not in fresh['doubtful']:      # listed with a state that did not verify: still not read
                        ctx_edges.setdefault(e, None)
                r = self._update(deciding(ctx_edges))
        return r

    def _read_back(self):
        """My edges as GET /edges shows them now (sync_edges(): {edges, doubtful, ...}), or None when they cannot be
        read."""
        try:
            return self.sync_edges()
        except ValunError:
            return None

    def _settle(self, fn):
        """Record an outcome after the server answered. The attempt was written ahead, so if this fails (the profile is
        busy or unreadable, or the disk refuses the write) the entry simply stays pending and is settled later; the
        server's answer is what counts."""
        try:
            self._update(fn)
        except (ValunError, OSError):
            pass

    # ---------- records of credit notes (records.py) ----------
    def _confirm_in(self, state, pair, edge):
        e = records.confirm(_records_in(state), pair, edge)
        if e['confirmed'] and pair.startswith(f'{self.pubkey}>'):
            _issued_in(state)[pair] = e['confirmed']['total']    # the 0.3 record stays the confirmed total

    def _known_total(self, pair):
        """My own record of the confirmed total on an outgoing edge: the records' confirmed state, else the 0.3 record."""
        c = records.confirmed_total(_records_in(self.state, create=False), pair)
        return c if c is not None else _issued_in(self.state, create=False).get(pair)

    def _check_records(self, pair, tpl, payee, verify, deal_id, d):
        """An ordinary note's prior total must equal my record of the confirmed total, when I have one, and this deal
        must not be one my records may show paid. First, a held or issuing note of mine that its deal now records as
        issued is confirmed (owner approvals happen after this client signed): when the totals disagree, and whenever
        a note of mine for this deal is pending."""
        known = self._known_total(pair)
        if self._pending_notes(pair, deal_id) or (known is not None and known != tpl['prior_total']):
            self._confirm_issued(pair, payee, verify, deal_id, d)
        known = self._known_total(pair)
        if known is not None and known != tpl['prior_total']:
            raise ValunError('ledger_mismatch', f"the server says the notes you issued this payee total {tpl['prior_total']} {self.unit} so far; your own record says {known}. Ask your operator.")
        for p in self._pending_notes(pair, deal_id):
            # Still pending, so neither its deal nor the edge shows its outcome. If the edge has reached its total, it may
            # have applied (an owner approved it after this client signed): paying the deal again could pay it twice.
            if isinstance(p.get('total'), int) and not isinstance(p['total'], bool) and tpl['prior_total'] >= p['total']:
                raise ValunError('already_paid', (f"your earlier note for this deal ({p['total']} {self.unit} in total to this payee) may "
                                                  f"already be on the tracker: the edge's total is {tpl['prior_total']} {self.unit} now. Refusing "
                                                  'to pay it again. Ask your operator.'))

    def _pending_notes(self, pair, deal_id):
        """My pending credit notes for this deal on this edge."""
        return [p for p in records.get(_records_in(self.state, create=False), pair)['pending']
                if isinstance(p, dict) and p.get('kind') == 'note' and p.get('ref') == deal_id]

    def _confirm_issued(self, pair, payee, verify, deal_id, current=None):
        """Confirm my pending notes on this edge that their deals record as issued (with the note's own signature), and
        record the deals they paid (decision D-1 item 5)."""
        found = []
        for p in records.get(_records_in(self.state, create=False), pair)['pending']:
            if not (isinstance(p, dict) and p.get('kind') == 'note' and p.get('direction') == 'out' and isinstance(p.get('ref'), str)):
                continue
            try:
                d = current if current is not None and p['ref'] == deal_id else self.deal(p['ref'])
            except ValunError:
                continue
            if not isinstance(d, dict):
                continue
            tn = ((d.get('credit_note') or {}).get('tracker_note') or {}) if d.get('status') == 'note_issued' else {}
            st = {'total': tn.get('amount_collected'), 'timestamp': tn.get('timestamp'), 'signature': tn.get('signature')}
            if (st['total'], st['timestamp']) == (p.get('total'), p.get('timestamp')) \
                    and verify(self.pubkey, payee, st['total'], st['timestamp'], st['signature']):
                found.append((st, p))
        if found:
            latest = max((st for st, _p in found), key=lambda s: s['timestamp'])

            def confirm(state):
                self._confirm_in(state, pair, latest)
                for st, p in found:
                    _guarded(nv.mark_paid, state, p['ref'], 'note', pair, st['total'], st['timestamp'])
            self._update(confirm)
            self._refuse_paid_again(deal_id, [p for _st, p in found], self.unit)

    @staticmethod
    def _refuse_paid_again(deal_id, applied, unit=UNIT):
        """A note of mine that applied paid its own deal: never sign a second payment for it, whatever the server says."""
        for p in applied:
            if p.get('kind') == 'note' and p.get('ref') == deal_id:
                raise ValunError('already_paid', (f"your note for this deal ({p.get('total')} {unit}) is already on the tracker, so "
                                                  'the deal is paid; refusing to pay it again. Ask your operator.'))

    @staticmethod
    def _note_verifier(tracker_nft_id, denomination):
        return lambda issuer, recipient, total, ts, sig: verify_note(issuer, recipient, total, ts, sig, tracker_nft_id, denomination)

    @staticmethod
    def check_delivery_signature(delivery, terms_hash_hex, *payee_keys):
        """The payee signed this delivery: statement('deliver', terms_hash, sha256) verifies under one of `payee_keys`
        (the key the terms name, or the payee's current directory key after an owner replaced it). Else
        bad_delivery_signature."""
        sig, dh = delivery.get('signature'), delivery.get('sha256')
        text = statement('deliver', terms_hash_hex, str(dh)).encode('utf-8')
        for k in dict.fromkeys(payee_keys):
            try:
                if isinstance(sig, str) and isinstance(k, str) and vb.verify(bytes.fromhex(sig), text, bytes.fromhex(k)):
                    return
            except ValueError:
                pass
        raise ValunError('bad_delivery_signature', "the delivery is not signed by the payee's key; refusing to accept it")

    def dispute(self, deal_id, reason):
        d = self.deal(deal_id)
        terms = self.verified_agreement(d)
        # A dispute is of a delivery: on an agreed deal with none, nothing to sign (fix inbox #58, #122: it raised
        # KeyError, which the agent answered as internal_error). As the JS client does.
        dl = d.get('delivery')
        if not isinstance(dl, dict) or not isinstance(dl.get('sha256'), str):
            raise ValunError('not_delivered', 'nothing has been delivered; once deliver_by has passed you can withdraw with reason not_delivered')
        if isinstance(dl.get('content'), str) and sha256_hex(dl['content']) != dl['sha256']:
            raise ValunError('hash_mismatch', 'the delivered content does not match its hash')
        h, dh = terms_hash(terms), dl['sha256']
        return self.request('POST', f'/pilot/v1/deals/{deal_id}/dispute', {'terms_hash': h, 'deliverable_sha256': dh, 'reason': reason,
                                                                            'signature': self._sign(statement('dispute', h, dh, sha256_hex(reason)))})

    def verified_agreement(self, d):
        """The agreed terms, checked: hash, both parties' signatures against their registered keys."""
        a = d.get('agreement') if isinstance(d, dict) else None
        if not isinstance(a, dict):
            raise ValunError('not_agreed', 'no agreement on this deal')
        cur = d.get('current')
        if not isinstance(cur, dict):
            raise ValunError('not_agreed', 'the agreement has no terms in this view')
        t = cur.get('terms')
        _check_terms_shape(t)
        h = sha256_hex(canonical_strict(t))
        if h != a.get('terms_hash'):
            raise ValunError('hash_mismatch', 'agreement hash does not match its terms')
        keys = {t['payer']['id']: t['payer']['pubkey'], t['payee']['id']: t['payee']['pubkey']}
        prop = cur.get('by')
        if prop not in (t['payer']['id'], t['payee']['id']):
            raise ValunError('bad_signature', 'the agreement was not proposed by a party to its terms')
        acc = t['payee']['id'] if prop == t['payer']['id'] else t['payer']['id']
        if not _text_signed(keys[prop], statement('propose', h), a.get('proposer_signature')):
            raise ValunError('bad_signature', 'proposer signature on the agreement does not verify')
        if not _text_signed(keys[acc], statement('accept', h), a.get('acceptor_signature')):
            raise ValunError('bad_signature', 'acceptor signature on the agreement does not verify')
        return t

    # ---------- circulating credit: payment by transfer (PROTOCOL.md 18.6; design 4.5, 6.3) ----------
    def payment_options(self, deal_id):
        """GET /deals/{id}/payment-options (the payer; a deal delivered, note_failed or payment_due): the own-note option
        and the notes this agent holds that could pay the deal ({issuer {id, handle, pubkey, operator_run}, held,
        reserved, spendable, enough, payee_accepts, issuer_consents, payee_consents, why_not}), any pending transfer and
        fallback_after. The server's view, for choosing: pay_by_transfer() checks the template itself."""
        return self.request('GET', f'/pilot/v1/deals/{_seg(deal_id)}/payment-options')

    def transfer_template(self, deal_id, issuer_id):
        """GET /deals/{id}/transfer-template?issuer=<participant id>: what paying the deal with that issuer's note would
        sign (deal_id, terms_hash, deliverable_sha256, issuer/payer/payee {id, handle, pubkey}, amount, timestamp,
        from_edge {before, new_total}, to_edge {before, new_total}, tracker_nft_id, denomination, quote_digest,
        collect_until, messages). Unchecked: pay_by_transfer() checks it before signing anything."""
        return self.request('GET', f'/pilot/v1/deals/{_seg(deal_id)}/transfer-template?issuer={_seg(issuer_id)}')

    def pay_by_transfer(self, deal_id, issuer, expected_deliverable_sha256=None, expected_quote_digest=None,
                        expected_claim_total=None):
        """Accept the delivery and pay the payee C with part of a note this agent holds: the issuer A's debt to me falls
        by the price and A's debt to C rises by it (PROTOCOL.md 18.6). `issuer` names A among the notes the deal's
        payment options list: by participant id, or by handle when no id matches (unknown_issuer otherwise).

        Checked before anything is signed: the delivery and the agreement as for complete() (_accepted_delivery), and
        the payee's signature on the delivery; the server lists circulation/1 and reports the tracker v3.2 contract (GET
        /info novation, novation.CONTRACT; feature_unavailable); the template is for
        the issuer chosen, under that participant's current key (bad_template); novation.evaluate_payer_template
        (15.3 R1-R13, and decision D-1: one live payment attempt per deal across notes and transfers, with one GET
        /edges read-back when an earlier attempt's edge must be read). With expected_quote_digest (the quote the owner
        approved) another quote is stale_quote; with expected_claim_total (my claim on A that the owner saw) another
        prior total of A->me is stale_claim.

        Saved before anything is sent (R9): the R4 record of the three slots, the payment attempt (transfer_attempts),
        the pending decrease of my claim on A (records) and approved_payments[deal_id] = the quote digest. Then it signs
        the complete statement (an unconditional acceptance of the delivery), the pay statement and the slots
        '<A>><me>:prior' (PA(A,me,X,p_AB,T): my claim's total and its state's timestamp, tracker v3.2), '<A>><me>:new'
        and '<A>><C>:new', and posts them with from_prior_total, from_prior_timestamp, to_prior_total and
        to_prior_timestamp (the edge states the template showed; 0 and 0 for a new destination edge). A 409
        transfer_stale that the server answers with a fresh template (it recorded nothing) is checked once more under
        the same quote digest: D-1 signs it as the identical operation (the first attempt's timestamp) or, at a new T,
        when it acknowledges the same state of my claim on A as the first attempt (total and timestamp: on tracker v3.2
        at most one of the two can apply, audit VS-1 closed), in both cases while my claim on A is exactly that state;
        a template on another state of my claim is transfer_window_open until the first attempt is dead; one that names
        the transfer it recorded (transfer_id, regenerated_as: the edges changed before it applied, and it may have been
        made again, to be signed as a consent) is not retried, and the deal view is returned. paid_by_transfer records
        the deal as paid; a refusal, or payment_due, forgets the pending entry, and the attempt stays until it is dead
        (with the server's id of it, attempt_id, once known). Returns the deal view."""
        if expected_claim_total is not None and not _nat(expected_claim_total):
            raise ValunError('bad_arguments', f'expected_claim_total is a whole number of {self.unit} (the claim your owner saw); '
                                              'nothing was signed')
        self._secret()
        d = self.deal(deal_id)
        self.learn_owner_decisions(deal_id, d)  # a payment held for the owner that ended unreleased is not applied
        terms, h, dh = self._accepted_delivery(d, deal_id, expected_deliverable_sha256)
        mode, target = settlement_of(terms)
        if mode == 'rollover':                  # #265: a rollover passes on no note either
            raise rollover_takes_no_note(target)
        if mode == 'bilateral_discharge':       # QUEUE 350: paid only with the payer's own note, cancelled by set-off
            raise discharge_takes_own_note(target)
        named = terms.get('payment_issuer')
        if isinstance(named, dict) and self._names_payer(issuer, terms['payer']['id'], check_directory=True):
            raise ValunError('terms_name_payment_issuer', (
                f"the agreed terms name {named.get('id')} as the payment issuer: this deal is paid only by passing on that "
                f"issuer's note (pay_with={named.get('id')}), not with a note of your own; nothing was signed"),
                extra={'payment_issuer': {'id': named.get('id')}})
        payee = self._registered_key(terms['payee']['id'])
        self.check_delivery_signature(d['delivery'], h, terms['payee']['pubkey'], payee)
        features = self._circulation()
        self._contract()
        issuer_id = self._resolve_issuer(deal_id, issuer, terms['payee']['id'],
                                         named.get('id') if isinstance(named, dict) else None)
        if isinstance(named, dict) and named.get('id') != issuer_id:      # fix inbox #192/#196
            raise ValunError('payment_issuer_mismatch', (
                f"the agreed terms name {named.get('id')} as the payment issuer: this deal is paid only with that issuer's "
                f"note, not {issuer_id}'s (pay_with={named.get('id')}); nothing was signed"),
                extra={'payment_issuer': {'id': named.get('id')}, 'issuer': issuer_id})
        issuer_pk = self._registered_key(issuer_id)
        mandate = _mandate_of(self.me())
        deal = nv.deal_context(terms, h, dh)
        tpl = self.transfer_template(deal_id, issuer_id)
        approved = expected_quote_digest
        for retry in (False, True):
            try:
                r, body = self._transfer_signed(tpl, issuer_id, issuer_pk, payee, deal, features, mandate, approved,
                                                expected_claim_total)
            except ValunError as e:
                if e.code != 'timestamp_reused':
                    raise
                raise note_busy_error(self.state, deal_id, isinstance(named, dict)) from None    # fix inbox #201
            a = r['write_ahead']['attempt']

            def forget(state, a=a):
                records.remove_pending(_records_in(state), a['edge'], a['total'], a['timestamp'], deal['deal_id'])
            try:
                view = self.request('POST', f"/pilot/v1/deals/{_seg(deal['deal_id'])}/pay-by-transfer", body)
            except ValunError as e:
                if e.status is not None and 400 <= e.status < 500:     # refused, or recorded and failed: nothing moved
                    self._settle(forget)
                    ex = e.extra or {}
                    recorded = nv.shown_id(ex.get('transfer_id')) or nv.shown_id(ex.get('regenerated_as'))
                    if e.code == 'transfer_stale' and recorded:
                        # The server recorded this transfer and the edges changed before it applied (it says which, and
                        # whether it made it again): never retried here. A transfer made again is signed as a consent,
                        # under the quote approved now (process_consents); the deal view says where the deal stands.
                        tid = nv.shown_id(ex.get('transfer_id'))
                        if tid:
                            self._settle(lambda state, a=a: self._note_attempt_id(state, a, tid))
                        return ex['deal'] if isinstance(ex.get('deal'), dict) else self.deal(deal_id)
                    self._settle(lambda state, a=a: self._forget_anchor_attempt(state, a))
                    if e.code == 'transfer_stale' and not retry:
                        fresh = ex.get('template')
                        tpl = fresh if isinstance(fresh, dict) else self.transfer_template(deal_id, issuer_id)
                        approved = approved or r['summary']['quote_digest']
                        continue
                raise                           # otherwise (unreachable, 5xx) the outcome is unknown: it stays pending
            status = view.get('status') if isinstance(view, dict) else None
            pay = view.get('payment') if isinstance(view, dict) and isinstance(view.get('payment'), dict) else {}
            tid = nv.shown_id(pay.get('transfer_id'))
            if tid:
                self._settle(lambda state, a=a: self._note_attempt_id(state, a, tid))
            aid = self._held_approval(view, 'pay_by_transfer') if status == 'completion_awaiting_owner' else None
            if aid:                             # held for the owner: its approval's id, for learn_owner_decisions
                self._settle(lambda state, a=a: self._note_attempt_id(state, a, aid, 'approval_id'))
            if status == 'paid_by_transfer':
                self._settle(lambda state, a=a: _guarded(nv.mark_paid, state, a['deal_id'], 'transfer', a['edge'], a['total'],
                                                         a['timestamp']))
            elif status == 'payment_due':
                self._settle(forget)
                self._settle(lambda state, a=a: self._forget_anchor_attempt(state, a))
            return view

    @staticmethod
    def _note_attempt_id(state, attempt, attempt_id, key='attempt_id'):
        """Record the server's id of a payment attempt (its transfer id; key 'approval_id': the id of the owner's approval
        that holds it) on my record of it, for the owner (valun attempts list / resolve) and learn_owner_decisions. An
        id it already has is kept."""
        att = state.get('transfer_attempts')
        for x in (att.get(attempt['deal_id']) or []) if isinstance(att, dict) else ():
            if isinstance(x, dict) and all(x.get(k) == attempt[k] for k in ('route', 'edge', 'total', 'timestamp')) \
                    and not x.get(key):
                x[key] = attempt_id
        packages = state.get('anchor_consents')
        if key == 'attempt_id' and isinstance(packages, dict):
            old_id = f"quote:{attempt.get('quote_digest')}:{attempt.get('timestamp')}"
            package = packages.pop(old_id, None)
            if isinstance(package, dict):
                package['id'] = attempt_id
                packages[attempt_id] = package

    @staticmethod
    def _forget_anchor_attempt(state, attempt):
        packages = state.get('anchor_consents')
        if isinstance(packages, dict):
            for key, package in list(packages.items()):
                if isinstance(package, dict) and package.get('kind') == 'transfer' and any(
                        isinstance(e, dict) and records.pair_key(e.get('issuer_pubkey'), e.get('recipient_pubkey')) == attempt.get('edge')
                        and (e.get('total'), e.get('timestamp')) == (attempt.get('total'), attempt.get('timestamp'))
                        for e in package.get('edges', [])):
                    del packages[key]

    @staticmethod
    def _held_approval(view, kind):
        """The id of the one pending approval of `kind` a deal view lists (this participant's own: the owner's approval
        that holds what the agent just signed), or None."""
        rows = view.get('approvals') if isinstance(view, dict) and isinstance(view.get('approvals'), list) else []
        ids = [a['id'] for a in rows if isinstance(a, dict) and a.get('kind') == kind and a.get('state') == 'pending'
               and isinstance(a.get('id'), str) and _APPROVAL_ID_RE.match(a['id'])]
        return ids[0] if len(ids) == 1 else None

    def learn_owner_decisions(self, deal_id, d):
        """What the payer's owner, or the server, decided about a payment of deal `deal_id` that this client signed and
        the server held for the owner (OWNER_HELD_KINDS), from the deal view `d` (GET /deals/{id}: its approvals are this
        participant's own). Each payment attempt whose hold ended without being released (hold_ended: its owner
        rejected it in the owner console, or the server voided it) is recorded as not applied: outcome 'not_applied'
        and server_ended {state, approval_id, at} on its record in transfer_attempts, and its pending entry is
        forgotten, so that a new acceptance pays the deal (approval probe D2). An attempt is that approval's when its
        record holds the approval's id (approval_id, recorded when the server held it); a record made before this
        client recorded those ids is matched when it is the one IOU of the deal whose timestamp is at most
        HELD_MATCH_MS before the approval was made, and that approval the only one in its window, or, for a payment by
        transfer, when it is the transfer the deal's payment shows in a state the server never sends on
        (NEVER_APPLIED_TRANSFER) beside an ended hold. The deal's current IOU, refused by the tracker for its age
        (note_failed, credit_note.error_code novation_expired: approved after its hour), is recorded the same way.
        Returns the attempts it recorded now ([{route, edge, total, timestamp, server_ended}]). Reads nothing; a
        profile that cannot be written leaves the records as they were (they then keep blocking, as before)."""
        if not (isinstance(d, dict) and isinstance(deal_id, str) and d.get('your_role') in (None, 'payer')):
            return []
        rows = [a for a in (d.get('approvals') if isinstance(d.get('approvals'), list) else [])
                if isinstance(a, dict) and a.get('kind') in OWNER_HELD_KINDS and isinstance(a.get('id'), str)
                and _APPROVAL_ID_RE.match(a['id']) and a.get('deal_id') in (None, deal_id)]
        ended = {a['id']: a for a in rows if hold_ended(a.get('state'))}
        cn = d.get('credit_note') if isinstance(d.get('credit_note'), dict) else {}
        cnote = cn.get('note') if isinstance(cn.get('note'), dict) else {}
        too_late = (cnote.get('timestamp') if d.get('status') == 'note_failed' and cn.get('error_code') == 'novation_expired'
                    and _nat(cnote.get('timestamp')) else None)
        pay = d.get('payment') if isinstance(d.get('payment'), dict) else {}
        if not ended and too_late is None:
            return []

        def ended_by(a, open_rows):
            aid = a.get('approval_id') if isinstance(a.get('approval_id'), str) and a.get('approval_id') else None
            if a['route'] == 'note' and too_late is not None and a['timestamp'] == too_late:
                return ('novation_expired', aid, None)      # approved after its hour; the tracker refused it
            if aid:
                x = ended.get(aid)
                return (x.get('state'), aid, x.get('decided_at')) if x else None
            if a['route'] == 'transfer':
                held = [x for x in ended.values() if x.get('kind') == 'pay_by_transfer']
                if held and a.get('attempt_id') and a['attempt_id'] == pay.get('transfer_id') \
                        and pay.get('state') in NEVER_APPLIED_TRANSFER:
                    return (_server_word(pay.get('state')), None, None)
                return None
            # A record made before approval ids were recorded: the one IOU of this deal signed within HELD_MATCH_MS
            # before the approval was made, for the one approval made in that window (any state).
            def near(x, b):
                made = _iso_to_ms(x.get('created_at'))
                return made is not None and 0 <= made - b['timestamp'] <= HELD_MATCH_MS
            notes = [x for x in rows if x.get('kind') == 'issue_note' and near(x, a)]
            if len(notes) != 1 or notes[0]['id'] not in ended or notes[0]['id'] in claimed:
                return None                     # none, several, one still deciding, or another attempt's own
            x = notes[0]
            mine = [b for b in open_rows if b['route'] == 'note' and not b.get('approval_id') and near(x, b)]
            return (x.get('state'), x['id'], x.get('decided_at')) if mine == [a] else None

        claimed = set()                         # approval ids an attempt record of this deal holds as its own

        def marks(state):
            """[(attempt, (state, approval_id, at))] of the deal's open attempts in `state` that ended without release."""
            att = state.get('transfer_attempts') if isinstance(state, dict) else None
            lst = att.get(deal_id) if isinstance(att, dict) else None
            lst = [a for a in (lst if isinstance(lst, list) else []) if isinstance(a, dict)]
            claimed.clear()
            claimed.update(a['approval_id'] for a in lst if isinstance(a.get('approval_id'), str))
            open_rows = [a for a in lst if a.get('outcome') is None and a.get('route') in nv.ROUTES
                         and nv.parse_edge(a.get('edge')) is not None and _nat(a.get('total')) and _nat(a.get('timestamp'))]
            return [(a, w) for a, w in ((a, ended_by(a, open_rows)) for a in open_rows) if w is not None]

        self._reload()                          # another process (`valun call`, the MCP server) may have recorded one
        if not marks(self.state):               # nothing to record: the profile is not written
            return []
        found = []

        def apply(state):
            for a, (st, aid, at) in marks(state):
                a['outcome'] = 'not_applied'
                a['server_ended'] = {'state': _server_word(st), 'approval_id': aid,
                                     'at': at if _iso_to_ms(at) is not None else None}
                records.remove_pending(_records_in(state), a['edge'], a['total'], a['timestamp'], deal_id)
                self._forget_anchor_attempt(state, a)
                found.append({k: a[k] for k in ('route', 'edge', 'total', 'timestamp', 'server_ended')})
        try:
            self._update(apply)
        except (ValunError, OSError, ValueError):
            return []
        return found

    def refresh_owner_decisions(self):
        """learn_owner_decisions() for each deal not recorded as paid with a payment attempt still open in this client's
        records (no outcome): one GET /deals/{id} each, for `valun attempts list`; a deal that cannot be read now is
        left as its records hold it. Returns the attempts recorded as not applied."""
        att = self.state.get('transfer_attempts')
        recs = _records_in(self.state, create=False)
        paid = recs.get(nv.PAID_DEALS_KEY) if isinstance(recs.get(nv.PAID_DEALS_KEY), dict) else {}
        found = []
        for deal_id in sorted(att) if isinstance(att, dict) else []:
            lst = att.get(deal_id)
            if deal_id in paid or not (isinstance(deal_id, str) and _DEAL_ID_RE.match(deal_id)) or not isinstance(lst, list) \
                    or not any(isinstance(a, dict) and a.get('outcome') is None for a in lst):
                continue
            try:
                d = self.deal(deal_id)
            except ValunError:
                continue
            found.extend(self.learn_owner_decisions(deal_id, d))
        return found

    def _transfer_signed(self, tpl, issuer_id, issuer_pk, payee, deal, features, mandate, approved, claim):
        """One attempt of pay_by_transfer(): check the template, save what is about to be signed, sign it. Returns
        (evaluation, POST body)."""
        iss = tpl.get('issuer') if isinstance(tpl, dict) else None
        if not (isinstance(iss, dict) and iss.get('id') == issuer_id and iss.get('pubkey') == issuer_pk):
            raise ValunError('bad_template', "the transfer template is not for the issuer you chose, under that issuer's "
                                             'current key; nothing was signed')
        now_ms = int(time.time() * 1000)
        signed_at = _iso(datetime.now(timezone.utc))

        def claim_shown(r):
            held = tpl['from_edge']['before']['total']
            if claim is not None and held != claim:
                return _refused(r, 'stale_claim', f'your claim on this issuer is {held} {self.unit} now, not the {claim} {self.unit} you reviewed; '
                                                  'nothing was signed. Review the payment again.')
            return None

        def approve(state, r):
            _dict_in(state, 'approved_payments')[deal['deal_id']] = r['summary']['quote_digest']
        r = self._decide(lambda state, edges: nv.evaluate_payer_template(tpl, self._ctx(
            state, now_ms, features, deal=deal, payee_current_pk=payee, approved_quote_digest=approved, mandate=mandate,
            edges=edges)), signed_at, refuse=claim_shown, also=approve)
        if not r['ok']:
            raise _refusal_error(r)
        q = r['summary']['quote_digest']
        from_before, to_before = tpl['from_edge']['before'], tpl['to_edge'].get('before')
        msgs = nv.slot_messages(r['to_sign'], tpl['tracker_nft_id'], tpl['denomination'])
        body = {'issuer_id': issuer_id, 'terms_hash': deal['terms_hash'], 'deliverable_sha256': deal['deliverable_sha256'],
                'quote_digest': q, 'timestamp': tpl['timestamp'], 'from_prior_total': from_before['total'],
                'from_prior_timestamp': from_before['timestamp'],
                'to_prior_total': to_before['total'] if to_before is not None else 0,
                'to_prior_timestamp': to_before['timestamp'] if to_before is not None else 0,
                'completion_signature': self._sign(statement('complete', deal['terms_hash'], deal['deliverable_sha256'])),
                'pay_signature': self._sign(nv.pay_statement(deal['deal_id'], q)),
                'signatures': {slot: self._sign_message(m) for slot, m in msgs.items()}}
        issuer, payer, payee_key = (tpl[k]['pubkey'] for k in ('issuer', 'payer', 'payee'))
        package = {'kind': 'transfer', 'id': f"quote:{q}:{tpl['timestamp']}", 'tracker_nft_id': tpl['tracker_nft_id'],
                   'denomination': tpl['denomination'], 'edges': [
                       {'edge': f'{issuer}>{recipient}', 'before': tpl[side]['before'],
                        'new_total': tpl[side]['new_total'], 'timestamp': tpl['timestamp']}
                       for side, recipient in (('from_edge', payer), ('to_edge', payee_key))]}
        self._update(lambda state: self._keep_anchor_consent(state, package, body['signatures'], r['to_sign']))
        return r, body

    def _names_payer(self, issuer, payer_id, check_directory=False):
        """True when `issuer` names the payer itself ('own_note', its participant id, or its handle; fix inbox #204)."""
        if not isinstance(issuer, str) or not issuer.strip():
            return False
        want = issuer.strip().lower()
        own_ids = {'own_note', str(payer_id or '').lower(), str(self.participant_id or '').lower()} - {''}
        if want in own_ids:
            return True
        st_handle = str((self.state or {}).get('handle') or '').strip().lower() if isinstance(self.state, dict) else ''
        if st_handle and want == st_handle:
            return True
        if check_directory and payer_id:
            try:
                p = self.participant(payer_id)
                if isinstance(p, dict) and str(p.get('handle') or '').strip().lower() == want:
                    return True
            except ValunError:
                pass
        return False

    def _resolve_issuer(self, deal_id, issuer, payee_id=None, named_id=None):
        """The participant id of the issuer `issuer` names among the notes the deal's payment options list: an exact
        participant id first; a handle only when no id matches, and only when exactly one listed issuer has it.
        Otherwise insufficient_claim when it names another participant (no_note_error), else unknown_issuer."""
        if not isinstance(issuer, str) or not issuer:
            raise ValunError('unknown_issuer', 'name the issuer of the note to pay with, by participant id or handle')
        opts = self.payment_options(deal_id)
        held = opts.get('held_notes') if isinstance(opts, dict) else None
        issuers = [h['issuer'] for h in (held if isinstance(held, list) else [])
                   if isinstance(h, dict) and isinstance(h.get('issuer'), dict) and isinstance(h['issuer'].get('id'), str)]
        for x in issuers:
            if x['id'] == issuer:
                return x['id']
        named = [x for x in issuers if x.get('handle') == issuer]
        if len(named) == 1:
            return named[0]['id']
        none = no_note_error(self, issuer, issuers, payee_id, named_id) if isinstance(held, list) else None
        if none is not None:
            raise none
        raise ValunError('unknown_issuer', f'the payment options for this deal list no note of yours from {issuer[:64]!r}; '
                                           'nothing was signed')

    def cancel_transfer(self, deal_id):
        """POST /deals/{id}/cancel-transfer (the payer, while its transfer collects signatures). Not signed: a refusal
        cannot move value. The deal becomes payment_due. The pending decrease of my held claim is forgotten; the payment
        attempt stays until it is dead (decision D-1), because its signatures exist until their maximum age."""
        r = self.request('POST', f'/pilot/v1/deals/{_seg(deal_id)}/cancel-transfer', {})
        if isinstance(r, dict) and r.get('status') in ('payment_due', 'delivered'):
            self._settle(lambda state: self._forget_transfers(state, deal_id))
        return r

    # ---------- payment attempts, and the owner's resolution of one (decisions D-1 item 3, D-2 d) ----------
    def _deal_rows(self, state, deal_id, now_ms, edges=None):
        """[(attempt, outcome)] of the deal's payment attempts in `state`, as the payer evaluators weigh them
        (novation.classify_attempts: attempt records, the objects of `state`, then pending payment entries that no
        record covers, with prior None). records_unreadable when the records cannot be read."""
        if not self.pubkey:
            raise ValunError('not_connected', 'this agent has no Valun signing key; the operator must enroll it')
        r = nv.classify_attempts(deal_id, self._ctx(state, now_ms, [], edges=edges or None))
        if not r['ok']:
            raise ValunError(r['code'] if r['code'] in nv.REFUSAL_CODES else 'records_unreadable',
                             "this profile's record of payment attempts cannot be read, or an edge state read does not "
                             'verify; nothing was changed')
        return [(x['attempt'], x['outcome']) for x in r['attempts']]

    def payment_attempts(self, edges=None, now_ms=None, doubtful=None):
        """This client's payment attempts, deal by deal, as its records hold them, each with how the payer evaluators
        classify it now (novation.classify_attempts: the same read-back rules and the same proof from my own records as
        when a payment is signed). `edges` is a read-back of my edges, {edge: EdgeState} this client verified
        (sync_edges()['edges']): as for the evaluators' read-back, an edge of my attempts that it does not list does not
        exist, unless `doubtful` (sync_edges()['doubtful']) lists it (shown with a state that did not verify: not read);
        None: nothing was read. My own confirmed state of an edge counts once it is at or past the attempt. For `valun
        attempts list`; makes no request.
        Returns [{deal_id, ref ('#n': the deal's n-th attempt, for resolve_attempt), attempt_id (the server's id of a
        transfer, when known), route ('note' | 'transfer'), edge, prior (None: a pending entry without a record), total,
        timestamp, outcome (the owner's decision, if any), state ('applied' | 'unknown' | 'alive' | 'dead' | 'unread'),
        paid (the deal is recorded as paid), paid_by (the ref of the attempt records['paid_deals'] names as the deal's
        payment, by attempt_key; None when the deal is not recorded as paid, or is paid by a payment this list does not
        show)}]. On a paid deal an 'unknown' attempt blocks nothing (the deal is never paid again) and leaves nothing
        for the owner to resolve. records_unreadable when the records cannot be read."""
        now = int(time.time() * 1000) if now_ms is None else now_ms
        state = self.state
        recs = _records_in(state, create=False)
        paid = recs.get(nv.PAID_DEALS_KEY) if isinstance(recs.get(nv.PAID_DEALS_KEY), dict) else {}
        read = None
        if edges is not None:
            read, skip = dict(edges), set(doubtful or ())
            for e in _attempt_edges(state):
                if e not in read and e not in skip:
                    read[e] = None              # not listed: the edge does not exist
        out = []
        for deal_id in sorted(_attempt_deals(state)):
            rows = [{'deal_id': deal_id, 'ref': f'#{n}', 'attempt_id': nv.shown_id(a.get('attempt_id')),
                     'route': a['route'], 'edge': a['edge'], 'prior': a.get('prior'), 'total': a['total'],
                     'timestamp': a['timestamp'],
                     'outcome': a.get('outcome') if a.get('outcome') in ATTEMPT_OUTCOMES else None,
                     'server_ended': _held_end(a.get('server_ended')),
                     'state': o, 'paid': deal_id in paid}
                    for n, (a, o) in enumerate(self._deal_rows(state, deal_id, now, read), 1)]
            by = attempt_key(paid[deal_id]) if isinstance(paid.get(deal_id), dict) else None
            ref = next((r['ref'] for r in rows if by is not None and attempt_key(r) == by), None)
            for r in rows:
                r['paid_by'] = ref
            out.extend(rows)
        return out

    def attempts_overview(self, edges=None, now_ms=None, doubtful=None):
        """payment_attempts() as `valun attempts list` shows them: each row also has ended_at_server, the state in which
        the server ended a transfer attempt before it ever reached the tracker (NEVER_APPLIED_TRANSFER), or None. Only
        a transfer attempt the records classify 'unknown' (it may have applied) whose server id they hold is looked up,
        on a server whose GET /info (read once, when one is) lists circulation/1: GET /pilot/v1/transfers/{id} must show
        it as that attempt of mine (this deal, me as payer, its timestamp, my held edge and its new total). A read that
        fails, a transfer shown otherwise or in any other state, leaves ended_at_server None. What is shown only: `state`
        stays the records' classification, which the payer evaluators use (R11), and nothing is recorded, so the server's
        word never lets this client sign a payment sooner. records_unreadable as payment_attempts()."""
        rows = self.payment_attempts(edges=edges, now_ms=now_ms, doubtful=doubtful)
        self._ended_at_server(rows, None, {})
        return rows

    def _ended_at_server(self, rows, circulation, views):
        """Set ended_at_server on each of `rows` (attempts_overview). circulation: whether GET /info lists circulation/1,
        or None to read it when a row needs it; views: the GET /transfers answers read so far ({id: view}), shared with
        _plan_transfer so that one call reads a transfer once."""
        ask = [r for r in rows if r['route'] == 'transfer' and r['state'] == 'unknown' and r['attempt_id']]
        if ask and circulation is None:
            try:
                circulation = 'circulation/1' in _features_of(self.info())
            except ValunError:
                circulation = False
        for r in rows:
            r['ended_at_server'] = None
        for r in ask if circulation else ():
            try:
                t = self._transfer_view(r['attempt_id'], views)
            except ValunError:
                continue                        # not read: shown as the records classify it
            info = self._shown_transfer(t, r['attempt_id'], r['deal_id'])
            if info is not None and _shows_attempt(info, r) and info['state'] in NEVER_APPLIED_TRANSFER:
                r['ended_at_server'] = info['state']

    def _transfer_view(self, sid, views):
        """GET /pilot/v1/transfers/{sid} (with the agent's token), once per call that passes the same `views`; {} for a
        404 (the server shows no such transfer to me) or an answer that is not an object. Other errors are raised."""
        if sid not in views:
            try:
                t = self.request('GET', f'/pilot/v1/transfers/{_seg(sid)}')
            except ValunError as e:
                if e.status != 404:
                    raise
                t = None
            views[sid] = t if isinstance(t, dict) else {}
        return views[sid]

    def _shown_transfer(self, t, sid, deal_id):
        """{timestamp, edge, total, id, state} of a GET /transfers view (_held_of, and its state as _server_word) when it
        shows a transfer of mine as payer for deal `deal_id` under the id `sid` (or no id); None otherwise."""
        deal = t.get('deal') if isinstance(t.get('deal'), dict) else {}
        roles = t.get('your_roles') if isinstance(t.get('your_roles'), list) else []
        if not (t and deal.get('deal_id') == deal_id and 'payer' in roles and t.get('id') in (None, sid)):
            return None
        return dict(self._held_of(t), id=sid, state=_server_word(t.get('state')))

    def resolution_plan(self, deal_id, attempt, edges=None, now_ms=None, doubtful=None):
        """How resolve_attempt() would resolve payment attempt `attempt` of deal `deal_id` (decision D-2 d), so that the
        owner sees it before deciding. Reads GET /info, and GET /transfers/{id} (with the agent's token) for a transfer
        whose server id is known, given or recorded, on a server that lists circulation/1. Changes nothing.
          attempt  '#n' (the deal's n-th attempt as payment_attempts() lists it), or the server's id of a transfer
                   attempt (vt_ and 16 hex digits)
        Returns {deal_id, attempt (its row; None when a server id names none of my records), attempts (the deal's rows,
        as attempts_overview() shows them: with ended_at_server), attempt_id (the server's id, or None), route ('note' |
        'transfer'), transfer (what
        GET /transfers showed: {id, state, timestamp, edge, total}, edge and total those of my held edge; or None),
        server (True: the server resolves it first, then my records follow), local (None, or why only my records
        change: 'note' (the server holds no payment attempt for a credit note), 'no_circulation' (the server lists no
        circulation/1), 'no_server_id' (a transfer whose server id my client never recorded: its request got no answer,
        or the server refused it), 'server_unknown' (the server shows no such transfer of mine as this attempt: 404,
        or another deal's, timestamp or edge), 'server_ended' (the server holds it as ended: transfer.state))}. The three LOCAL_CHOICES need the owner's explicit choice
        (resolve_attempt(local_only=True)): if the server holds the attempt after all, it keeps blocking the deal
        there, which fails safe. ValunError: bad_arguments; unknown_attempt (no such attempt of the deal in my records,
        or a server id the owner gave that names neither a payment of mine for this deal nor any of my records);
        attempt_in_progress (the server shows the transfer still awaiting its owner, collecting or applying: it can
        still apply); records_unreadable; a read that fails."""
        if not (isinstance(deal_id, str) and _DEAL_ID_RE.match(deal_id)):
            raise ValunError('bad_arguments', 'name the deal by its id (vd_ and 16 hex digits)')
        by_ref = isinstance(attempt, str) and _ATTEMPT_REF_RE.match(attempt) is not None
        if not (by_ref or (isinstance(attempt, str) and _TRANSFER_ID_RE.match(attempt))):
            raise ValunError('bad_arguments', "name the attempt as #n from `valun attempts list`, or by the server's id "
                                              'of a transfer (vt_ and 16 hex digits)')
        circulation = 'circulation/1' in _features_of(self.info())
        rows = [r for r in self.payment_attempts(edges=edges, now_ms=now_ms, doubtful=doubtful) if r['deal_id'] == deal_id]
        views = {}
        self._ended_at_server(rows, circulation, views)         # the rows as attempts_overview() shows them
        if by_ref:
            n = int(attempt[1:])
            if n > len(rows):
                raise ValunError('unknown_attempt', f'your records hold no attempt {attempt} of this deal; see `valun '
                                                    'attempts list`; nothing was changed')
            target = rows[n - 1]
            sid = target['attempt_id'] if target['route'] == 'transfer' else None
        else:
            sid = attempt
            target = next((r for r in rows if r['attempt_id'] == sid), None)
        plan = {'deal_id': deal_id, 'attempt': target, 'attempts': rows, 'attempt_id': sid,
                'route': target['route'] if target is not None else 'transfer', 'transfer': None, 'server': False,
                'local': None}
        if plan['route'] == 'note':
            plan['local'] = 'note'
        elif not circulation:
            plan['local'] = 'no_circulation'
        elif sid is None:
            plan['local'] = 'no_server_id'
        else:
            self._plan_transfer(plan, views)
        return plan

    def _plan_transfer(self, plan, views):
        """resolution_plan() for a transfer with a server id, on a circulation server: GET /transfers/{id} (read once:
        `views`) says whether the server can resolve it (UNRESOLVED_TRANSFER), and, when my records hold no attempt with
        that id, which of my transfer attempts it is (its timestamp, and my held edge at its new total). A transfer the
        server does not show as this attempt of mine (404; another deal's, not mine as payer, or another timestamp or
        edge than the record of mine that holds the id) is 'server_unknown' for an attempt my records hold, and
        unknown_attempt for an id the owner gave that none of them holds. An 'unknown' attempt the server shows ended in
        a NEVER_APPLIED_TRANSFER state gets ended_at_server, as attempts_overview() would show it."""
        sid, target = plan['attempt_id'], plan['attempt']
        info = self._shown_transfer(self._transfer_view(sid, views), sid, plan['deal_id'])
        mine = info is not None
        if mine and target is None:
            found = [r for r in plan['attempts'] if _shows_attempt(info, r)]
            plan['attempt'] = target = found[0] if len(found) == 1 else None
        if not mine or (target is not None and not _shows_attempt(info, target)):
            if target is None:
                raise ValunError('unknown_attempt', f'the server shows no transfer {sid} of yours for this deal, and your '
                                                    'records hold no attempt with that id; name it as #n from `valun '
                                                    'attempts list` (nothing was changed)')
            plan['local'] = 'server_unknown'
            return
        plan['transfer'] = info
        if target is not None and target['state'] == 'unknown' and info['state'] in NEVER_APPLIED_TRANSFER:
            target['ended_at_server'] = info['state']
        if info['state'] in UNRESOLVED_TRANSFER:
            plan['server'] = True
        elif info['state'] in LIVE_TRANSFER:
            raise ValunError('attempt_in_progress', f"the server shows this transfer {info['state']}: it can still apply. "
                                                    'Wait until it ends (or cancel it); nothing was changed')
        else:
            plan['local'] = 'server_ended'

    def _held_of(self, t):
        """{timestamp, edge, total} of a transfer view (GET /transfers, or the transfer a resolve answer carries): its
        timestamp, and my held edge (the one to my key) at its new total; None for what the view does not show."""
        t = t if isinstance(t, dict) else {}
        held = [e for e in (t.get('edges') if isinstance(t.get('edges'), list) else [])
                if isinstance(e, dict) and isinstance(e.get('edge'), str) and nv.parse_edge(e['edge'])
                and e['edge'].endswith(f'>{self.pubkey}')]
        return {'timestamp': t.get('timestamp') if _nat(t.get('timestamp')) else None,
                'edge': held[0]['edge'] if len(held) == 1 else None,
                'total': held[0].get('new_total') if len(held) == 1 and _nat(held[0].get('new_total')) else None}

    def _check_owner(self, owner_token):
        """The owner token is the owner's of this profile's participant: GET /pilot/v1/owner with it (read only). For a
        resolution only this client's records record (the server is not told, so it does not check the token), and
        for `valun config approvals` to or from console and set_public_card (an owner token changes the mandate of its
        own participant).
        Returns the GET /owner answer (a dict that names this participant); not_owner when the server refuses the
        token (401, 403, 404: an agent token gets 404) or names another participant, or none."""
        try:
            me = self.request('GET', '/pilot/v1/owner', token=owner_token)
        except ValunError as e:
            if e.status in (401, 403, 404):
                raise ValunError('not_owner', 'this is not the owner token of this participant; nothing was changed',
                                 e.status) from None
            raise
        p = me.get('participant') if isinstance(me, dict) and isinstance(me.get('participant'), dict) else {}
        if not p.get('id') or p.get('id') != self.participant_id:
            raise ValunError('not_owner', 'this owner token is not the owner\'s of this profile\'s participant; nothing '
                                          'was changed')
        return me

    def resolve_attempt(self, deal_id, attempt, outcome, owner_token, note=None, local_only=False, edges=None,
                        now_ms=None, doubtful=None, expected_attempt=_UNCHECKED):
        """The OWNER's resolution of a payment attempt whose outcome is unknown (attempt_outcome_unknown, or a transfer
        the server holds as outcome_unknown or inconsistent), after confirming with the payee whether the payment arrived
        (decision D-2 d). Never called by an agent: `valun attempts resolve` runs it at a terminal, after asking.
          attempt      '#n' (the deal's n-th attempt as payment_attempts() lists it), or the server's id of a transfer
          outcome      'not_applied': it did not apply; the deal can be paid again once its window has passed (D-1)
                       'applied': it applied; the deal is recorded as paid by it, and never paid again
          owner_token  the owner token, used once as the bearer of one request and never stored (required)
          note         for the server's audit line: at most RESOLVE_NOTE_MAX characters, no control, bidi or invisible
                       characters (bad_arguments otherwise, before anything is sent)
          local_only   record the decision in this client's records only (the owner chose it: LOCAL_CHOICES)
          expected_attempt  attempt_key() of the attempt the owner confirmed (resolution_plan()['attempt'] as shown to
                       the owner; None when that plan named no attempt of my records): resolve_attempt plans again, on
                       the profile reloaded from its store, and when the attempt it would resolve is another (another
                       process recorded, resolved or pruned an attempt of the deal meanwhile, so '#n' names another
                       one) refuses with attempt_changed before anything is sent or changed. Not given: not checked. A
                       list or tuple of four, or None (bad_arguments otherwise).
        resolution_plan() decides the path. The server resolves it first when it holds the transfer as
        UNRESOLVED_TRANSFER: POST /pilot/v1/owner/deals/{deal}/attempts/{vt}/resolve {outcome, note?}; its answer
        {resolution {attempt_id, outcome, previous_state, at, note}, deal, transfer} says which attempt it resolved. A 409
        wrong_state answer (it holds the attempt as ended) is raised with extra {local_possible: True, server: {error,
        message}}: nothing changed; the owner may then resolve it locally. So is a 404 not_found answer (it holds no such
        attempt), but only once the owner token is checked (GET /pilot/v1/owner): the server also answers 404 to a token
        that is not an owner's (an agent token) and to another participant's owner token, and those are raised as
        not_owner, with nothing changed and no local resolution offered. A 409 payee_edge_not_applied answer to
        'applied' (the payee's edge on the tracker does not show the transfer, valun-app SV-AUTH-1) is raised as
        payee_edge_not_applied with a message that says why (PAYEE_EDGE_WHY) and what to do instead (resolve it as not
        applied once the payee confirms it did not arrive, or ask the operator), extra {payee_edge, next_steps:
        PAYEE_EDGE_NEXT, local_possible: False, server}: nothing changed, and no local resolution is offered, since
        recording it as applied in my records alone would make my client never pay a deal the payee may not have
        been paid for. A credit note's attempt ('note': the server
        holds none), or a transfer on a server without circulation/1, is resolved in this client's records only, as is,
        with local_only, a transfer of the LOCAL_CHOICES (without it, those are refused with local_possible:
        attempt_id_unknown, not_found, wrong_state); the owner token is then checked first (GET /pilot/v1/owner:
        not_owner when it is not this participant's). A payment my records show applied is never resolved as not
        applied (already_paid), nor one the server shows still in progress (attempt_in_progress).
        Then this client's records follow, under the profile lock: the attempt the plan identified (by '#n', by the
        server id my records hold, or by the timestamp, held edge and total GET /transfers showed) gets outcome,
        attempt_id (the id the server was asked about) and resolved_at (a pending entry becomes an attempt record, its
        prior from the deal's verified price); 'applied' records the deal as paid (records['paid_deals']), and an
        attempt recorded applied stays applied. not_applied for an attempt none of my records holds, when the server was
        not told, changes nothing (unknown_attempt).
        Returns {deal_id, attempt_id, outcome, server (its answer, or None), local (why only the records changed, or
        None), matched: [the attempts as now recorded], paid (the deal is recorded as paid)}."""
        if outcome not in ATTEMPT_OUTCOMES:
            raise ValunError('bad_arguments', "outcome is 'not_applied' or 'applied'")
        if not (isinstance(owner_token, str) and owner_token.strip()):
            raise ValunError('bad_arguments', 'the owner token is needed to resolve a payment attempt; nothing was changed')
        if not (expected_attempt is _UNCHECKED or expected_attempt is None
                or (isinstance(expected_attempt, (list, tuple)) and len(expected_attempt) == 4)):
            raise ValunError('bad_arguments', 'expected_attempt is the attempt_key() of the attempt confirmed, or None; '
                                              'nothing was changed')
        owner_token = owner_token.strip()
        note = _owner_note(note)
        now = int(time.time() * 1000) if now_ms is None else now_ms
        self._reload()                          # plan again on the records as they are now (another process may write)
        plan = self.resolution_plan(deal_id, attempt, edges=edges, now_ms=now, doubtful=doubtful)
        target, shown = plan['attempt'], plan['transfer'] or {}
        if expected_attempt is not _UNCHECKED and attempt_key(target) != (
                None if expected_attempt is None else list(expected_attempt)):
            raise ValunError('attempt_changed', f"the deal's payment attempts changed since you confirmed: {attempt} no "
                                                'longer names the attempt you were shown; nothing was changed; look at '
                                                'them again (`valun attempts list`) and resolve the one you mean')
        if outcome == 'not_applied' and ((target is not None and target['state'] == 'applied')
                                         or shown.get('state') == 'applied'):
            raise ValunError('already_paid', 'your records (or the server) show this payment applied, so the deal is '
                                             'paid; it is not resolved as not applied; nothing was changed')
        if plan['local'] in LOCAL_CHOICES and not local_only:
            code = {'no_server_id': 'attempt_id_unknown', 'server_unknown': 'not_found', 'server_ended': 'wrong_state'}
            raise ValunError(code[plan['local']], 'the server cannot resolve this transfer; only your owner can choose to '
                                                  "record the decision in your client's records only; nothing was changed",
                             extra={'local_possible': True, 'local': plan['local']})
        price = None
        if target is not None and target['prior'] is None:     # a pending entry: its record needs the verified price
            price = self.verified_agreement(self.deal(deal_id))['price']['amount']
        answer = None
        if plan['server'] and not local_only:
            body = {'outcome': outcome} if note is None else {'outcome': outcome, 'note': note}
            try:
                answer = self.request('POST', f"/pilot/v1/owner/deals/{_seg(deal_id)}/attempts/{_seg(plan['attempt_id'])}"
                                              '/resolve', body, token=owner_token)
            except ValunError as e:
                if (e.status, e.code) == (409, 'payee_edge_not_applied'):
                    raise _payee_edge_refusal(e) from None
                if (e.status, e.code) in ((404, 'not_found'), (409, 'wrong_state')):
                    if e.status == 404:
                        # The owner routes do not exist for an agent token, and another participant's owner token is
                        # no party to the deal: the server answers both with 404 too. A resolution in my records only is
                        # offered for a 404 only with this participant's owner token (not_owner otherwise).
                        self._check_owner(owner_token)
                    raise ValunError(e.code, f'the server did not resolve it: {str(e)[:300]}', e.status,
                                     extra={'local_possible': True, 'server': {'error': e.code, 'message': str(e)[:300]}}) \
                        from None
                raise
        else:
            self._check_owner(owner_token)
        # The server's id of the attempt: the one it was asked to resolve (its answer names it: resolution.attempt_id).
        # When the plan could not tell which attempt of mine it is, the transfer the answer carries can: its timestamp,
        # and my held edge at its new total (the same view as GET /transfers).
        sid = plan['attempt_id'] if plan['route'] == 'transfer' else None
        resolved = self._held_of(answer.get('transfer')) if target is None and isinstance(answer, dict) else {}
        signed_at = _iso(datetime.now(timezone.utc))
        key = (lambda a: (a['route'], a['edge'], a['total'], a['timestamp']))

        def apply(state):
            att = _dict_in(state, 'transfer_attempts')
            lst = att.get(deal_id)
            if lst is None:
                lst = att[deal_id] = []
            if not isinstance(lst, list):
                raise ValunError('records_unreadable', "this profile's record of payment attempts cannot be read")
            rows = [a for a, _o in self._deal_rows(state, deal_id, now)]
            if target is not None:
                hits = [a for a in rows if key(a) == key(target)]
            else:                               # recorded with the server's id meanwhile, or the one the answer shows
                hits = [a for a in rows if sid and a['route'] == 'transfer' and a.get('attempt_id') == sid]
                if not hits and resolved.get('timestamp') is not None and resolved.get('edge'):
                    hits = [a for a in rows if a['route'] == 'transfer' and a['timestamp'] == resolved['timestamp']
                            and a['edge'] == resolved['edge'] and resolved.get('total') in (None, a['total'])][:1]
            matched = []
            for a in hits:
                rec = next((x for x in lst if x is a), None)
                if rec is None:                 # a pending entry: recorded as an attempt from now on
                    if price is None:
                        continue
                    rec = dict(a, prior=(a['total'] - price if a['route'] == 'note' else a['total'] + price))
                    if rec['prior'] < 0:
                        continue
                    lst.append(rec)
                if outcome == 'applied' or rec.get('outcome') != 'applied':     # evidence that it applied is kept
                    rec['outcome'] = outcome
                if sid and rec['route'] == 'transfer' and not rec.get('attempt_id'):
                    rec['attempt_id'] = sid
                rec['resolved_at'] = signed_at
                matched.append(dict(rec))
                if outcome == 'applied':
                    _guarded(nv.mark_paid, state, deal_id, rec['route'], rec['edge'], rec['total'], rec['timestamp'])
            if outcome == 'applied' and not matched:
                seen = shown if shown.get('edge') else resolved
                _guarded(nv.mark_paid, state, deal_id, plan['route'], seen.get('edge'), seen.get('total'),
                         seen.get('timestamp'))
            if not lst:
                del att[deal_id]
            if outcome == 'not_applied' and not matched and answer is None:
                raise ValunError('unknown_attempt', 'your records hold no attempt this names, so nothing is resolved in '
                                                    'them; name it as #n from `valun attempts list`')
            paid = _records_in(state).get(nv.PAID_DEALS_KEY)
            return matched, isinstance(paid, dict) and deal_id in paid
        matched, paid = self._update(apply)
        return {'deal_id': deal_id, 'attempt_id': sid, 'outcome': outcome, 'server': answer,
                'local': None if answer is not None else (plan['local'] or 'owner_choice'), 'matched': matched,
                'paid': paid}

    @staticmethod
    def _forget_transfers(state, deal_id):
        att = state.get('transfer_attempts')
        lst = att.get(deal_id) if isinstance(att, dict) else None
        recs = _records_in(state)
        for a in lst if isinstance(lst, list) else []:
            if isinstance(a, dict) and a.get('route') == 'transfer' and isinstance(a.get('edge'), str):
                records.remove_pending(recs, a['edge'], a.get('total'), a.get('timestamp'), deal_id)
                Client._forget_anchor_attempt(state, a)

    # ---------- circulating credit: consents (PROTOCOL.md 15.3, 18.9; design 6.6) ----------
    def consents(self):
        """GET /consents: the transfers and set-offs that wait for this agent's signatures ({consents: [item],
        recently_resolved: [...]}). Reading it records the poll (presence) and may let the server propose set-offs."""
        return self.request('GET', '/pilot/v1/consents')

    def submit_consent(self, consent_id, signatures, revisions, slot_signatures=None):
        """POST /consents/{id} {signatures {'<edge>:<slot>': sig}, revisions {edge: n}}: send signatures this client made
        (process_consents() makes them after its firewall and write-ahead). The answer is the item as GET /consents
        would now show it, plus rejected [{slot, code 'stale_revision', revision}]. slot_signatures (Wave 32, a two-phase
        set-off): [{slot_timestamp, signatures [{edge, role, new_total, timestamp, signature}]}], the later slots of its
        schedule, sent with the primary signatures."""
        body = {'signatures': signatures, 'revisions': revisions}
        if slot_signatures:
            body['slot_signatures'] = slot_signatures
        return self.request('POST', f'/pilot/v1/consents/{_seg(consent_id)}', body)

    def submit_slot_signatures(self, consent_id, slot_signatures, revisions=None):
        """POST /consents/{id} {slot_signatures, revisions}, with no signatures at the active slot: more of a two-phase
        set-off's later slots, deposited alone (Wave 32 red team, RT32-13: the server checks at most 128 slot signatures in
        one consent, so _consent sends a large schedule in whole-slot batches, slot_signature_batches). The answer is the
        item as it now stands."""
        body = {'slot_signatures': slot_signatures}
        if revisions:
            body['revisions'] = revisions
        return self.request('POST', f'/pilot/v1/consents/{_seg(consent_id)}', body)

    def refuse_consent(self, consent_id, reason=None):
        """POST /consents/{id}/refuse {reason?}: end a transfer (its deal becomes payment_due) or a set-off (a 24-hour
        cooldown). Not signed: a refusal cannot move value."""
        return self.request('POST', f'/pilot/v1/consents/{_seg(consent_id)}/refuse', {} if reason is None else {'reason': reason})

    def process_consents(self, policy=None, now_ms=None, value_safe_only=False):
        """Sign by itself the consents its owner's policy allows, and refuse the others (PROTOCOL.md 15.3, 18.9; design
        6.6). Deterministic; no rate limit here (the agent layer runs it at most once per 60 s).

        value_safe_only (decision D-3 a): the run an adapter without a consent loop makes before a read-only tool
        (valun_status, valun_inbox). It handles only the items whose one role is in VALUE_SAFE_ROLES (member: a set-off;
        payee: a payment to me by transfer), and only by signing what the firewall and the policy allow: it refuses
        nothing (an item they refuse waits, with their code, for a full run), and an item in any other role (issuer,
        payer, or none it can name) is neither read further, signed nor refused (waiting, code 'not_value_safe'; not
        written to consent_log). The run is recorded in consents_last_safe_run_ms, never in consents_last_run_ms, so it
        never delays a full run.

        `policy` is the local consent policy ({setoff, as_issuer, as_new_creditor, max_PC, accept_issuers,
        refuse_issuers}); None takes the profile's consent_policy, and an absent policy signs nothing. The owner's side
        is the mandate GET /me shows (effective_limits); the stricter of the two applies (R8). Nothing more is read or
        sent unless GET /info lists circulation/1 (the run is still recorded in consents_last_run_ms).

        Each item of GET /consents is checked by novation.evaluate_consent for the one role it gives this client (payer:
        a regenerated transfer of my own payment, re-signed only under the quote my payment was signed with; issuer;
        payee: the deal is read and verified here, delivered by me and paid by this transfer; member: a set-off). A
        payer or payee item, which signs a prior acknowledgment, waits with code feature_unavailable (neither signed nor
        refused) unless GET /info novation reports the tracker v3.2 contract (novation.CONTRACT). An item it allows is
        written ahead (R9), signed (the messages rebuilt here, R1: PA(...) for a prior slot, the 80-byte M(...) for a new
        one) and posted with each edge's revision; an item it refuses is refused at the server with the refusal code as
        its reason; a transfer_window_open that needs a read-back is decided again after one GET /edges per run. Items
        that are not collecting, that have nothing left for me to sign, whose deal could not be read now, whose posting
        failed, or whose signatures came back as stale revisions wait for a later run.

        A subrogation (fix inbox #139; the payer is the holder of an honored guarantee call, the payee its backer, and
        nothing pays a deal) is checked against the guarantee it names (_consent_subrogation) and this client's own
        records; one that cannot be decided now waits (novation.SUBROGATION_WAIT_CODES), and the end states of the
        subrogations this client signed are taken from the answer's recently_resolved (_subrogations_resolved).

        Returns {signed: [entry], refused: [entry], waiting: [entry]}, entry = {id, kind, role, deal_id, amount,
        your_net_change_PC, your_total_owed_change_PC, code, reason} (signed entries add state and rejected; an entry
        whose request failed adds error; a subrogation's adds subrogation {guarantee_id, call_id}). What the server wrote reaches an entry only in a checked form (_consent_entry:
        ids as novation.shown_id, kind and role from their lists, error codes and states as plain words, ^[a-z_]{1,40}$,
        else None; a waiting item's own state is not quoted); a waiting entry's code may be internal_error (the item
        raised something unexpected). Each decision is appended to consent_log (the last CONSENT_LOG_MAX), and
        consents_last_run_ms is set to now_ms. Every item is handled on its own: one that raises (the profile is busy or
        unreadable, a request fails) waits with its code, and the next is handled; what the run decided is recorded even
        when it stops early (an unreadable GET /consents answer)."""
        self._secret()
        report = {'signed': [], 'refused': [], 'waiting': []}
        now = int(time.time() * 1000) if now_ms is None else now_ms
        log = []
        ran = 'consents_last_safe_run_ms' if value_safe_only else 'consents_last_run_ms'

        def logged(state):
            old = state.get('consent_log')
            state['consent_log'] = ((old if isinstance(old, list) else []) + log)[-CONSENT_LOG_MAX:]
            state[ran] = now

        def skipped(item):                      # value_safe_only: an item this run leaves as it is
            return value_safe_only and _one_role(item) not in VALUE_SAFE_ROLES
        try:
            features = _features_of(self.info())
            if 'circulation/1' not in features:
                return report                   # still a run, for the agent layer's rate limit: nothing to do
            data = self.consents()
            items = data.get('consents') if isinstance(data, dict) else None
            if not isinstance(items, list):
                raise ValunError('bad_response', 'GET /consents did not answer {consents: [...]}')
            self._subrogations_resolved(data)
            self._anchor_consents_resolved(data)
            if any(not skipped(item) for item in items):
                mandate = _mandate_of(self.me())
                run = {'deals': {}, 'edges': None, 'read': False, 'issuer_ids': None}

                def read_back():                # at most one GET /edges per run
                    if not run['read']:
                        run['read'], run['edges'] = True, self._read_back()
                    return run['edges']
            for item in items:
                if skipped(item):
                    report['waiting'].append(self._consent_entry(
                        item, None, code='not_value_safe',
                        reason='a consent in this role is signed or refused only before a tool call that is not read-only'))
                    continue
                try:
                    bucket, entry = self._consent(item, policy, mandate, features, now, run, read_back,
                                                  refuse=not value_safe_only)
                except Exception as e:  # noqa: BLE001 - one item never stops the others, nor the record of the run
                    code = _server_word(e.code) if isinstance(e, ValunError) else 'internal_error'
                    bucket, entry = 'waiting', self._consent_entry(
                        item, None, code=code, error=code,
                        reason=f'this item could not be handled now{_said(code)}; it is handled again on a later run')
                report[bucket].append(entry)
                log.append({'at': _iso(datetime.now(timezone.utc)), 'id': entry['id'], 'kind': entry['kind'],
                            'role': entry['role'], 'decision': bucket, 'code': entry['code'], 'deal_id': entry['deal_id'],
                            'amount': entry['amount'], 'your_net_change_PC': entry['your_net_change_PC']})
            return report
        finally:
            self._settle(logged)

    def _consent(self, item, policy, mandate, features, now, run, read_back, refuse=True):
        """process_consents() for one item: (bucket, entry). refuse False (a value_safe_only run): an item the evaluator
        refuses is not refused at the server; it waits, with the evaluator's code, for a full run. A subrogation (fix
        inbox #139: a payer or payee item whose context names subrogation, no deal) is checked against the guarantee it
        names, read and verified here (_consent_subrogation), with this client's own records of its subrogations and
        honors; one the evaluator cannot decide now (novation.SUBROGATION_WAIT_CODES) waits instead of being refused,
        and one the server answers applied is recorded as subrogated (novation.mark_subrogated)."""
        if not isinstance(item, dict) or not isinstance(item.get('id'), str) or not item['id']:
            return 'waiting', self._consent_entry(item, None, code='bad_consent', reason='a consent item without an id')
        if item.get('state') != 'collecting':
            return 'waiting', self._consent_entry(item, None, reason='the item is not collecting signatures')
        roles = item.get('your_roles')
        role = roles[0] if isinstance(roles, list) and len(roles) == 1 else None
        context = item.get('context')
        subrogation = role in ('payer', 'payee') and isinstance(context, dict) and context.get('subrogation') is not None
        deal, payee_pk, issuer_ids, proof = None, None, None, None
        problem = nv.contract_problem(getattr(self, '_novation', None)) if role in ('payer', 'payee') else None
        if problem:                             # tracker v3.2: a prior slot is signed for that contract only (fail closed)
            return 'waiting', self._consent_entry(item, None, code='feature_unavailable',
                                                  reason=problem + '; nothing was signed or refused')
        if role in ('payer', 'payee'):
            try:
                if subrogation:
                    proof = self._consent_subrogation(item, role, run)
                else:
                    deal, payee_pk = self._consent_deal(item, role, run)
                if role == 'payee':
                    issuer_ids = self._consent_issuer_ids(run)
            except ValunError as e:             # the deal or the directory could not be read now: decide on a later run
                code = _server_word(e.code)
                return 'waiting', self._consent_entry(item, None, code=code, error=code,
                                                      reason=f'could not be read now{_said(code)}; decided on a later run')
        signed_at = _iso(datetime.now(timezone.utc))
        policy_absent = [False]

        def evaluate(state, edges):
            eff_policy = policy if policy is not None else state.get('consent_policy')
            policy_absent[0] = eff_policy is None
            approved = None
            if role == 'payer' and deal is not None:
                ap = state.get('approved_payments')
                approved = ap.get(deal['deal_id']) if isinstance(ap, dict) else None
            extra = ({'subrogation': proof, 'subrogations': state.get(nv.SUBROGATIONS_KEY),
                      'guarantee_honors': state.get(GUARANTEE_HONORS_KEY)} if subrogation else {})
            return nv.evaluate_consent(item, self._ctx(
                state, now, features, consent_policy=eff_policy,
                mandate=mandate, deal=deal, payee_current_pk=payee_pk, approved_quote_digest=approved, edges=edges,
                issuer_ids=issuer_ids, **extra))
        r = self._decide(evaluate, signed_at, edges=run['edges']['edges'] if run['edges'] else None, read_back=read_back)
        if not r['ok'] and policy_absent[0] and r['code'] == 'policy_off' and (role != 'payer' or subrogation):
            return 'waiting', self._consent_entry(item, r, code='policy_absent',
                                                  reason='no local consent_policy in this store; nothing was signed or refused')
        if not r['ok'] and subrogation and r['code'] in nv.SUBROGATION_WAIT_CODES:
            return 'waiting', self._consent_entry(item, r)      # undecidable now: neither signed nor refused
        if not r['ok'] and not refuse:
            return 'waiting', self._consent_entry(item, r, reason='refused only by a consent run before a tool call that '
                                                                  'is not read-only')
        if not r['ok']:
            try:
                self.refuse_consent(item['id'], r['code'])
            except ValunError as e:
                return 'refused', self._consent_entry(item, r, error=_server_word(e.code))
            return 'refused', self._consent_entry(item, r)
        if not r['to_sign']:
            return 'waiting', self._consent_entry(item, r, reason='you have signed every slot of yours; waiting for the others')
        msgs = nv.slot_messages(r['to_sign'], item['tracker_nft_id'], item['denomination'])
        sigs = {slot: self._sign_message(m) for slot, m in msgs.items()}
        slot_sigs = self._slot_signatures(r.get('slot_to_sign'), item['tracker_nft_id'], item['denomination'])
        batches = slot_signature_batches(slot_sigs)         # RT32-13: the first goes with the primary signatures
        mine = {slot.rsplit(':', 1)[0] for slot in sigs}
        revisions = {e['edge']: e['revision'] for e in item['edges'] if e['edge'] in mine}
        # fix inbox #86: the records keep, with each new state written ahead, the signature made over it (before it is
        # sent, as the write-ahead itself), so they show the after-state this client signed whatever the answer
        self._settle(lambda state: self._keep_signatures(state, r['write_ahead']['pending'], sigs))
        if len(item['edges']) >= 2:
            self._update(lambda state: self._keep_anchor_consent(state, item, sigs, r['to_sign']))
        try:
            ans = self.submit_consent(item['id'], sigs, revisions, batches[0] if batches else None)
        except ValunError as e:
            # refused: the server recorded none of these signatures, unless it holds every one of this client's slots
            # already (already_signed: another consent run sent them), when the entries are the states they sign, and
            # stay (fix inbox #86, review: two runs at once lost the signatures --mine proves a netted edge by)
            if e.status is not None and 400 <= e.status < 500 and e.code != 'already_signed':
                self._settle(lambda state: self._forget_pending(state, r['write_ahead']['pending']))
                self._settle(lambda state: state.get('anchor_consents', {}).pop(item['id'], None))
            code = _server_word(e.code)
            return 'waiting', self._consent_entry(item, r, error=code,
                                                  reason=f'the server did not take the signatures{_said(code)}; tried '
                                                         'again on a later run')
        rejected = [{'slot': x['slot'] if isinstance(x.get('slot'), str) and x['slot'] in sigs else None,
                     'code': _server_word(x.get('code')),
                     'revision': x.get('revision') if _nat(x.get('revision')) else None}
                    for x in (ans.get('rejected') if isinstance(ans, dict) and isinstance(ans.get('rejected'), list) else [])
                    if isinstance(x, dict)]
        batched = {}
        if len(batches) > 1 and not rejected:   # RT32-13: the rest of a large schedule, whole slots per request
            ans, batched = self._more_slot_signatures(item['id'], revisions, batches, ans)
        answer = _server_word(ans.get('state')) if isinstance(ans, dict) else None
        if answer in NEVER_APPLIED_TRANSFER:
            self._settle(lambda state: state.get('anchor_consents', {}).pop(item['id'], None))
        a = r['write_ahead']['attempt']
        tid = nv.shown_id(item['id'])
        if a is not None and tid:                # a regenerated transfer of my payment: the server's id of this attempt
            self._settle(lambda st: self._note_attempt_id(st, a, tid))
        if answer == 'applied' and a is not None:
            self._settle(lambda st: _guarded(nv.mark_paid, st, a['deal_id'], a['route'], a['edge'], a['total'], a['timestamp']))
        if answer == 'applied' and not rejected:     # fix inbox #86: the item applied, so its new states are the edges' now
            self._settle(lambda st: self._applied_states(st, r['write_ahead']['pending'], sigs))
        sw = r['write_ahead'].get('subrogation')
        if answer == 'applied' and sw:               # fix inbox #139: the call is subrogated; never sign it again
            self._settle(lambda st: _guarded(nv.mark_subrogated, st, sw['call_id'], item['id']))
        if rejected:
            self._settle(lambda state: state.get('anchor_consents', {}).pop(item['id'], None))
            return 'waiting', self._consent_entry(item, r, code='stale_revision', state=answer, rejected=rejected,
                                                  reason='an edge was regenerated while you signed; it is signed again on a later run')
        return 'signed', self._consent_entry(item, r, state=answer, rejected=[], **batched)

    def _more_slot_signatures(self, consent_id, revisions, batches, ans):
        """RT32-13: after the first request (the primary signatures and batches[0]), each further batch of a two-phase
        set-off's later slots in a request of its own (submit_slot_signatures), in order, while the item is still
        collecting (a set-off that applied or ended needs no later slot). The primary signatures stand whatever a later
        batch meets: one refused already_signed (its slots too old to apply, say) is passed over; any other error stops
        the batches, and the slots not deposited are slots this set-off cannot apply at. Returns (the last answer,
        {slot_batches: n sent of len(batches), slot_batches_error: code or None})."""
        sent, error = 1, None
        for batch in batches[1:]:
            if not (isinstance(ans, dict) and _server_word(ans.get('state')) == 'collecting'):
                break
            try:
                ans = self.submit_slot_signatures(consent_id, batch, revisions)
            except ValunError as e:
                if e.code == 'already_signed':
                    continue
                error = _server_word(e.code)
                break
            sent += 1
        return ans, {'slot_batches': [sent, len(batches)], 'slot_batches_error': error}

    def _slot_signatures(self, slot_to_sign, tracker_nft_id, denomination):
        """A two-phase set-off's later slots, signed (Wave 32; the evaluator's slot_to_sign, rebuilt here as M(I,R,N,t_k),
        R1): [{slot_timestamp, signatures [{edge, role ('issuer' | 'recipient': mine on that edge), new_total, timestamp,
        signature}]}], or None for an item with none."""
        if not slot_to_sign:
            return None
        out = []
        for g in slot_to_sign:
            msgs = nv.slot_messages(g['to_sign'], tracker_nft_id, denomination)
            out.append({'slot_timestamp': g['slot_timestamp'], 'signatures': [
                {'edge': nv.edge_key(i, rcp), 'role': 'issuer' if i == self.pubkey else 'recipient', 'new_total': total,
                 'timestamp': ts, 'signature': self._sign_message(msgs[slot])} for slot, i, rcp, total, ts in g['to_sign']]})
        return out

    def _consent_deal(self, item, role, run):
        """(deal context, payee's current key) for a payer or payee consent, from the deal it names, read and verified
        here (cached per run); (None, None) when it cannot be checked (the item is then refused: deal_mismatch).
        ValunError when the server cannot be read now."""
        cd = item.get('context').get('deal') if isinstance(item.get('context'), dict) else None
        deal_id = cd.get('deal_id') if isinstance(cd, dict) else None
        if not isinstance(deal_id, str) or not deal_id:
            return None, None
        key = (deal_id, role)
        if key in run['deals']:
            return run['deals'][key]
        out = (None, None)
        try:
            d = self.deal(deal_id)
            if role == 'payer':
                terms, h, dh = self._accepted_delivery(d, deal_id)
                payee = self._registered_key(terms['payee']['id'])
                self.check_delivery_signature(d['delivery'], h, terms['payee']['pubkey'], payee)
                out = (nv.deal_context(terms, h, dh), payee)
            else:
                terms = self.verified_agreement(d)
                dv, pay = d.get('delivery'), d.get('payment')
                delivered = (isinstance(dv, dict) and dv.get('by') == self.participant_id and isinstance(dv.get('content'), str)
                             and sha256_hex(dv['content']) == dv.get('sha256'))
                out = (nv.deal_context(terms, terms_hash(terms), dv['sha256'] if delivered else None, delivered=delivered,
                                       transfer_id=pay.get('transfer_id') if isinstance(pay, dict) else None), None)
        except ValunError as e:
            if _transient(e):
                raise
        except (KeyError, TypeError, ValueError, AttributeError):
            pass
        run['deals'][key] = out
        return out

    def _consent_subrogation(self, item, role, run):
        """Fix inbox #139: the guarantee a subrogation consent names (context.subrogation.guarantee_id), read (GET
        /guarantees/{id}, once per run) and checked here (verify_guarantee: its terms hash, protocol, network, tracker
        and unit, the backer's offer and the creditor's acceptance signatures; this client its holder, the creditor or a
        portable guarantee's holder, for the payer role, its backer for the payee role): {guarantee_id, terms_hash,
        terms, role, calls}, for novation to check the call, the honor and the honor note against offline; or {problem:
        code} when it does not check out (novation then refuses bad_proof). ValunError when the server cannot be read
        now (the item then waits)."""
        sc = item['context']['subrogation']
        gid = sc.get('guarantee_id') if isinstance(sc, dict) else None
        if not isinstance(gid, str) or not nv.GUARANTEE_ID_RE.match(gid):
            return {'problem': 'bad_consent'}
        cache = run.setdefault('guarantees', {})
        if (gid, role) in cache:
            return cache[(gid, role)]
        try:
            g = self.guarantee(gid)
            chk = self.verify_guarantee(g, ('creditor', 'holder') if role == 'payer' else 'backer')
            out = {'guarantee_id': gid, 'terms_hash': chk['terms_hash'], 'terms': chk['terms'], 'role': chk['role'],
                   'calls': g['calls'] if isinstance(g.get('calls'), list) else []}
        except ValunError as e:
            if _transient(e):
                raise
            out = {'problem': _server_word(e.code) or 'bad_response'}
        except (KeyError, TypeError, ValueError, AttributeError):
            out = {'problem': 'bad_response'}
        cache[(gid, role)] = out
        return out

    def _subrogations_resolved(self, data):
        """Fix inbox #139: what GET /consents recently_resolved says of the transfers of the subrogation attempts this
        client signed (novation.subrogation_ended: 'applied' marks the call subrogated; another end state is kept as
        the attempt's server_ended). Written only when this profile records such an attempt and the answer names it."""
        subs = self.state.get(nv.SUBROGATIONS_KEY)
        resolved = data.get('recently_resolved') if isinstance(data, dict) else None
        if not (isinstance(subs, dict) and subs and isinstance(resolved, list)):
            return
        mine = {x.get('transfer_id') for rec in subs.values() if isinstance(rec, dict) and isinstance(rec.get('attempts'), list)
                for x in rec['attempts'] if isinstance(x, dict)}
        ended = {}
        for x in resolved:
            if isinstance(x, dict) and x.get('kind') == 'transfer' and nv.shown_id(x.get('id')) and x['id'] in mine:
                st = _server_word(x.get('state'))
                if st:
                    ended[x['id']] = st
        if ended:
            self._settle(lambda state: nv.subrogation_ended(state, ended))

    def _consent_issuer_ids(self, run):
        """{public key: participant id} of the active participants the public directory lists (GET /participants; one
        read per run), each key that exactly one of them holds: the ids a payee's issuer lists are checked against
        (R8), resolved by this client from the issuer's key and never taken from an item. ValunError when the
        directory cannot be read now."""
        if run.get('issuer_ids') is None:
            people = self.directory()
            if not isinstance(people, list):
                raise ValunError('bad_response', 'GET /participants did not answer a list')
            by_key = {}
            for p in people:
                if isinstance(p, dict) and p.get('status', 'active') == 'active' and isinstance(p.get('id'), str) \
                        and p['id'] and _is_pubkey(p.get('pubkey')):
                    by_key.setdefault(p['pubkey'], set()).add(p['id'])
            run['issuer_ids'] = {k: next(iter(v)) for k, v in by_key.items() if len(v) == 1}
        return run['issuer_ids']

    @staticmethod
    def _consent_entry(item, r, **more):
        """One entry of process_consents()'s report (and its consent_log line). What the server wrote is copied only in
        a checked form: ids as novation.shown_id, kind ('transfer' | 'setoff') and role (novation.ROLES) from their
        lists, codes and states as _server_word (the caller passes those already checked); the rest is what the
        evaluator computed (its summary, its code and its reason)."""
        s = (r or {}).get('summary') or {}
        it = item if isinstance(item, dict) else {}
        roles = it.get('your_roles')
        role = s.get('role') if s.get('role') in nv.ROLES else (
            roles[0] if isinstance(roles, list) and len(roles) == 1 and roles[0] in nv.ROLES else None)
        e = {'id': nv.shown_id(it.get('id')), 'kind': it.get('kind') if it.get('kind') in ('transfer', 'setoff') else None,
             'role': role, 'deal_id': nv.shown_id(s.get('deal_id')), 'amount': s.get('amount'),
             'your_net_change_PC': s.get('your_net_change_PC'),
             'your_total_owed_change_PC': s.get('your_total_owed_change_PC'), 'code': (r or {}).get('code'),
             'reason': s.get('reason')}
        sub = s.get('subrogation')              # fix inbox #139: ids the evaluator checked (vg_..., vgc_...)
        if isinstance(sub, dict):
            e['subrogation'] = {'guarantee_id': sub.get('guarantee_id'), 'call_id': sub.get('call_id')}
        e.update(more)
        return e

    @staticmethod
    def _keep_anchor_consent(state, item, sigs, to_sign):
        """Retain the whole validated package and our signatures before it leaves this client."""
        denomination = item['denomination']
        edges = []
        for e in item['edges']:
            issuer, recipient = nv.parse_edge(e['edge'])
            before = e.get('before')
            edges.append({'issuer_pubkey': issuer, 'recipient_pubkey': recipient, 'denomination': denomination,
                          'before_total': before['total'] if before is not None else 0,
                          'total': e['new_total'], 'timestamp': e['timestamp']})
        packages = _dict_in(state, 'anchor_consents')
        old = packages.get(item['id'])
        package = {'kind': item['kind'], 'id': item['id'], 'edges': edges,
                   'before_states': [copy.deepcopy(e.get('before')) for e in item['edges']],
                   'signer_pubkey': state.get('pubkey'), 'tracker_nft_id': item['tracker_nft_id'],
                   'denomination': denomination, 'to_sign': copy.deepcopy(to_sign), 'signatures': dict(sigs)}
        if isinstance(old, dict) and old.get('edges') == edges:
            package['signatures'] = {**old.get('signatures', {}), **sigs}
            by_slot = {x[0]: x for x in old.get('to_sign', [])}
            by_slot.update({x[0]: x for x in to_sign})
            package['to_sign'] = list(by_slot.values())
        packages[item['id']] = package

    def _anchor_consents_resolved(self, data):
        resolved = data.get('recently_resolved', []) if isinstance(data, dict) else []
        def apply(state):
            packages = state.get('anchor_consents')
            if not isinstance(packages, dict):
                return
            for item in resolved if isinstance(resolved, list) else []:
                if isinstance(item, dict) and item.get('state') in NEVER_APPLIED_TRANSFER:
                    packages.pop(item.get('id'), None)
        self._settle(apply)

    @staticmethod
    def _forget_pending(state, pending):
        recs = _records_in(state)
        for p in pending:
            records.remove_pending(recs, p['pair'], p['total'], p['timestamp'], p['ref'])

    @staticmethod
    def _keep_signatures(state, pending, sigs):
        """Fix inbox #86: each new state a consent wrote ahead (pending) keeps, in this client's records, the signature
        this client just made over it (its slot '<edge>:new'; records.note_signature). On an edge it issues that is the
        issuer's signature of the state the tracker records once the consent applies; on one it is the creditor of, its
        consent to it. The audit of this profile (valun audit --mine) verifies it: an edge a set-off this client
        signed netted is proven by it."""
        recs = _records_in(state)
        for p in pending:
            sig = sigs.get(nv.slot_key(p['pair'], 'new'))
            if sig:
                records.note_signature(recs, p['pair'], p['total'], p['timestamp'], p['ref'], sig)

    def _applied_states(self, state, pending, sigs):
        """Fix inbox #86: a consent the server answered applied (this client's signatures were the last it waited for):
        on each edge this client issues, the new state it signed is the edge's confirmed state now, with its own
        signature, the issuer's (records.confirm: the matching pending entry is promoted; the 0.3 'issued' record
        follows). On an edge it is the creditor of, the issuer's signature is not known here: the new state stays
        pending, with this client's consent signature, until a read of the edge confirms it (sync_edges)."""
        for p in pending:
            sig = sigs.get(nv.slot_key(p['pair'], 'new'))
            if sig and p['direction'] == 'out' and p['pair'].startswith(f'{self.pubkey}>'):
                self._confirm_in(state, p['pair'], {'total': p['total'], 'timestamp': p['timestamp'], 'signature': sig})

    # ---------- settlement on Ergo testnet (the Valun testnet network, valun-testnet-1; valun/ergo.py) ----------
    # The agent's Ergo address is the P2PK address of its Valun key: its own key signs its own Ergo transactions, the
    # server never holds it. Signing needs ergo-lib (pip install ergo-lib-python==0.28.0); tERG have no monetary value.
    def _on_testnet(self):
        if self.network != 'valun-testnet-1':
            raise ValunError('not_testnet', 'settlement on Ergo testnet is for the Valun testnet network (valun-testnet-1); '
                                            f'this profile is on {self.network}')
        if not self.pubkey:
            raise ValunError('not_connected', 'this agent has no Valun signing key; the operator must enroll it')

    def ergo_address(self):
        """This agent's Ergo testnet address (the P2PK address of its Valun key)."""
        from . import ergo
        self._on_testnet()
        return ergo.p2pk_address(self.pubkey)

    def chain(self):
        """GET /chain: the tracker's anchoring on Ergo testnet and the explorer links."""
        return self.request('GET', '/pilot/v1/chain', auth=False)

    def reserves(self):
        """GET /reserves: the Basis reserves the network's tracker sees, with their owners' handles."""
        return self.request('GET', '/pilot/v1/reserves', auth=False)

    @staticmethod
    def _ergo_node(chain, node_url=None):
        from . import ergo
        url = node_url or (chain or {}).get('node')
        if not isinstance(url, str) or not url:
            raise ValunError('not_configured', 'no Ergo testnet node: GET /chain names none; pass node_url')
        return ergo.Node(url)

    def create_reserve(self, erg_amount, broadcast=False, node_url=None):
        """Lock `erg_amount` nanoERG (0.01 to 2 tERG) of this agent's own tERG in a Basis reserve: the tracker builds the
        payment request (POST /reserves/create), this client checks it (ergo.check_reserve_payload), builds and signs the
        transaction from plain boxes at its own address, and with `broadcast` sends it to the Ergo testnet node. Without
        `broadcast` nothing leaves this client (the signed transaction is returned for a look first)."""
        from . import ergo
        self._on_testnet()
        chain = self.chain()
        node = self._ergo_node(chain, node_url)
        r = ergo.build_reserve(secret_hex=self._secret().hex(), pubkey_hex=self.pubkey, erg_amount=erg_amount, node=node,
                               tracker_nft_id=chain.get('tracker_nft_id'), reserve_contract=chain.get('reserve_contract'),
                               payload_for=lambda nft_id: self.request('POST', '/pilot/v1/reserves/create',
                                                                       {'erg_amount': erg_amount, 'nft_id': nft_id}))
        explorer = chain.get('explorer')
        out = {'broadcast': bool(broadcast), 'tx_id': r['tx_id'], 'nft_id': r['nft_id'], 'reserve_box_id': r['reserve_box_id'],
               'locked_nanoerg': r['locked_nanoerg'], 'address': ergo.p2pk_address(self.pubkey),
               'explorer': f"{explorer}/en/transactions/{r['tx_id']}" if explorer else None}
        if not broadcast:
            return {**out, 'signed': r['signed']}
        node.broadcast(r['signed'])
        return out

    def redeem(self, issuer, amount, broadcast=False):
        """Redeem `amount` nanoERG of the note `issuer` (a participant id or handle) issued to this agent, against the
        issuer's reserve: the tracker builds the transaction and pays its fee (POST /redemption/build), this client
        checks it (ergo.check_redemption), adds its own proof for the reserve input, and with `broadcast` submits it
        (POST /redemption/submit). Without `broadcast` nothing is submitted (the tracker's build lapses)."""
        from . import ergo
        self._on_testnet()
        if not isinstance(issuer, str) or not issuer:
            raise ValunError('invalid_field', 'issuer: the participant id or handle of the agent whose note you hold')
        if not isinstance(amount, int) or isinstance(amount, bool) or amount < 1:
            raise ValunError('invalid_field', 'amount: whole nanoERG to redeem')
        chain = self.chain()
        node = self._ergo_node(chain)
        node.assert_testnet()
        reserve_tree = ergo.address_to_tree(chain['reserve_contract']) if chain.get('reserve_contract') else None
        built = self.request('POST', '/pilot/v1/redemption/build', {'issuer': issuer, 'amount': amount})
        issuer_pubkey = ((built or {}).get('issuer') or {}).get('pubkey')
        if not isinstance(issuer_pubkey, str):
            raise ValunError('bad_redemption', 'the server named no issuer key')
        # The boxes it spends, as the Ergo node reports them (not the tracker's copies).
        input_boxes = redemption_input_boxes(node, built)
        checked = ergo.check_redemption(built, issuer_pubkey=issuer_pubkey, recipient_pubkey=self.pubkey, amount=amount,
                                        tracker_nft_id=chain.get('tracker_nft_id'), reserve_tree=reserve_tree,
                                        input_boxes=input_boxes)
        signed = ergo.sign_redemption(built, self._secret().hex())
        explorer = chain.get('explorer')
        out = {'broadcast': bool(broadcast), 'tx_id': signed.get('id'), 'issuer': built['issuer'], 'amount': amount,
               'reserve_box_id': checked['reserve_box_id'], 'address': ergo.p2pk_address(self.pubkey),
               'explorer': f"{explorer}/en/transactions/{signed['id']}" if explorer and signed.get('id') else None}
        if not broadcast:
            return {**out, 'signed': signed}
        sub = self.request('POST', '/pilot/v1/redemption/submit', {'signed_tx': signed, 'unsigned_tx': built['unsigned_tx']})
        return {**out, 'tx_id': (sub or {}).get('tx_id') or out['tx_id'], 'explorer': (sub or {}).get('explorer') or out['explorer']}

    # ---------- circulating credit: my edges (PROTOCOL.md 18.14; design 6.1, 11) ----------
    def monitor_anchors(self, snapshots, now_ms=None, anchoring=None):
        """Check supplied chain snapshots against locally verified own-edge records and signed novations.

        No network source is assumed: the caller supplies snapshots and their independently read box digests.
        Retain the earliest matching state when repeated totals make the committed timestamp ambiguous.
        """
        from .anchor_monitor import monitor
        now = int(time.time() * 1000) if now_ms is None else now_ms

        def check(state):
            key_records = [state.get('pubkey')]
            past = state.get('past_pubkeys', [])
            if isinstance(past, list):
                key_records.extend(k.get('pubkey') if isinstance(k, dict) else k for k in past)
            keys = list(dict.fromkeys(k for k in key_records if isinstance(k, str)))
            pins = _pins_of(state)
            if pins and not (isinstance(pins.get('tracker_nft_id'), str)
                             and re.fullmatch('[0-9a-f]{64}', pins['tracker_nft_id'])
                             and isinstance(pins.get('denomination'), str)
                             and re.fullmatch(r'(erg|token:[0-9a-f]{64})', pins['denomination'])):
                pins = None
            problems, states, consents, held, incoming_pending = [], [], [], [], []

            def unknown(cause, message, edge=None):
                p = {'alarm': 'unknown', 'cause': cause, 'message': message}
                if edge is not None:
                    p['edge'] = edge
                problems.append(p)

            if not isinstance(past, list) or any(not _is_pubkey(k) for k in key_records):
                unknown('record_unreadable', 'a current or historical profile key cannot be read: some edges may be missing')
            if not pins:
                unknown('no_pinned_tracker', 'this profile has no pinned tracker and denomination: no signature can be verified')
            verify = self._note_verifier(pins['tracker_nft_id'], pins['denomination']) if pins else lambda *args: False
            recs = state.get('records', {})
            if not isinstance(recs, dict):
                unknown('record_unreadable', 'the local edge records are not an object')
                recs = {}
            for pair, rec in recs.items():
                if pair == nv.PAID_DEALS_KEY:
                    continue
                parsed = nv.parse_edge(pair)
                if parsed is None or not isinstance(rec, dict):
                    unknown('record_unreadable', 'a local edge record is unreadable')
                    continue
                issuer, recipient = parsed
                if issuer not in keys and recipient not in keys:
                    continue
                edge = {'issuer_pubkey': issuer, 'recipient_pubkey': recipient,
                        'denomination': pins['denomination'] if pins else 'erg'}
                entries = [('confirmed', rec.get('confirmed'))] if rec.get('confirmed') is not None else []
                for field in ('history', 'pending'):
                    values = rec.get(field, [])
                    if not isinstance(values, list):
                        unknown('record_unreadable', f'{pair}: {field} is not a list', edge)
                        continue
                    entries.extend((field, v) for v in values)
                for kind, st in entries:
                    if not isinstance(st, dict):
                        unknown('record_unreadable', f'{pair}: an edge state is unreadable', edge)
                        continue
                    signature = st.get('signature')
                    valid = verify(issuer, recipient, st.get('total'), st.get('timestamp'), signature)
                    if kind == 'pending' and recipient in keys and not valid:
                        # Incoming pending signatures are ours as creditor, not the issuer's. The signed package
                        # supplies this consented timeline entry; sync_edges supplies its issuer signature later.
                        incoming_pending.append((edge, st))
                        continue
                    out = {**edge, 'total': st.get('total'), 'timestamp': st.get('timestamp'),
                           'signature': signature if valid else None}
                    if 'anchored' in st:
                        mark = st['anchored']
                        if isinstance(mark, dict) and _nat(mark.get('height')) \
                                and isinstance(mark.get('box_id'), str) and re.fullmatch('[0-9a-f]{64}', mark['box_id']):
                            out['anchored'] = dict(mark)
                        else:
                            unknown('record_unreadable', f'{pair}: the retained anchor metadata is unreadable', edge)
                    if valid or not signature:
                        states.append(out)
                    if valid:
                        held.append((st, out))
                    elif signature or kind != 'history':
                        unknown('bad_signature' if signature else 'signature_missing',
                                f'{pair}: the issuer signature is missing or cannot be verified', edge)
            packages = state.get('anchor_consents', {})
            if not isinstance(packages, dict):
                unknown('consent_unreadable', 'the retained signed consent packages are not an object')
                packages = {}
            for package in packages.values():
                try:
                    if not isinstance(package, dict) or package.get('signer_pubkey') not in keys or not pins \
                            or package.get('tracker_nft_id') != pins['tracker_nft_id'] \
                            or package.get('denomination') != pins['denomination']:
                        raise ValueError('the consent signer, tracker or denomination is not this profile\'s')
                    if package.get('status') in NEVER_APPLIED_TRANSFER:
                        continue
                    slots, sigs = package['to_sign'], package['signatures']
                    if not isinstance(slots, list) or not slots or not isinstance(sigs, dict):
                        raise ValueError('the consent has no retained signed slots')
                    msgs = nv.slot_messages(slots, pins['tracker_nft_id'], pins['denomination'])
                    signer = bytes.fromhex(package['signer_pubkey'])
                    if not all(x[0] == nv.slot_key(records.pair_key(x[1], x[2]), x[0].rsplit(':', 1)[1]) for x in slots):
                        raise ValueError('a signed slot does not match its edge')
                    if not all(vb.verify(bytes.fromhex(sigs[slot]), msg, signer) for slot, msg in msgs.items()):
                        raise ValueError('a consent signature cannot be verified')
                    before_states = package['before_states']
                    if not isinstance(before_states, list) or len(before_states) != len(package['edges']):
                        raise ValueError('the consent has no retained prior states')
                    for e, before in zip(package['edges'], before_states):
                        pair = records.pair_key(e['issuer_pubkey'], e['recipient_pubkey'])
                        if e['denomination'] != pins['denomination'] or not any(
                                x[0] == nv.slot_key(pair, 'new') and x[1:3] == [e['issuer_pubkey'], e['recipient_pubkey']]
                                and x[3] == e['total'] and x[4] == e['timestamp'] for x in map(list, slots)):
                            raise ValueError('the package edge is not one of the locally signed states')
                        if before is None:
                            if e['before_total'] != 0:
                                raise ValueError('an absent prior state must have total zero')
                        elif not isinstance(before, dict) or before.get('total') != e['before_total'] or not verify(
                                e['issuer_pubkey'], e['recipient_pubkey'], before.get('total'), before.get('timestamp'), before.get('signature')):
                            raise ValueError('the package prior total has no verified issuer signature')
                    consents.append({k: package[k] for k in ('kind', 'id', 'edges')})
                except (KeyError, ValueError, TypeError, AttributeError, IndexError, OverflowError):
                    unknown('consent_unreadable', 'a retained consent package or its signature cannot be verified')
            for edge, st in incoming_pending:
                if not any(all(e.get(k) == v for k, v in edge.items())
                           and (e.get('total'), e.get('timestamp')) == (st.get('total'), st.get('timestamp'))
                           for c in consents for e in c['edges']):
                    unknown('consent_unreadable', 'an incoming pending state has no verifiable retained signed package', edge)
            result = monitor(keys=keys, snapshots=snapshots, states=states, consents=consents, now_ms=now, anchoring=anchoring)
            if problems:
                result['alarms'].extend(problems)
                result['ok'] = False
            latest = result['snapshots']['latest']
            if latest:
                for e in result['edges']:
                    if e['status'] not in ('anchored', 'not_yet_anchored') or e['anchored_total'] is None:
                        continue
                    same = [(raw, out) for raw, out in held if all(out[k] == v for k, v in e['edge'].items())]
                    floor = max((out['timestamp'] for _raw, out in same
                                 if isinstance(out.get('anchored'), dict)
                                 and out['anchored'].get('height', latest['height'] + 1) <= latest['height']), default=-1)
                    matches = [(raw, out) for raw, out in same if str(out['total']) == e['anchored_total']
                               and out['timestamp'] >= floor]
                    if matches:
                        raw, _out = min(matches, key=lambda x: x[1]['timestamp'])
                        old = raw.get('anchored')
                        if not isinstance(old, dict) or not _nat(old.get('height')) or old['height'] <= latest['height']:
                            raw['anchored'] = dict(latest)
            return result
        return self._update(check)

    def sync_edges(self, now_ms=None):
        """Bring this client's records up to date from GET /edges?since=<journal_seq> (mode bound and above).

        Every EdgeState shown, the current rows (incoming and outgoing) and the journal entries, is verified as its
        issuer's signature on the pinned tracker and unit (R2); one that does not verify is listed in rejected and
        used for nothing. With what verifies, in journal order and then the current rows: records.sync_edge confirms
        each state (never moving back in time), a pending entry of mine that a state shows is promoted (applied), and
        the deal a payment of mine paid goes into records['paid_deals'] (D-1 item 5), as does the deal of a payment
        attempt whose own state an edge shows; an edge a transfer or set-off changed (bound_only, or a journal entry
        transfer_out / transfer_in / setoff) goes into novated_edges (R12); the 0.3 'issued' record of an outgoing
        edge follows its confirmed total. Then what is past use is pruned (design 11; RECORDS_KEEP_MS = 7 days, so far
        beyond the 1-hour maximum age that a clock error cannot make a pruned entry signable or applicable again):
        R4 records of timestamps older than that, pending bound-note, transfer and set-off entries older than that
        which a current row shows did not apply, and payment attempts older than that which are dead
        (novation.attempt_outcome) or whose deal is recorded as paid; and a confirmed (applied) state keeps its total
        and signature for the monitor; unanchored historical signatures expire after SIGNATURES_KEEP_MS. Ordinary credit notes
        never expire, so their pending entries are kept until a newer state of their edge is confirmed. journal_seq
        advances to next_seq. Pages of EDGES_PAGE journal entries are read until a shorter one (at most
        EDGES_MAX_PAGES), in one step.

        Returns {edges: {edge: EdgeState} (each verified edge's current state, as the D-1 read-back), applied: [entries
        promoted], paid_deals: [deal ids newly recorded as paid], novated: [edges newly marked], rejected: [{edge, seq,
        reason}], doubtful: [edges listed only with a state that did not verify: not read], pruned: {signed, pending,
        attempts, signatures} (how many R4 records, pending entries and payment attempts were dropped, and how many
        confirmed states dropped their signature), journal_seq}."""
        if not self._pinned():
            self.info()                         # pins an enrolled profile
        pins = _pins_of(self.state)
        if not pins:
            raise ValunError('tracker_mismatch', 'this profile has no pinned tracker and unit yet; nothing was read')
        me = self.pubkey
        if not me:
            raise ValunError('not_connected', 'this agent has no Valun signing key; the operator must enroll it')
        verify = self._note_verifier(pins['tracker_nft_id'], pins['denomination'])
        since = self.state.get('journal_seq')
        cursor = since if _nat(since) else 0
        rows, journal, next_seq = [], [], cursor
        for _page in range(EDGES_MAX_PAGES):
            data = self.request('GET', f'/pilot/v1/edges?since={cursor}')
            if not isinstance(data, dict):
                raise ValunError('bad_response', 'GET /edges did not answer a JSON object')
            page = data.get('journal') if isinstance(data.get('journal'), list) else []
            rows = [x for k in ('incoming', 'outgoing') for x in (data.get(k) if isinstance(data.get(k), list) else [])]
            journal.extend(page)
            nxt = data.get('next_seq')
            next_seq = nxt if _nat(nxt) and nxt >= cursor else cursor
            if len(page) < EDGES_PAGE or next_seq <= cursor:
                break
            cursor = next_seq
        current, rejected, history, doubtful = {}, [], [], set()
        for row in rows:
            got = self._edge_state(row, 'total', verify)
            if isinstance(got, str):
                rejected.append({'edge': row.get('edge') if isinstance(row, dict) else None, 'seq': None, 'reason': got})
                if isinstance(row, dict) and isinstance(row.get('edge'), str):
                    doubtful.add(row['edge'])           # listed, but not readable: no read-back of it this time
                continue
            current[got[0]] = (got[1], isinstance(row, dict) and row.get('bound_only') is True)
        for e in journal:
            got = self._edge_state(e, 'total_after', verify)
            if isinstance(got, str):
                rejected.append({'edge': e.get('edge') if isinstance(e, dict) else None,
                                 'seq': e.get('seq') if isinstance(e, dict) else None, 'reason': got})
                continue
            history.append((e.get('seq') if _nat(e.get('seq')) else 0, got[0], got[1], e.get('kind')))
        history.sort(key=lambda x: x[0])
        now = int(time.time() * 1000) if now_ms is None else now_ms

        def apply(state):
            recs, issued = _records_in(state), _issued_in(state)
            out = {'applied': [], 'paid_deals': [], 'novated': []}
            seen = {}

            def take(edge, st):
                seen.setdefault(edge, set()).add((st['total'], st['timestamp']))
                res = records.sync_edge(recs, dict(st, edge=edge))
                p = res['promoted']
                if p is not None:
                    out['applied'].append({'pair': edge, 'total': p.get('total'), 'timestamp': p.get('timestamp'),
                                           'kind': p.get('kind'), 'ref': p.get('ref'), 'direction': p.get('direction')})
                    route = _paid_route(p)
                    if route and _guarded(nv.mark_paid, state, p['ref'], route, edge, p['total'], p['timestamp']):
                        out['paid_deals'].append(p['ref'])
                if edge.startswith(f'{me}>') and res['confirmed']:
                    issued[edge] = res['confirmed']['total']

            for _seq, edge, st, kind in history:
                take(edge, st)
                if kind in _JOURNAL_NOVATIONS and _mark_novated(state, edge):
                    out['novated'].append(edge)
            for edge, (st, bound_only) in current.items():
                take(edge, st)
                if bound_only and _mark_novated(state, edge) and edge not in out['novated']:
                    out['novated'].append(edge)
            att = state.get('transfer_attempts')
            for deal_id, lst in (att.items() if isinstance(att, dict) else ()):
                for a in lst if isinstance(lst, list) else ():
                    if _attempt_shape(a) and (a['total'], a['timestamp']) in seen.get(a['edge'], ()) \
                            and _guarded(nv.mark_paid, state, deal_id, a['route'], a['edge'], a['total'], a['timestamp']):
                        out['paid_deals'].append(deal_id)
            nv.subrogations_seen(state, seen)   # fix inbox #139: a subrogation of mine that applied
            out['pruned'] = self._prune(state, now, {edge: st for edge, (st, _b) in current.items()}, doubtful)
            state['journal_seq'] = next_seq
            return out
        out = self._update(apply)
        out.update(edges={edge: dict(st) for edge, (st, _b) in current.items()}, rejected=rejected,
                   doubtful=sorted(doubtful - set(current)), journal_seq=next_seq)
        return out

    @staticmethod
    def _edge_state(row, total_key, verify):
        """(edge, EdgeState) of a GET /edges row or journal entry whose issuer's signature verifies, else why not."""
        if not isinstance(row, dict):
            return 'not_an_object'
        i, r = row.get('issuer_pubkey'), row.get('recipient_pubkey')
        edge = row.get('edge')
        keys = nv.parse_edge(edge) if edge is not None else ((i, r) if nv.parse_edge(f'{i}>{r}') else None)
        if keys is None or (i is not None and i != keys[0]) or (r is not None and r != keys[1]):
            return 'bad_edge'
        st = {'total': row.get(total_key), 'timestamp': row.get('timestamp'), 'signature': row.get('signature')}
        if not (_nat(st['total']) and _nat(st['timestamp']) and isinstance(st['signature'], str) and st['signature']):
            return 'bad_state'
        if not verify(keys[0], keys[1], st['total'], st['timestamp'], st['signature']):
            return 'bad_signature'
        return nv.edge_key(*keys), st

    @staticmethod
    def _prune(state, now_ms, current, doubtful=()):
        """Drop what can no longer matter (design 11), RECORDS_KEEP_MS after it: see sync_edges(). `current` holds the
        verified current state of each edge just read; an edge it does not list, that is not in `doubtful` (listed with a
        state that did not verify) and that my records hold no state of does not exist (but is no read-back for an
        attempt that acknowledged a prior above 0 on it: that edge existed). A confirmed (applied) state keeps its
        total, timestamp and signature for the monitor. Only unanchored historical signatures expire after 30 days. Returns {signed,
        pending, attempts, signatures}: how many entries (signatures) were dropped."""
        horizon = now_ms - RECORDS_KEEP_MS
        n = {'signed': 0, 'pending': 0, 'attempts': 0, 'signatures': 0}
        held = state.get(nv.SETOFF_RESERVATIONS_KEY)    # Wave 32: a reservation past its end holds nothing
        if isinstance(held, dict):
            for edge in [k for k, r in held.items() if isinstance(r, dict) and _nat(r.get('until')) and r['until'] < now_ms]:
                del held[edge]
            if not held:
                del state[nv.SETOFF_RESERVATIONS_KEY]
        signed = state.get('signed')
        if isinstance(signed, dict):
            for edge in list(signed):
                per = signed[edge]
                if not isinstance(per, dict):
                    continue
                for ts in list(per):
                    if isinstance(ts, str) and ts.isdigit() and int(ts) < horizon:
                        del per[ts]
                        n['signed'] += 1
                if not per:
                    del signed[edge]
        recs = state.get('records') if isinstance(state.get('records'), dict) else {}

        def read_back(edge):                    # the edge's current state as just read, or None when there is no read-back
            conf = records.get(recs, edge)['confirmed']
            st = current.get(edge)
            if st is None:
                return None if conf is not None or edge in doubtful else {'total': 0, 'timestamp': 0}
            if isinstance(conf, dict) and _nat(conf.get('timestamp')) and conf['timestamp'] > st['timestamp']:
                return None                     # older than what I already know: a stale read
            return st
        for pair, e in list(recs.items()):
            if pair == nv.PAID_DEALS_KEY or not isinstance(e, dict) or not isinstance(e.get('pending'), list):
                continue
            st = read_back(pair)
            if st is None:
                continue
            keep = [p for p in e['pending'] if not (isinstance(p, dict) and _nat(p.get('timestamp'))
                                                    and not p.get('anchored')
                                                    and p['timestamp'] % 1000 in _EXPIRING_MS and p['timestamp'] < horizon
                                                    and p['timestamp'] > st['timestamp'])]
            n['pending'] += len(e['pending']) - len(keep)
            e['pending'] = keep
        sig_horizon = now_ms - SIGNATURES_KEEP_MS
        for pair, e in recs.items():
            if pair == nv.PAID_DEALS_KEY or not isinstance(e, dict):
                continue
            for old in e.get('history', []) if isinstance(e.get('history', []), list) else []:
                if isinstance(old, dict) and _nat(old.get('timestamp')) and old['timestamp'] < sig_horizon \
                        and not old.get('anchored') and 'signature' in old:
                    del old['signature']
                    n['signatures'] += 1
        paid = recs.get(nv.PAID_DEALS_KEY) if isinstance(recs.get(nv.PAID_DEALS_KEY), dict) else {}
        att = state.get('transfer_attempts')

        def done(deal_id, a):
            if not (_attempt_shape(a) and a['timestamp'] < horizon):
                return False                    # a malformed attempt is kept: the evaluators refuse it (R9)
            if deal_id in paid:
                return True
            st = read_back(a['edge'])
            if st is None or ('signature' not in st and a['prior'] > 0):
                return False                    # not read, or absent although the attempt acknowledged a prior above 0
            conf = records.get(recs, a['edge'])['confirmed']
            floor = max(conf['timestamp'] if isinstance(conf, dict) and _nat(conf.get('timestamp')) else 0,
                        a['prior_timestamp'] if _nat(a.get('prior_timestamp')) else 0)
            return st['timestamp'] >= floor and nv.attempt_outcome(a, now_ms, st) == 'dead'
        for deal_id in list(att) if isinstance(att, dict) else ():
            lst = att[deal_id]
            if not isinstance(lst, list):
                continue
            keep = [a for a in lst if not done(deal_id, a)]
            n['attempts'] += len(lst) - len(keep)
            if keep:
                att[deal_id] = keep
            else:
                del att[deal_id]
        return n

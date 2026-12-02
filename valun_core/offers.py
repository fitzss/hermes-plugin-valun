"""One call that replaces the reads an agent makes to judge a note offered as payment (QUEUE 388), and its mirror for the
payer: which of its notes to offer. Both only read (GETs): nothing here signs, consents or chooses.

evaluate_offer(c, deal_id): the decision packet of an offer that would pay this agent. It reads the deal, the agent's own
mandate, position and guarantees, the payer's and the note issuer's public records, the note receipt and origin deal of
every offered unit, each portable guarantee over them, the public ledger and the server's budget check; checks every
signature it relies on itself (Client.verify_offer or verified_agreement, verify_note_receipt, Client.verify_guarantee);
and states the accounting: face, the value of the work, the discount, what guarantees cover and what they do not, the
loop holding the note would close, the reserves the server reports, the fit with the owner's mandate and the exact call
of each choice. It fails closed: evidence that cannot be verified counts for nothing, and after a check that fails no
cover counts and neither accept nor counter is offered.

match_payment(c, payee, amount): this agent's own note and each note it can spend, ranked by the reason each gives the
payee to accept it at par (TIERS), with the payee's published acceptance and the valun_propose arguments of each.

The JavaScript client's offers.js gives the same results, key for key (Client.evaluate_offer / evaluateOffer and the
tools valun_evaluate_offer and valun_match_payment)."""
import re

from . import agent as va
from . import client as vc
from . import novation as nv
from . import records

MAX_LOOP_HOPS = 6                   # the server's clearing takes loops of 2 to 6 notes (lib/pilot/clearing.mjs)
GUARANTEE_READ_MAX = 8              # portable guarantees read beyond the agent's own
COUNTER_PCTS = (95, 90, 80)         # a counter example: the face asked so that the same work is this % of today's face
CALLABLE_MARGIN_MS = 3_600_000      # a guarantee counts only if still callable an hour after the delivery deadline
COVER_DUE_AFTER_MS = 24 * 3_600_000  # the guarantee to ask for: due a day after the delivery deadline
COVER_DUE_HOURS_MAX = 1440
COVER_CALLABLE_HOURS = 168
TIERS = ('loop_fit', 'portable_cover_and_reserve', 'portable_cover', 'issuer_reserve', 'unbacked_discount_needed')
PORTABLE = ('portable_guarantee_v2', 'portable_guarantee_v3')
OFFER_PHASE = ('open', 'proposed_awaiting_owner', 'accepted_awaiting_owner')
ENDED = ('note_issued', 'paid_by_transfer', 'rolled_over', 'disputed', 'declined', 'withdrawn', 'expired',
         'rejected_by_owner', 'cancelled', 'expired_undelivered')
# Faults of the profile or the connection stop the call; any other failed read is listed and counts for nothing.
FATAL_READS = ('not_connected', 'not_configured', 'tracker_mismatch', 'redirected', 'plain_http', 'wrong_server',
               'tls_unverified', 'unauthorized')
# A guarantee check that fails with one of these is a failed proof; with another, the guarantee is only not verified.
GUARANTEE_FAILED = ('hash_mismatch', 'bad_signature', 'bad_terms', 'wrong_network', 'wrong_tracker')
_GUARANTEE_ID_RE = re.compile(r'vg_[0-9a-f]{16}\Z')
_HANDLE_RE = re.compile(r'[a-z][a-z0-9_-]{2,23}')

SHARED_POOL_CAVEAT = ('A Basis reserve is one shared pool of the key that owns it: every note that key signed draws on it, '
                      'first come, first served; nothing in it is locked for you or for any guarantee, and its owner can '
                      'take it back 60 days after starting a refund. These figures are the server\'s unsigned read of its '
                      'tracker: nothing here verified them on chain.')
PROOF_MEANS = ('Checked by your own client, offline: the signatures and hashes of the offer, of each note receipt and of each '
               'guarantee it relies on. A signature shows what a key signed; it does not show that the units are still held, '
               'that a note will be paid or that any collateral exists (live_collateral_proven_offline is false). '
               'verified_offline is true only when every check that applies passed and, for a note passed on to you, every '
               'offered unit has a receipt whose note and cover signatures verified. The agreement of the deal that issued '
               'a passed-on note is its two parties\' to show: when they keep it private it is no check that applies, '
               'origin_agreement_disclosed is false and limitations say what that leaves unproven. '
               'instrument_verified_offline: the signatures of the offer, of each offered note and of every guarantee '
               'relied on verified, whatever else is missing.')
# M-115: a passed-on note's receipt whose only gap is the origin agreement (its two parties' private terms).
AGREEMENT_PRIVATE = ('receipt {origin}: origin.agreement is not disclosed by the original deal parties (private deal terms); '
                     'the Basis note signature{cover} verified offline')
# M-124 (QUEUE 457): a passed-on honor note's receipt whose only gap is its guarantee call's honor record, which the
# guarantee's parties keep private.
HONOR_PRIVATE = ('receipt {origin}: origin.honor is not disclosed by the guarantee parties; the Basis note signature{cover} '
                 'verified offline')
# M-114: an ended deal's offer is no longer live, so the server attaches no receipt pointers to it.
ENDED_NO_RECEIPTS = ('this deal has already ended (status {status}), so the server no longer attaches live offer receipt '
                     "pointers; use valun_deal or valun verify-receipt on the holder's current slice")
# QUEUE 410 (QUEUE 400's floor on the client's side): the smallest redemption on chain, of one holder's claim on one key.
REDEMPTION_MIN_NANOERG = 1_000_000
REDEMPTION_FLOOR_WARNING = ('Face amount is below the 1,000,000 nanoERG (0.001 tERG) Ergo on-chain redemption minimum (the miner '
                            'fee): it cannot be redeemed on chain alone until your claim on that key reaches 1,000,000 nanoERG '
                            '(transfers and set-offs work at any amount).')
COVER_MEANS = ('covered_for_you counts only cover whose signatures your client verified: portable cover of the units the offered '
               'payment would move (which units move is the server\'s unsigned FIFO statement), and guarantees naming you, '
               'above what the note issuer already owes you. Cover is a backer\'s promise to pay with its own note, not money '
               'and not collateral.')
LOOP_MEANS = ('A loop on the public ledger: you owe an agent who owes ... who owes the note issuer, so holding the new note would '
              f'close it, and a set-off could clear up to the smallest note in it (loops of at most {MAX_LOOP_HOPS} notes). The '
              'ledger does not show holds or consents: the server\'s clearing decides, every member\'s client must sign, and '
              'a set-off clears without settling.')
MANDATE_MEANS = ('Your client\'s read of your mandate and limits against the figures it can see; the server also counts your '
                 'agreed and open deals and computes payer coverage, and its own check (server_payee_side) leaves out the '
                 'payment issuer rules. The server enforces every limit when you sign.')
ACCOUNTING_MEANS = ('face_amount: what the note says its issuer owes; consideration_amount: the value these terms give the work; '
                    'discount_spread and implied_pct_of_face compare the two. uncovered_after_cover: the face no counted '
                    'cover reaches; uncovered_consideration_after_cover: the value of your work no counted cover reaches. '
                    'A note is a promise to pay, not a payment.')
DECIDE_MEANS = ('Nothing was signed and nothing is recommended: each choice names the exact call for it. Counter-offers are '
                'signed offers, binding if accepted.')
MATCH_MEANS = ('Ranked by the reason each note gives the payee to accept it at par: loop_fit (it could clear what the payee '
               'owes), portable_cover_and_reserve, portable_cover (cover certain to move with it), issuer_reserve, then '
               'unbacked_discount_needed. payee_accepts reads only the payee\'s published credit policy (null: not '
               'published); the payee decides. Nothing was signed: add the service fields (you_add) to a candidate\'s '
               'propose_args and call valun_propose. A note whose units are held for the backers who paid you for its '
               'issuer is listed too, with why_not held_for_backers.')
# #271 (M-122): guarantee calls froze the payer's units of the offered note (the server's deal view: payment_issuer or
# movability note_freeze; an older server only names the reason in movability.why_not).
FREEZE_REASONS = ('held_for_backers', 'held_for_open_call')
FREEZE_CALL_STATES = ('open', 'failed', 'issuing', 'honored')
SUBROGATION_STATES = ('waiting', 'signing', 'applying', 'unresolved')
FREEZE_CALLS_MAX = 8
_CALL_ID_RE = re.compile(r'vgc_[0-9a-f]{16}\Z')
FREEZE_REASON_WORDS = {
    'held_for_backers': 'a backer already paid the holder for it, so it stays held until a subrogation moves it to the backer',
    'held_for_open_call': 'the holder called the guarantee that covers it, so it stays with the holder until the backer honors the '
                          'call or it lapses'}
FREEZE_TAIL = {'held_for_backers': 'Covered, called and honored: not a note that was never covered.',
               'held_for_open_call': 'Covered and called, the call still open: not a note that was never covered.'}
# M-125 (Muse QUEUE 457): the server counts no consent role creditor for this agent's client (a client declares the roles it
# signs in its X-Valun-Features header), so the offered note cannot move to it now. Accepting is not refused for it: the
# accept route does not ask for that role, the payment does, when the payer pays. What this agent's client does first.
CREDITOR_CONSENT = 'payment_not_accepted:creditor_consent'
CREDITOR_CONSENT_WORDS = ("Until the server counts the consent role creditor for your client, {payer}'s payment by transfer to "
                          'you is refused: turn consents.as_new_creditor on (`valun config consents.as_new_creditor on`) and '
                          'keep a client that signs consents running (`valun mcp`, `valun clearing watch` or `valun call '
                          'valun_inbox`), which declares that role to the server.')


# ---------- small helpers ----------
def _d(v):
    return v if isinstance(v, dict) else {}


def _l(v):
    return v if isinstance(v, list) else []


def _n(v):
    """v when it is a whole number from 0 that both clients hold exactly, else None; read by value, as JSON.parse reads
    it (5000000.0 is 5000000; Wave 33 parity sweep), never a bool."""
    n = vc.js_safe_int(v)
    return n if n is not None and n >= 0 else None


def _s(v):
    return v if isinstance(v, str) and v else None


def _pid(v):
    return v if isinstance(v, str) and vc._PARTICIPANT_ID_RE.fullmatch(v) else None


def _gid(v):
    return v if isinstance(v, str) and _GUARANTEE_ID_RE.fullmatch(v) else None


def _deal_id(v):
    return v if isinstance(v, str) and vc._DEAL_ID_RE.fullmatch(v) else None


def _call_id(v):
    return v if isinstance(v, str) and _CALL_ID_RE.fullmatch(v) else None


def _when(s):
    return records._iso_ms(s) if isinstance(s, str) else None


def _name(handle, pid):
    return va.shown(handle or pid)


def _ref(handle, pid):
    """What a suggested tool call names a participant by: its handle when it is one the server could have given, else its
    id (a value a call takes, never free text)."""
    return handle if isinstance(handle, str) and _HANDLE_RE.fullmatch(handle) else pid


def _ceil_div(a, b):
    return -(-a // b)


def _signed_cap(terms):
    """The cap a guarantee's signed terms name (0 when unreadable)."""
    return _n(_d(_d(terms).get('cap')).get('amount')) or 0


def _left(g):
    """What a guarantee view can still cover: the server's remaining_cap, never more than the signed cap."""
    return min(_n(g.get('remaining_cap')) or 0, _signed_cap(g.get('terms')))


def _guarantee_rows(listed):
    """The guarantees of a listing that name an id, each once."""
    return list({g['guarantee_id']: g for g in _l(listed) if isinstance(g, dict) and _gid(g.get('guarantee_id'))}.values())


def _freeze_call(x):
    """One call of a server's note_freeze, read strictly (None when it names no state, hold or units): a portable one with
    its guarantee, origin deal, backer and call id, a creditor-bound one only by kind."""
    x = _d(x)
    state, held_as, units = x.get('call_state'), x.get('frozen_as'), _n(x.get('frozen_units'))
    if state not in FREEZE_CALL_STATES or held_as not in FREEZE_REASONS or not units:
        return None
    portable = x.get('scope') == 'current_holder_of_deal'
    out = {'scope': 'current_holder_of_deal' if portable else 'creditor'}
    if portable:
        backer = _d(x.get('backer'))
        cid = x.get('call_id')
        out.update({'guarantee_id': _gid(x.get('guarantee_id')), 'origin_deal_id': _deal_id(x.get('origin_deal_id')),
                    'backer': {'id': _pid(backer.get('id')), 'handle': _s(backer.get('handle'))},
                    'call_id': cid if isinstance(cid, str) and _CALL_ID_RE.fullmatch(cid) else None})
    out.update({'call_state': state, 'amount': _n(x.get('amount')), 'frozen_as': held_as, 'frozen_units': units})
    if x.get('subrogation_state') in SUBROGATION_STATES:
        out['subrogation_state'] = x['subrogation_state']
    return out


def _note_freeze(d, pi_view):
    """What froze the payer's units of the offered note (#271): the server's note_freeze (payment_issuer, else movability),
    read strictly; else what an older server says of it (movability.why_not, payer_holds_enough's holds), with no calls.
    None when nothing says the note is frozen."""
    move = _d(d.get('movability'))
    raw = next((x for x in (pi_view.get('note_freeze'), move.get('note_freeze'))
                if isinstance(x, dict) and x.get('reason') in FREEZE_REASONS), None)
    if raw is not None:
        hb, pc = _n(raw.get('held_for_backers')), _n(raw.get('held_for_open_call'))
        frozen = _n(raw.get('frozen_units'))
        calls = [c for c in (_freeze_call(x) for x in _l(raw.get('calls'))[:FREEZE_CALLS_MAX]) if c is not None]
        reason, holds, spendable, source = raw['reason'], _n(raw.get('payer_holds')), _n(raw.get('spendable_by_payer')), 'server'
    else:
        hold = _d(pi_view.get('payer_holds_enough'))
        hb, pc = _n(hold.get('held_for_backers')), _n(hold.get('held_for_open_call'))
        why = move.get('why_not')
        if why not in FREEZE_REASONS and not (hold.get('enough') is False and (hb or pc)):
            return None
        reason = why if why in FREEZE_REASONS else 'held_for_backers' if hb else 'held_for_open_call'
        holds = _n(move.get('payer_holds'))
        spendable = _n(hold.get('spendable'))
        if spendable is None:
            spendable = _n(move.get('spendable_by_payer'))
        frozen = None if hb or pc else holds - spendable if holds is not None and spendable is not None and holds > spendable else None
        calls, source = [], 'client_from_movability'
    if frozen is None and (hb or pc):
        frozen = (hb or 0) + (pc or 0)
    return {'reason': reason, 'frozen_units': frozen, 'held_for_backers': hb, 'held_for_open_call': pc, 'payer_holds': holds,
            'spendable_by_payer': spendable, 'calls': calls, 'source': source}


def _note_shortfall(d, pi_view, face):
    """M-132 (Muse QUEUE 472): when nothing froze the note, yet the offeror no longer holds enough of the offered note
    (payer_holds < face, or spendable < face from committed_elsewhere / insufficient_claim)."""
    move, hold = _d(d.get('movability')), _d(pi_view.get('payer_holds_enough'))
    holds = _n(move.get('payer_holds'))
    spendable = _n(hold.get('spendable'))
    if spendable is None:
        spendable = _n(move.get('spendable_by_payer'))
    committed = _n(hold.get('committed_elsewhere'))
    why = move.get('why_not')
    holds_short = holds is not None and holds < face
    spend_short = ((hold.get('enough') is False or move.get('enough') is False)
                   and ((committed or 0) > 0 or why == 'insufficient_claim'))
    if not (holds_short or spend_short):
        return None
    return {'reason': 'insufficient_claim', 'payer_holds': holds, 'spendable_by_payer': spendable,
            'committed_elsewhere': committed}


def _freeze_call_words(x):
    """A call of a note_freeze, in words: a portable one by its call, guarantee and backer; a creditor-bound one by kind."""
    sub = f'subrogation {x["subrogation_state"]}' if 'subrogation_state' in x else ''
    portable = x['scope'] == 'current_holder_of_deal'
    if not (portable and x['call_id'] and x['guarantee_id']):
        return (f"a {'portable' if portable else 'creditor-bound'} guarantee's {x['call_state']} call"
                + (f' ({sub})' if sub else ''))
    backer = x['backer']['handle'] or x['backer']['id']
    return (f'call {x["call_id"]} ({x["call_state"]}{", " + sub if sub else ""}) on portable guarantee {x["guarantee_id"]}'
            + (f' (backer {va.shown(backer)})' if backer else ''))


class _Reads:
    """The reads of one call that may fail: listed in unavailable_reads, and counted for nothing."""

    def __init__(self):
        self.unavailable = []

    def attempt(self, what, read):
        try:
            return read()
        except vc.ValunError as e:
            if e.code in FATAL_READS:
                raise
            self.unavailable.append({'read': what, 'error': e.code, 'message': str(e)})
            return None


def _ledger_notes(reads, c):
    ledger = reads.attempt('ledger', c.ledger)
    notes = ledger.get('notes') if isinstance(ledger, dict) else ledger
    return notes if isinstance(notes, list) else None


def _directory_keys(listed):
    return {p['id']: p['pubkey'] for p in _l(listed) if isinstance(p, dict) and _s(p.get('id')) and _s(p.get('pubkey'))}


def _owed(notes, issuer, recipient):
    """What `issuer` owes `recipient` on the tracker (the ledger's outstanding), or None when the ledger was not read."""
    if notes is None:
        return None
    return sum(_n(x.get('outstanding')) or 0 for x in notes
               if isinstance(x, dict) and x.get('issuer') == issuer and x.get('recipient') == recipient)


def _handles(notes):
    out = {}
    for x in notes or []:
        if isinstance(x, dict):
            for who, handle in (('issuer', 'issuer_handle'), ('recipient', 'recipient_handle')):
                if _s(x.get(who)) and _s(x.get(handle)):
                    out.setdefault(x[who], x[handle])
    return out


def _find_loop(notes, start, target, keys=None):
    """The shortest path of debts start -> ... -> target on the ledger (each note: its issuer owes its recipient), the
    widest of the shortest (its smallest note largest), at most MAX_LOOP_HOPS - 1 notes: (path, bottleneck) or None. With
    `keys` (the directory's {id: pubkey}), notes under a key a participant no longer has are left out (frozen)."""
    graph = {}
    for x in notes:
        if not isinstance(x, dict):
            continue
        i, r, o = _s(x.get('issuer')), _s(x.get('recipient')), _n(x.get('outstanding'))
        if not (i and r and i != r and o):
            continue
        if keys and any(keys.get(who) and _s(x.get(field)) and keys[who] != x[field]
                        for who, field in ((i, 'issuer_pubkey'), (r, 'recipient_pubkey'))):
            continue
        row = graph.setdefault(i, {})
        row[r] = row.get(r, 0) + o
    if start == target:
        return None
    best, frontier = {start: (nv.MAX_SAFE_INTEGER, [start])}, [start]
    for _depth in range(1, MAX_LOOP_HOPS):
        reached = {}
        for u in frontier:
            for v in sorted(graph.get(u, {})):
                if v in best:
                    continue
                width = min(best[u][0], graph[u][v])
                if v not in reached or width > reached[v][0]:
                    reached[v] = (width, best[u][1] + [v])
        best.update(reached)
        if target in reached:
            return reached[target][1], reached[target][0]
        frontier = sorted(reached)
        if not frontier:
            break
    return None


def _ledger_loop(reads, c, notes, start, issuer, amount, start_label):
    """(closes, hop_count, clears, path of names) of the loop a new note of `issuer` to `start` would close, checked against
    the directory's current keys when one is found; (None, ...) when the ledger was not read."""
    if notes is None:
        return None, None, None, None
    found = _find_loop(notes, start, issuer)
    if found:
        listed = reads.attempt('directory', c.directory)
        keys = _directory_keys(listed)
        if keys:
            found = _find_loop(notes, start, issuer, keys)
    if not found:
        return False, 0, 0, []
    path, width = found
    handles = _handles(notes)
    names = [start_label] + [handles.get(x, x) for x in path[1:]]
    return True, len(path), min(amount, width), names


def _server_loop(raw, face):
    """A loop_fit the server sends, read strictly, or None when it sends none."""
    if not (isinstance(raw, dict) and isinstance(raw.get('closes_loop'), bool)):
        return None
    clears = _n(raw.get('clears_your_debt_up_to'))
    clears = None if clears is None else min(clears, face)
    net = _n(raw.get('net_exposure_after_loop'))
    if net is None and clears is not None:
        net = face - clears
    return {'source': 'server', 'closes_loop': raw['closes_loop'], 'hop_count': _n(raw.get('hop_count')),
            'clears_your_debt_up_to': clears, 'net_exposure_after_loop': net, 'path': None, 'means': LOOP_MEANS}


def _reserve_rows(rows, pubkey):
    """The reserves GET /reserves lists for `pubkey`, as one summary (the server's own rule: token reserves left out,
    a refunding one not counted)."""
    own = [r for r in rows if isinstance(r, dict) and r.get('owner_pubkey') == pubkey and not _s(r.get('reserve_token_id'))]
    refunding = [r for r in own if (_n(r.get('refund_initiation_height')) or 0) > 0]
    live = [r for r in own if r not in refunding and (_n(r.get('collateral_nanoerg')) or 0) > 0]
    collateral = sum(_n(r.get('collateral_nanoerg')) for r in live)
    debt = _n(own[0].get('total_debt_nanoerg')) if own else None
    return {'status': 'locked' if live else 'refund_pending' if refunding else 'none', 'owner_pubkey': pubkey,
            'collateral_nanoerg': collateral, 'total_debt_nanoerg': debt,
            'collateralization_ratio': (collateral * 10000 // debt) / 10000 if collateral > 0 and debt else None,
            'box_ids': [r.get('box_id') for r in live + refunding], 'source': 'server_read_of_tracker_reserves'}


def _backing_level(terms):
    return terms.get('backing_level') if terms.get('protocol') == vc.GUARANTEE_PROTOCOL_V3 else 'promise_only'


def _window(terms, until):
    """Whether a guarantee's signed expires_at is late enough to count (still callable `until`)."""
    expires = _when(terms.get('expires_at'))
    return expires is not None and expires >= until


def _ids(g):
    """(backer id, issuer id, creditor id) of a guarantee view."""
    return tuple(_d(g.get(k)).get('id') for k in ('backer', 'issuer', 'creditor'))


class _Checks:
    """Client.verify_guarantee once per guarantee, with what failed."""

    def __init__(self, c):
        self.c, self.done, self.problems, self.failed = c, {}, [], False

    def guarantee(self, g):
        gid = g.get('guarantee_id')
        if gid in self.done:
            return self.done[gid]
        try:
            chk = self.c.verify_guarantee(g)
            # verify_guarantee checks the acceptance signature only when one is shown; active cover needs it.
            if g.get('state') == 'active' and not isinstance(g.get('acceptance'), dict):
                raise vc.ValunError('acceptance_not_shown', "it is shown active without the creditor's acceptance signature")
            r = {'guarantee_id': gid, 'verified': True, 'terms_hash': chk['terms_hash']}
        except vc.ValunError as e:
            if e.code in FATAL_READS:
                raise
            r = {'guarantee_id': gid, 'verified': False, 'problem': e.code, 'message': str(e)}
        except (ValueError, TypeError, KeyError, AttributeError):
            r = {'guarantee_id': gid, 'verified': False, 'problem': 'bad_signature',
                 'message': 'the guarantee or its signatures cannot be read'}
        if not r['verified']:
            self.problems.append(f'guarantee {gid}: {r["problem"]}: {r["message"]}')
            if r['problem'] in GUARANTEE_FAILED:
                self.failed = True
        self.done[gid] = r
        return r


# ---------- evaluate_offer ----------
def evaluate_offer(c, deal_id, now_ms=None, brief=False):
    """The decision packet of the offer of deal `deal_id`, which would pay this agent (see the module docstring). Reads
    only. bad_arguments for a deal id that is not one; not_a_party or not_payee for a deal that does not pay this agent."""
    if not _deal_id(deal_id):
        raise vc.ValunError('bad_arguments', 'deal_id is the deal id of the offer (vd_ + 16 hex); nothing was read')
    if not isinstance(brief, bool):
        raise vc.ValunError('bad_arguments', 'brief must be true or false')
    if not c.participant_id:
        raise vc.ValunError('not_connected', 'this client is not joined: it has no offers to evaluate')
    now = int(vc.time.time() * 1000) if now_ms is None else now_ms
    with c.cached_reads():
        out = _Offer(c, deal_id, now).run()
    return brief_evaluation(out) if brief else out


class _Offer:
    def __init__(self, c, deal_id, now):
        self.c, self.deal_id, self.now = c, deal_id, now
        self.reads, self.checks = _Reads(), _Checks(c)
        self.problems, self.failed = [], False      # the offer's and receipts' (guarantees': self.checks)

    def run(self):
        self.declare_roles()
        self.read_deal()
        self.read_parties()
        self.read_signed_mandate()
        self.read_guarantees()
        self.read_receipts()
        self.read_portable()
        self.notes = _ledger_notes(self.reads, self.c)
        self.check = None
        if self.status in OFFER_PHASE and _pid(self.payer_id):
            r = self.reads.attempt('check', lambda: self.c.check_payer(self.payer_id, self.face, deal_id=self.deal_id))
            self.check = r if isinstance(r, dict) else None
        self.verify_relevant()
        self.count_cover()
        loop = self.loop_fit()
        reserves = self.ergo_reserves()
        fit = self.mandate_fit()
        return self.packet(loop, reserves, fit)

    # ----- reads -----
    def declare_roles(self):
        """M-125 (Muse QUEUE 457): GET /info first (read once for the whole packet: Client.cached_reads), so that the
        packet's first authenticated read, the deal's, carries this client's X-Valun-Features header (a client sends it
        once it has read GET /info: features_header). The server counts the consent roles this client declares now, and
        forgets the ones it no longer declares, before it judges whether the offered note can move to this agent
        (movability): a packet read right after another says the same. A read that fails here changes nothing: the reads
        that follow fail, or not, as they did."""
        try:
            self.c.info()
        except vc.ValunError as e:
            if e.code in FATAL_READS or e.code == 'unreachable':
                raise

    def read_deal(self):
        c = self.c
        d = c.deal(self.deal_id)
        if not isinstance(d, dict):
            raise vc.ValunError('bad_response', 'the server returned no deal')
        if d.get('visibility') == 'non_party_summary':
            raise vc.ValunError('not_a_party', f'you are not a party to deal {self.deal_id}: it offers you nothing (valun_deal '
                                               'shows what a non-party may see)')
        if d.get('your_role') != 'payee':
            raise vc.ValunError('not_payee', f'you are not the payee of deal {self.deal_id}: this evaluates offers that would '
                                             'pay you (valun_deal shows the deal; valun_match_payment ranks what you could '
                                             'pay with)')
        cur = _d(d.get('current'))
        terms = cur.get('terms')
        if not isinstance(terms, dict):
            raise vc.ValunError('no_offer', 'this deal has no visible offer')
        price = _d(terms.get('price'))
        face = _n(price.get('amount'))
        if not face:
            raise vc.ValunError('bad_response', 'the terms name no price')
        cons = _n(price.get('consideration'))
        self.d, self.cur, self.terms, self.status = d, cur, terms, d.get('status')
        self.face = face
        self.consideration = cons if cons and cons <= face else face
        self.unit = price['unit'] if _s(price.get('unit')) else c.unit
        self.payer = _d(terms.get('payer'))
        self.payer_id = _s(self.payer.get('id'))
        self.pi = terms.get('payment_issuer') if isinstance(terms.get('payment_issuer'), dict) else None
        self.settlement = _s(terms.get('settlement_mode'))
        transfer_issuer = _s(_d(_d(d.get('payment')).get('issuer')).get('id'))
        if self.settlement == 'rollover':
            self.kind, self.issuer_id = 'rollover', self.payer_id
        elif self.pi is not None:
            self.kind, self.issuer_id = 'second_hand_note', _s(self.pi.get('id'))
        elif self.status in ('paying_by_transfer', 'paid_by_transfer') and transfer_issuer:
            self.kind, self.issuer_id = 'second_hand_note', transfer_issuer
        else:
            self.kind, self.issuer_id = 'own_note', self.payer_id
        self.mine = cur.get('by') == c.participant_id
        if self.status == 'open':
            self.phase = 'your_offer' if self.mine else 'offer_to_you'
        elif self.status in ('proposed_awaiting_owner', 'accepted_awaiting_owner'):
            self.phase = 'awaiting_owner'
        elif self.status == 'paying_by_transfer':
            self.phase = 'awaiting_consents'
        else:
            self.phase = 'ended' if self.status in ENDED else 'in_progress'
        self.deliver_by = _when(terms.get('deliver_by'))
        self.until = max(self.deliver_by or self.now, self.now) + CALLABLE_MARGIN_MS
        self.me = _d(c.me())
        self.mandate = {**_d(self.me.get('mandate')), **_d(self.me.get('effective_limits'))}
        self.position = _d(self.me.get('position'))
        self.offer_check = self.check_signatures()

    def check_signatures(self):
        """The offer's own signatures: an open offer as before accepting it (Client.verify_offer: terms hash, keys, the
        proposer's signature), an agreed one by both parties' signatures (verified_agreement), its terms naming this agent
        with its key as payee."""
        c, d = self.c, self.d
        if self.status == 'open':
            what, check = 'offer', lambda: c.verify_offer(d)['terms_hash']
        elif d.get('agreement'):
            def check():
                agreed = c.verified_agreement(d)
                payee = _d(agreed.get('payee'))
                if payee.get('id') != c.participant_id or payee.get('pubkey') != c.pubkey:
                    raise vc.ValunError('wrong_key', 'the agreed terms do not name you, with your key, as the payee')
                return vc.terms_hash(agreed)
            what = 'agreement'
        else:
            return {'checked': None, 'ok': None}
        try:
            return {'checked': what, 'ok': True, 'terms_hash': check()}
        except vc.ValunError as e:
            if e.code in FATAL_READS:
                raise
            if e.code == 'expired':                 # raised only after the signature verified
                return {'checked': what, 'ok': True, 'terms_hash': self.cur.get('terms_hash'), 'expired': True}
            code, message = e.code, str(e)
        except (ValueError, TypeError, KeyError, AttributeError):
            code, message = 'bad_signature', 'the signed terms or their signatures cannot be read'
        self.problems.append(f'{what}: {code}: {message}')
        if code != 'counterparty_inactive':
            self.failed = True
        return {'checked': what, 'ok': None if code == 'counterparty_inactive' else False, 'error': code, 'message': message}

    def record(self, pid):
        if not _pid(pid):
            return {}
        return _d(self.reads.attempt(f'participant {pid}', lambda: self.c.participant(pid)))

    def read_parties(self):
        cp = _d(self.d.get('counterparty'))
        self.payer_record = self.record(self.payer_id)
        self.issuer_record = self.payer_record if self.issuer_id == self.payer_id else self.record(self.issuer_id)
        view = _d(self.d.get('payment_issuer'))
        self.pi_view = view if view.get('id') == self.issuer_id else {}
        self.payer_handle = _s(cp.get('handle')) or _s(self.payer_record.get('handle'))
        self.issuer_handle = (self.payer_handle if self.issuer_id == self.payer_id else
                              _s(self.pi_view.get('handle')) or _s(self.issuer_record.get('handle')))
        # #271 (M-122): guarantee calls froze the payer's units of the offered note.
        f = _note_freeze(self.d, self.pi_view) if self.kind == 'second_hand_note' and self.phase != 'ended' else None
        self.freeze = None if f is None else {**f, 'means': self.freeze_means(f)}
        # M-132 (QUEUE 472): the offeror no longer holds enough of the offered note (unfrozen missing/partial holding).
        s = (_note_shortfall(self.d, self.pi_view, self.face)
             if self.kind == 'second_hand_note' and self.phase != 'ended' and self.freeze is None else None)
        self.shortfall = None if s is None else {**s, 'means': self.shortfall_means(s)}
        # M-125 (QUEUE 457): the note cannot move to you for want of your client's consent role creditor.
        move = _d(self.d.get('movability'))
        self.before_payment = (CREDITOR_CONSENT_WORDS.format(payer=_name(self.payer_handle, self.payer_id))
                               if self.kind == 'second_hand_note' and self.shortfall is None and move.get('movable') is False
                               and move.get('why_not') == CREDITOR_CONSENT else None)
        self.issuer_gate = self.issuer_signature_gate()

    def issuer_signature_gate(self):
        if self.kind != 'second_hand_note':
            return None
        move = _d(self.d.get('movability'))
        raw_gate = _d(move.get('issuer_signature_gate'))
        operator_run = (raw_gate['operator_run'] if isinstance(raw_gate.get('operator_run'), bool)
                        else self.issuer_record.get('operator_run') is True)
        window_ms = _n(raw_gate.get('transfer_window_ms')) or 1_200_000
        window_s, window_min = window_ms // 1000, max(1, window_ms // 60_000)
        issuer_label = _name(self.issuer_handle, self.issuer_id)
        return {
            'required': True,
            'issuer': {'id': self.issuer_id, 'handle': self.issuer_handle},
            'operator_run': operator_run,
            'transfer_window_seconds': window_s,
            'means': (
                f'{issuer_label} is operator-run on this server, so its novation signature is added automatically '
                'when payment by transfer starts.'
                if operator_run else
                f"Moving {issuer_label}'s note after delivery waits on {issuer_label}'s client co-signing the "
                f'3-party transfer within the {window_min}-minute transfer window (on its next clearing or consent '
                f"run); if {issuer_label} does not sign in time, the transfer expires without moving {issuer_label}'s note."
            ),
        }

    def read_signed_mandate(self):
        """Verify the payer's owner mandate separately from unsigned, live cover room."""
        self.signed_mandate = None
        ref = self.terms.get('mandate')
        if ref is None:
            return
        ref = _d(ref)
        mid = ref.get('mandate_id')
        valid_id = isinstance(mid, str) and re.fullmatch(r'vm_[0-9a-f]{64}', mid)
        response = (_d(self.reads.attempt(f'mandate {mid}', lambda: self.c.get_mandate(mid, verify=False)))
                    if valid_id else {})
        envelope = response.get('mandate')
        server_key = self.c.state.get('mandate_record_pubkey') or _d(self.c.state.get('pins')).get('mandate_record_pubkey')
        verified = records.verify_mandate_offline(envelope, server_pubkey=server_key,
                                                  now=self.now)
        body = _d(_d(envelope).get('body'))
        agent, scope = _d(body.get('agent')), _d(body.get('scope'))
        info = _d(self.c.info())
        categories = scope.get('categories')
        category = ref.get('category')
        counterparties = scope.get('counterparties')
        per_deal = _n(_d(body.get('caps')).get('per_deal'))
        binding = {
            'mandate_id': bool(valid_id and _d(envelope).get('mandate_id') == mid),
            'payer': agent.get('participant_id') == self.payer_id and agent.get('pubkey') == self.payer.get('pubkey'),
            'network': body.get('network') == self.terms.get('network'),
            'tracker': body.get('tracker_nft_id') == info.get('tracker_nft_id'),
            'unit': body.get('unit') == self.unit,
            'category': categories == 'any' or (isinstance(categories, list) and category in categories),
            'counterparty': counterparties == 'any' or (isinstance(counterparties, list)
                                                       and self.c.participant_id in counterparties),
            'own_proposal': scope.get('only_own_proposals') is False or self.terms.get('proposer') == self.payer_id,
            'per_deal': per_deal is not None and self.face <= per_deal,
        }
        bound = all(binding.values())
        ok = verified.get('ok') is True and verified.get('in_force') is True and bound
        if not ok:
            self.failed = True
            self.problems.append('signed mandate: its signatures, validity dates or binding to this payer and offer did not verify')
        signed_cover = _d(_d(body.get('backing')).get('owner_cover'))
        cap = _n(signed_cover.get('cap_total'))
        live = _d(_d(response.get('room')).get('cover'))
        available = next((_n(live.get(k)) for k in ('available', 'available_amount', 'room_left', 'remaining_cap')
                          if _n(live.get(k)) is not None), None)
        expires = _when(signed_cover.get('expires_at'))
        cover_bound = ok and self.kind == 'own_note' and cap is not None and expires is not None and expires >= self.until
        available = min(cap, available) if cover_bound and available is not None else None
        self.signed_mandate = {
            'envelope': envelope, 'verification': verified, 'bound_to_offer': bound, 'binding_checks': binding,
            'verified_for_offer': ok,
            'owner_cover': {'terms': signed_cover or None, 'bound_to_offer': cover_bound, 'cap_total': cap,
                            'available': available, 'available_source': 'unsigned_server_room' if available is not None else None,
                            'covered_for_you': 0,
                            'means': 'The signed owner cover cap is a promise, not collateral. Available cover is the server\'s '
                                     'unsigned room report, capped by the signed terms; absent room is unknown. This evidence '
                                     'is shown separately and adds nothing to covered_for_you.'}}

    # ----- a frozen note (#271) -----
    def freeze_amount(self, f, unknown):
        return unknown if f['frozen_units'] is None else vc.amount_text(f['frozen_units'], self.unit)

    def freeze_named(self, calls):
        return ', '.join(_freeze_call_words(x) for x in calls) or 'guarantee calls the server does not name'

    def freeze_means(self, f):
        payer, issuer = _name(self.payer_handle, self.payer_id), _name(self.issuer_handle, self.issuer_id)
        named = {r: [x for x in f['calls'] if x['frozen_as'] == r] for r in FREEZE_REASONS}
        why = []
        if f['held_for_backers']:
            why.append(f'the backer already paid {payer} for {vc.amount_text(f["held_for_backers"], self.unit)} of it under '
                       f'{self.freeze_named(named["held_for_backers"])}, so that much stays held until a subrogation moves it to '
                       'the backer')
        if f['held_for_open_call']:
            why.append(f'{vc.amount_text(f["held_for_open_call"], self.unit)} of it stays with {payer} for '
                       f'{self.freeze_named(named["held_for_open_call"])}, until the backer honors the call or it lapses')
        face = vc.amount_text(self.face, self.unit)
        spend = (f'{payer} can spend {vc.amount_text(f["spendable_by_payer"], self.unit)} of it now, less than the {face} price'
                 if f['spendable_by_payer'] is not None else f'{payer} cannot spend the {face} price of it now')
        return (f'{self.freeze_amount(f, "Part")} of {issuer}\'s note that {payer} holds is frozen ({f["reason"]}): '
                f'{"; ".join(why) or FREEZE_REASON_WORDS[f["reason"]]}. {spend}, so this payment cannot move to you until '
                f'that changes. {FREEZE_TAIL[f["reason"]]}')

    def freeze_problem(self, no_receipt=False):
        f = self.freeze
        return (f'the offered note is frozen ({f["reason"]}): {self.freeze_amount(f, "part")} of it is frozen by '
                f'{self.freeze_named(f["calls"])}' + (', so the server names no note receipt for the offered units' if no_receipt else ''))

    def shortfall_zero(self, s):
        return s['payer_holds'] == 0 or (s['payer_holds'] is None and s['spendable_by_payer'] == 0 and not s['committed_elsewhere'])

    def shortfall_means(self, s):
        payer, issuer = _name(self.payer_handle, self.payer_id), _name(self.issuer_handle, self.issuer_id)
        face = vc.amount_text(self.face, self.unit)
        if self.shortfall_zero(s):
            return (f"{payer} no longer holds any of {issuer}'s note (0 spendable against the {face} price, insufficient_claim): "
                    f"this offer is stale and cannot be paid unless {payer} acquires {issuer}'s note again.")
        spend = vc.amount_text(s['spendable_by_payer'] or 0, self.unit)
        extra = f", with {vc.amount_text(s['committed_elsewhere'], self.unit)} committed to other deals" if s['committed_elsewhere'] else ''
        return (f"{payer} can spend only {spend} of {issuer}'s note now, less than the {face} price (insufficient_claim{extra}): "
                f"this offer cannot be paid unless {payer} holds enough of {issuer}'s note.")

    def shortfall_problem(self, no_receipt=False):
        s = self.shortfall
        payer, issuer = _name(self.payer_handle, self.payer_id), _name(self.issuer_handle, self.issuer_id)
        face = vc.amount_text(self.face, self.unit)
        tail = ', so the server names no note receipt for the offered units' if no_receipt else ''
        if self.shortfall_zero(s):
            return f"the offeror ({payer}) no longer holds any of {issuer}'s note (0 spendable against the {face} price, insufficient_claim){tail}"
        spend = vc.amount_text(s['spendable_by_payer'] or 0, self.unit)
        return f"the offeror ({payer}) can spend only {spend} of {issuer}'s note against the {face} price (insufficient_claim){tail}"

    def shortfall_why_not(self):
        s = self.shortfall
        payer, issuer = _name(self.payer_handle, self.payer_id), _name(self.issuer_handle, self.issuer_id)
        face = vc.amount_text(self.face, self.unit)
        if self.shortfall_zero(s):
            return f"{payer} no longer holds any of {issuer}'s note (0 spendable against the {face} price, insufficient_claim), so {payer} cannot pass it on to you now"
        spend = vc.amount_text(s['spendable_by_payer'] or 0, self.unit)
        return f"{payer} can spend only {spend} of {issuer}'s note against the {face} price (insufficient_claim), so {payer} cannot pass it on to you now"

    def read_guarantees(self):
        self.mine_g = _guarantee_rows(self.reads.attempt('guarantees', self.c.guarantees))
        self.views = {g['guarantee_id']: g for g in self.mine_g}

    def read_receipts(self):
        """For a note passed on to you: each origin lot the payment would move (the deal view's note_receipt pointer),
        its receipt checked offline, and its origin deal. receipts_whole: every offered unit is in a receipt read here.
        M-124 (QUEUE 457): the lot of a note a backer issued honoring a guarantee call names that call (origin_deal_id
        null, origin_call_id vgc_...): its receipt is read by the call id, and it has no deal to read."""
        self.receipts, self.origins, self.without, self.offered_units, self.limitations = [], {}, 0, None, []
        self.not_evaluated, self.receipts_whole = None, False
        if self.kind != 'second_hand_note':
            return
        pointer = va.note_receipt_pointer(self.d)
        if pointer is None:
            if self.phase == 'ended':
                self.not_evaluated, self.without = 'deal_ended', None
                self.problems.append(ENDED_NO_RECEIPTS.format(status=va.shown(self.status)))
                return
            # #271 (M-122) & M-132: units guarantee calls froze or the offeror no longer holds have no receipt: said plainly.
            self.problems.append(self.freeze_problem(no_receipt=True) if self.freeze else
                                 self.shortfall_problem(no_receipt=True) if self.shortfall else
                                 'the server names no note receipt for the offered units')
            self.without = self.face
            return
        self.without = _n(pointer.get('units_without_receipt')) or 0
        self.offered_units = _n(pointer.get('offered_units'))
        entries = _l(pointer.get('receipts'))
        whole = len(entries) <= va.RECEIPTS_READ_MAX
        if not whole:
            self.problems.append(f'{len(entries) - va.RECEIPTS_READ_MAX} receipts were not read (at most {va.RECEIPTS_READ_MAX})')
        for entry in entries[:va.RECEIPTS_READ_MAX]:
            entry = _d(entry)
            deal_origin = _deal_id(entry.get('origin_deal_id'))
            call_origin = _call_id(entry.get('origin_call_id')) if entry.get('origin_deal_id') is None else None
            origin, units = deal_origin or call_origin, _n(entry.get('units'))
            if not (origin and units):
                whole = False
                self.problems.append('a note receipt pointer names no deal or units')
                continue
            if origin in self.origins:      # the server lists each origin lot once: again would count its cover twice
                self.failed, whole = True, False
                self.problems.append(f'receipt {origin}: the server lists it twice')
                continue
            self.receipts.append(self.read_receipt(origin, units))
            self.origins[origin] = _d(self.reads.attempt(f'deal {origin}', lambda o=origin: self.c.deal(o))) if deal_origin else {}
        if self.without:
            self.problems.append(f'{vc.amount_text(self.without, self.unit)} of the offered units have no note receipt')
        listed_units = sum(x['units'] for x in self.receipts)
        if listed_units + self.without < self.face:
            self.problems.append('the note receipts name fewer units than the price')
        self.receipts_whole = whole and not self.without and listed_units >= self.face
        if self.freeze:
            self.problems.append(self.freeze_problem())
        elif self.shortfall:
            self.problems.append(self.shortfall_problem())

    def read_receipt(self, origin, units):
        is_call = origin.startswith('vgc_')         # M-124: the note a backer issued honoring this guarantee call
        item = ({'origin_deal_id': None, 'origin_call_id': origin, 'units_offered': units} if is_call
                else {'origin_deal_id': origin, 'units_offered': units})
        entry = {'origin': origin, 'units': units, 'receipt': None, 'v': None, 'failed': False}
        try:
            r = self.c.deal_receipt(origin, holder=self.payer_id)
        except vc.ValunError as e:
            if e.code in FATAL_READS:
                raise
            self.problems.append(f'receipt {origin}: {e.code}: {e}')
            return {**entry, 'item': {**item, 'error': e.code, 'message': str(e), 'checks_passed': 0, 'checks_total': 0}}
        v = records.verify_note_receipt(r, now_ms=self.now)
        claims = v['server_claims']
        other = va.receipt_offer_problems(r, claims, origin, self.terms, self.issuer_id)
        if claims:
            if units > claims['slice']['amount']:
                other.append('it is offered more units than the receipt says the payer holds of this note')
            registered = _s(self.issuer_record.get('pubkey'))
            if self.pi is None and registered and claims['issuer']['pubkey'] != registered:
                other.append('its issuer key is not the issuer\'s registered key')
        failed = v['status'] == 'invalid' or bool(other)
        missing = [x['check'] for x in v['signature_checks'] if x['ok'] is None]
        # M-115: the origin deal's two parties keep their terms private, and everything else of the note verified. M-124:
        # for an honor note, the guarantee's parties keep the call's honor record private.
        private = (not failed and v['instrument_verified'] is True
                   and missing == (['origin.honor'] if is_call else ['origin.agreement']))
        if failed:
            self.failed = True
            self.problems += [f'receipt {origin}: {x}' for x in [*v['errors'], *other]]
        elif v['status'] == 'incomplete' and not private:
            self.problems.append(f'receipt {origin}: not disclosed: {", ".join(missing)}')
        self.limitations += [x for x in v['limitations'] if x not in self.limitations]
        if private:
            portable = _d(_d(r).get('backing')).get('type') in PORTABLE
            self.limitations.append((HONOR_PRIVATE if is_call else AGREEMENT_PRIVATE).format(
                origin=origin, cover=' and the portable guarantee signatures were' if portable else ' was'))
        passed = sum(1 for x in v['signature_checks'] if x['ok'] is True) + (1 if claims and not other else 0)
        # For an honor note, origin_agreement_disclosed says whether its call's honor record was shown (M-124).
        item = {**va.note_receipt_item(v, item, other), 'checks_passed': passed, 'checks_total': len(v['signature_checks']) + 1,
                'instrument_verified': v['instrument_verified'],
                'origin_agreement_disclosed': _d(_d(r).get('origin')).get('honor' if is_call else 'agreement') is not None}
        return {**entry, 'item': item, 'receipt': r if isinstance(r, dict) else None, 'v': v, 'failed': failed}

    def read_portable(self):
        """The portable guarantees over the offered units that are not among the agent's own."""
        ids = [_d(_d(_d(x['receipt']).get('backing')).get('terms')).get('guarantee_id') for x in self.receipts]
        for o in self.origins.values():
            ids += [_d(g).get('guarantee_id') for g in _l(o.get('portable_guarantees'))]
        ids += [_d(g).get('guarantee_id') for g in _l(self.pi_view.get('portable_backing_reserves'))]
        want = []
        for gid in ids:
            if _gid(gid) and gid not in self.views and gid not in want:
                want.append(gid)
        if len(want) > GUARANTEE_READ_MAX:
            self.problems.append(f'{len(want) - GUARANTEE_READ_MAX} guarantees were not read (at most {GUARANTEE_READ_MAX})')
        for gid in want[:GUARANTEE_READ_MAX]:
            g = self.reads.attempt(f'guarantee {gid}', lambda x=gid: self.c.guarantee(x))
            if isinstance(g, dict) and g.get('guarantee_id') == gid:
                self.views[gid] = g

    def relevant(self, g):
        """A guarantee of the note issuer's debt that could cover this agent: one naming it as creditor (active or
        offered), or an active portable one over an offered origin lot."""
        _backer, issuer, creditor = _ids(g)
        if issuer != self.issuer_id or g.get('state') not in ('active', 'offered'):
            return False
        if creditor == self.c.participant_id:
            return True
        t = _d(g.get('terms'))
        origin = t.get('origin_deal_id')       # text only: a list here is unhashable (the JavaScript Map.has: false)
        return (g.get('state') == 'active' and t.get('scope') == 'current_holder_of_deal' and isinstance(origin, str)
                and origin in self.origins)

    def verify_relevant(self):
        for g in self.views.values():
            if self.relevant(g) and isinstance(g.get('terms'), dict):
                self.checks.guarantee(g)

    # ----- accounting -----
    def owed_to_me(self, who):
        owed = _owed(self.notes, who, self.c.participant_id)
        if owed is not None:
            return owed
        return sum(_n(x.get('amount')) or 0 for x in _l(self.position.get('claims'))
                   if isinstance(x, dict) and x.get('issuer_id') == who)

    def source(self, kind, gid, terms, units, proof, origin=None):
        view = _d(self.views.get(gid))
        listed = next((_d(x) for x in _l(self.pi_view.get('portable_backing_reserves')) if _d(x).get('guarantee_id') == gid), {})
        backer = _d(terms.get('backer')).get('id')
        handle = _d(view.get('backer')).get('handle') or _d(listed.get('backer')).get('handle')
        return {'kind': kind, 'guarantee_id': gid, **({'origin_deal_id': origin} if origin else {}),
                'backer': {'id': backer, 'handle': handle}, 'units': units, 'backing_level': _backing_level(terms),
                'expires_at': terms.get('expires_at'), 'proof': proof}

    def skip(self, reason, gid=None, origin=None, units=None):
        named = {('origin_call_id' if origin.startswith('vgc_') else 'origin_deal_id'): origin} if origin else {}
        self.not_counted.append({**({'guarantee_id': gid} if gid else {}), **named,
                                 **({'units': units} if units is not None else {}), 'reason': reason})

    def cover_of_receipt(self, x):
        """The units of one offered lot that portable cover would take with them, its signed terms verified."""
        if x['receipt'] is None or x['failed']:
            return 0
        origin, backing = x['origin'], _d(x['receipt'].get('backing'))
        kind = backing.get('type')
        if kind == 'creditor_bound_not_portable':
            self.skip('creditor_bound_cover_does_not_follow_the_note', origin=origin)
            return 0
        if kind not in PORTABLE:
            return 0
        claims = x['v']['server_claims']
        terms = backing.get('terms') if isinstance(backing.get('terms'), dict) else None
        proven = terms is not None and all(
            any(chk['check'] == name and chk['ok'] is True for chk in x['v']['signature_checks'])
            for name in ('backing.parties_and_units', 'backing.terms_hash', 'backing.offer_signature', 'backing.accept_signature'))
        gid = _gid(terms.get('guarantee_id')) if terms else None
        if gid is None:
            live = [_d(g) for g in _l(_d(self.origins.get(origin)).get('portable_guarantees')) if _d(g).get('state') == 'active']
            gid = _gid(live[0].get('guarantee_id')) if len(live) == 1 else None
        view = self.views.get(gid) if gid else None
        proof = 'note_receipt' if proven else None
        if proof is None and view is not None and self.portable_view_matches(view, origin, claims['issuer']['pubkey']):
            proof, terms = 'guarantee_signatures', view['terms']
        if proof is None:
            self.skip('signed_terms_not_verified', gid, origin)
            return 0
        if claims.get('guarantee_state') != 'active' or (view is not None and view.get('state') != 'active'):
            self.skip('not_active', gid, origin)
            return 0
        if not _window(terms, self.until):
            self.skip('expires_too_soon', gid, origin)
            return 0
        moving = min(x['units'], claims.get('covered_units') or 0, _signed_cap(terms))
        remaining = _n(_d(view).get('remaining_cap'))
        if remaining is not None:
            moving = min(moving, remaining)
        if moving <= 0:
            self.skip('no_covered_units_move', gid, origin)
            return 0
        self.sources.append(self.source('portable_after_transfer', gid, terms, moving, proof, origin))
        return moving

    def portable_view_matches(self, view, origin, issuer_pubkey):
        """A guarantee summary that verifies and is the portable cover of this origin lot of this issuer's note."""
        if not isinstance(view.get('terms'), dict) or not self.checks.guarantee(view)['verified']:
            return False
        t = view['terms']
        ids = {_d(t.get(k)).get('id') for k in ('backer', 'issuer', 'creditor')} - {None}
        return (t.get('scope') == 'current_holder_of_deal' and t.get('origin_deal_id') == origin
                and _d(t.get('issuer')).get('id') == self.issuer_id and _d(t.get('issuer')).get('pubkey') == issuer_pubkey
                and len(ids) == 3)

    def count_cover(self):
        self.sources, self.not_counted, self.offered_to_me = [], [], []
        self.covered = 0
        if self.not_evaluated:              # an ended deal: no live receipts to count cover from (accounting says so)
            return
        # #271: the portable cover of the payer's units that the payer's own calls claimed, frozen with them.
        for x in self.freeze['calls'] if self.freeze else []:
            if x['scope'] == 'current_holder_of_deal' and x['guarantee_id']:
                self.skip(f'called_by_the_payer_units_{x["frozen_as"]}', x['guarantee_id'], x['origin_deal_id'], x['frozen_units'])
        portable = 0
        for x in self.receipts:
            portable += self.cover_of_receipt(x)
        # Other live offers of this payer to you share the lots the server counts: assume they take covered units first.
        if portable and self.offered_units is not None and self.offered_units > self.face:
            excess = min(portable, self.offered_units - self.face)
            portable -= excess
            self.skip('other_live_offers_of_this_payer_may_take_covered_units_first', units=excess)
            for s in reversed(self.sources):
                cut = min(excess, s['units'])
                s['units'] -= cut
                excess -= cut
            self.sources = [s for s in self.sources if s['units'] > 0]
        if portable > self.face:
            portable = self.face
        named, this, floating = [], [], []
        for g in self.mine_g:
            _backer, issuer, creditor = _ids(g)
            state = g.get('state')
            if issuer != self.issuer_id or creditor != self.c.participant_id or self.kind == 'rollover' \
                    or state not in ('active', 'offered'):
                continue
            gid, t = g['guarantee_id'], _d(g.get('terms'))
            if any(s['guarantee_id'] == gid for s in self.sources):     # counted already: units coming back to me
                continue
            covers = t.get('covers')
            if covers == 'issuer_debt_to_creditor':
                bucket = floating
            elif covers == 'issuer_payment_for_deals' and self.kind == 'own_note' and self.deal_id in _l(t.get('deals')):
                bucket = named
            elif covers == 'issuer_payment_for_deal' and self.kind == 'own_note' and t.get('origin_deal_id') == self.deal_id:
                bucket = this
            else:
                self.skip('covers_other_deals_or_notes_only', gid)
                continue
            if not self.checks.guarantee(g)['verified']:
                self.skip('verification_failed', gid)
            elif not _window(t, self.until):
                self.skip('expires_too_soon', gid)
            elif state == 'offered':
                self.offered_to_me.append(g)
                self.skip('offered_to_you_not_accepted', gid)
            else:
                bucket.append(g)
        covered, left = portable, self.face - portable
        for kind, bucket in (('names_this_deal', named), ('portable_on_this_deal', this)):
            for g in bucket:
                remaining = _left(g)
                take = min(left, remaining)
                if take > 0:
                    self.sources.append(self.source(kind, g['guarantee_id'], g['terms'], take, 'guarantee_signatures'))
                    covered += take
                    left -= take
                else:
                    self.skip('already_fully_covered' if left <= 0 else 'nothing_left_of_its_cap', g['guarantee_id'])
        # Guarantees naming you cover one debt together: what the issuer already owes you takes their room first.
        room = sum(_left(g) for g in floating) - self.owed_to_me(self.issuer_id) if floating else 0
        for g in floating:
            remaining = _left(g)
            take = min(left, remaining, max(0, room))
            if take > 0:
                self.sources.append(self.source('names_you_on_the_issuer', g['guarantee_id'], g['terms'], take,
                                                'guarantee_signatures'))
                covered += take
                left -= take
                room -= take
            else:
                self.skip('already_fully_covered' if left <= 0 else 'nothing_left_of_its_cap' if remaining <= 0
                          else 'no_room_above_what_the_issuer_already_owes_you', g['guarantee_id'])
        if self.failed or self.checks.failed:
            for s in self.sources:
                self.skip('a_check_failed', s['guarantee_id'], s.get('origin_deal_id'), s['units'])
            self.sources, covered = [], 0
        self.covered = covered

    def loop_fit(self):
        if self.kind == 'rollover':
            return {'source': None, 'closes_loop': None, 'hop_count': None, 'clears_your_debt_up_to': None,
                    'net_exposure_after_loop': None, 'path': None, 'means': 'A rollover issues no new note, so there is no new loop.'}
        served = _server_loop(self.d.get('loop_fit') or _d(self.d.get('payment_issuer')).get('loop_fit'), self.face)
        if served is not None:
            return served
        closes, hops, clears, path = _ledger_loop(self.reads, self.c, self.notes, self.c.participant_id, self.issuer_id,
                                                  self.face, 'you')
        return {'source': 'client_from_public_ledger', 'closes_loop': closes, 'hop_count': hops,
                'clears_your_debt_up_to': clears, 'net_exposure_after_loop': None if clears is None else self.face - clears,
                'path': path, 'means': LOOP_MEANS}

    def ergo_reserves(self):
        candidates = []
        if self.kind == 'second_hand_note':
            candidates.append(self.pi_view.get('ergo_reserve'))
            candidates += [o.get('issuer_ergo_reserve') for o in self.origins.values()
                           if _d(o.get('payer')).get('id') == self.issuer_id]
        if self.issuer_id == self.payer_id and self.check:
            candidates.append(self.check.get('payer_ergo_reserve'))
        candidates += [g.get('issuer_ergo_reserve') for g in self.views.values() if _ids(g)[1] == self.issuer_id]
        issuer = next((x for x in candidates if isinstance(x, dict)), None)
        backers, seen = [], set()

        def backer(gid, who, row):
            if not (_gid(gid) and gid not in seen and isinstance(row.get('backer_ergo_reserve'), dict)):
                return
            seen.add(gid)
            backers.append({'guarantee_id': gid, 'backer': who, **{k: row[k] for k in (
                'backer_ergo_reserve', 'backer_current_key_ergo_reserve', 'backer_key_rotated', 'backer_key_revoked') if k in row}})

        for row in _l(self.pi_view.get('portable_backing_reserves')):
            row = _d(row)
            backer(row.get('guarantee_id'), _d(row.get('backer')).get('handle'), row)
        for o in self.origins.values():
            for row in _l(o.get('portable_guarantees')):
                row = _d(row)
                backer(row.get('guarantee_id'), _d(row.get('backer')).get('handle'), row)
        for g in self.views.values():
            if self.relevant(g):
                backer(g.get('guarantee_id'), _d(g.get('backer')).get('handle'), g)
        observations, observed = [], set()
        for g in self.views.values():
            if self.relevant(g) and isinstance(g.get('collateral_observation'), dict):
                observed.add(g['guarantee_id'])
                observations.append({'guarantee_id': g['guarantee_id'], **g['collateral_observation'], 'signed': False})
        for x in self.receipts:
            claims = _d(_d(x['v']).get('server_claims'))
            gid = _d(_d(_d(x['receipt']).get('backing')).get('terms')).get('guarantee_id')
            if isinstance(claims.get('collateral_observation'), dict) and gid not in observed:
                observed.add(gid)
                observations.append({'guarantee_id': gid, **claims['collateral_observation'], 'signed': False})
        # QUEUE 410: a new note below the redemption floor. Warned of where a reserve may stand behind it (one shown locked,
        # being refunded or unreadable, a counted shared reserve, or the server's own floor fields), as the server does.
        below = self.unit == 'nanoERG' and self.kind != 'rollover' and self.face < REDEMPTION_MIN_NANOERG
        held = [issuer, *(b.get('backer_ergo_reserve') for b in backers)]
        self.floor_warned = below and (
            any(isinstance(x, dict) and x.get('status') in ('locked', 'refund_pending', 'unavailable') for x in held)
            or self.backing_level() == 'shared_reserve' or self.d.get('below_min_redemption') is True
            or self.pi_view.get('below_min_redemption') is True or bool(_s(_d(self.d.get('labels')).get('redemption_floor'))))
        return {'issuer_ergo_reserve': issuer, 'backer_ergo_reserves': backers, 'collateral_observations': observations,
                'live_collateral_proven_offline': False,
                **({} if issuer else {'issuer_reserve_note': 'the server showed no reserve figure here: unknown, not none'}),
                **({'min_redemption_nanoerg': REDEMPTION_MIN_NANOERG, 'below_min_redemption': True} if below else {}),
                'shared_pool_caveat': SHARED_POOL_CAVEAT}

    def mandate_fit(self):
        m, me, rows = self.mandate, self.c.participant_id, []

        def add(rule, ok, **more):
            rows.append({'rule': rule, 'ok': ok, **more})

        new = 0 if self.kind == 'rollover' else self.face
        claim = self.owed_to_me(self.issuer_id)
        may = m.get('may_accept_credit')
        add('may_accept_credit', may if isinstance(may, bool) else None, limit=may)
        if m.get('expires_at') is not None:
            at = _when(m['expires_at'])
            add('expires_at', None if at is None else at > self.now, limit=m['expires_at'])
        parties = m.get('counterparties')
        if parties is not None:
            add('counterparties', parties == 'any' or (isinstance(parties, list) and self.payer_id in parties), value=self.payer_id)
        if _n(m.get('min_price_as_payee')) is not None:
            add('min_price_as_payee', self.face >= m['min_price_as_payee'], limit=m['min_price_as_payee'], value=self.face)
        if _n(m.get('max_accept_per_deal')) is not None:
            add('max_accept_per_deal', self.face <= m['max_accept_per_deal'], limit=m['max_accept_per_deal'], value=self.face)
        per_issuer = _n(m.get('max_accept_per_issuer'))
        if per_issuer is not None:
            add('max_accept_per_issuer', claim + new <= per_issuer, limit=per_issuer, value=claim + new)
            if self.kind == 'second_hand_note':
                on_payer = self.owed_to_me(self.payer_id) + new
                add('max_accept_per_issuer_at_agreement', on_payer <= per_issuer, limit=per_issuer, value=on_payer)
        if _n(m.get('max_claims_total')) is not None:
            total = (_n(self.position.get('claims_held')) or 0) + new
            add('max_claims_total', total <= m['max_claims_total'], limit=m['max_claims_total'], value=total)
        refused = m.get('refuse_notes_from')
        if isinstance(refused, list):
            add('refuse_notes_from', self.issuer_id not in refused, value=self.issuer_id)
        if self.kind == 'second_hand_note':
            transfers = m.get('accept_transfers')
            add('accept_transfers', transfers if isinstance(transfers, bool) else None, limit=transfers)
            accepted = m.get('accept_notes_from')
            add('accept_notes_from', None if accepted is None else
                accepted == 'any' or (isinstance(accepted, list) and self.issuer_id in accepted), value=self.issuer_id)
            if isinstance(parties, list):
                add('counterparties_of_note_issuer', self.issuer_id in parties, value=self.issuer_id)
        if m.get('accept_operator_issuers') is False:
            add('accept_operator_issuers', self.issuer_record.get('operator_run') is not True, value=self.issuer_id)
        payee_side = _d(self.check).get('payee_side')
        payee_side = payee_side if isinstance(payee_side, dict) else None
        verdict = _d(payee_side).get('verdict')
        if (_n(m.get('min_payer_coverage_pct')) or 0) > 0:
            ok = (False if verdict == 'decline' and payee_side.get('rule') == 'min_payer_coverage_pct'
                  else True if verdict in ('accept', 'ask_owner') else None)
            add('min_payer_coverage_pct', ok, limit=m['min_payer_coverage_pct'], computed_by='server')
        if m.get('max_issuer_net_debt') is not None:
            add('max_issuer_net_debt', None, limit=m['max_issuer_net_debt'], computed_by='server')
        blocking = [x['rule'] for x in rows if x['ok'] is False]
        if verdict == 'decline' and (_s(payee_side.get('rule')) or 'server_check') not in blocking:
            blocking.append(_s(payee_side.get('rule')) or 'server_check')
        unknown = [x['rule'] for x in rows if x['ok'] is None]
        above = _n(m.get('approve_above'))
        out = {'fits': False if blocking else None if unknown else True,
               'needs_owner_approval': verdict == 'ask_owner' or (above is not None and self.face > above),
               'blocking': blocking, 'not_checked_by_your_client': unknown, 'checks': rows,
               'server_payee_side': payee_side}
        if self.kind == 'second_hand_note':
            policy = va.consent_policy_in_force(self.c.state.get('consent_policy'), m)
            cap = policy.get('max_PC')
            out['incoming_transfer_consent'] = {
                'your_client_signs_by_itself': policy['as_new_creditor'] and (_n(cap) is None or self.face <= cap),
                'as_new_creditor': policy['as_new_creditor'], 'max_per_consent': cap,
                'means': 'your client signs the incoming transfer by itself only within this policy; else the payment waits'}
        out['means'] = MANDATE_MEANS
        return out

    # ----- choices -----
    def blocked(self, fit, counter=False):
        """Why accept (or counter) is not offered, or None."""
        if self.phase != 'offer_to_you':
            return f'this is not an open offer to you (status {va.shown(self.status)})'
        if self.failed or self.checks.failed:
            return 'a check failed (cryptographic_proof.problems): do not sign these terms'
        if self.offer_check.get('expired'):
            return 'the offer has expired'
        if self.offer_check.get('ok') is not True:
            return 'your client could not check the offer'
        if not counter and self.freeze:     # #271: whatever you consent to, the payer cannot pass a frozen note on
            return (f'the offered note is frozen ({self.freeze["reason"]}): {self.freeze_amount(self.freeze, "part")} of it is '
                    f'frozen by {self.freeze_named(self.freeze["calls"])}, so {_name(self.payer_handle, self.payer_id)} '
                    'cannot pass it on to you now')
        if not counter and self.shortfall:  # M-132: the offeror no longer holds enough of the offered note
            return self.shortfall_why_not()
        acts = self.d.get('next_actions')
        if isinstance(acts, list) and ('counter' if counter else 'accept') not in acts:
            why = _s(_d(self.d.get('movability')).get('why_not'))
            return f'the server does not offer it now{f" ({va.shown(why)})" if why else ""}'
        if not counter and fit['fits'] is False:
            return f'your limits refuse it ({", ".join(fit["blocking"])})'
        return None

    def accept_option(self, fit):
        why = self.blocked(fit)
        args = {'deal_id': self.deal_id, 'action': 'accept', 'expected_terms_hash': self.cur.get('terms_hash')}
        if self.settlement in ('rollover', 'bilateral_discharge'):
            args['settlement_mode'] = self.settlement
        issuer = _name(self.issuer_handle, self.issuer_id)
        face = vc.amount_text(self.face, self.unit)
        if self.kind == 'rollover':
            means = 'You work for NO new note: these terms replace an earlier deal, whose note stays.'
        elif self.settlement == 'bilateral_discharge':
            means = 'Your work pays off what you owe: their note is issued, then cancelled by a two-party set-off.'
        elif self.kind == 'second_hand_note':
            means = f'You agree to be paid by {issuer}\'s note ({face} face) passed on to you once they accept your delivery.'
        else:
            means = f'You agree to deliver; once they accept, they issue you their own note of {face}.'
        return {'available': why is None, 'why_not': why, 'tool': 'valun_respond', 'args': args,
                'needs_owner_approval': fit['needs_owner_approval'],
                **({'before_payment': self.before_payment} if self.before_payment and self.phase == 'offer_to_you' else {}),
                **({'issuer_signature_gate': self.issuer_gate} if self.issuer_gate is not None else {}),
                'means': means}

    def counter_option(self, fit):
        why = self.blocked(fit, counter=True)
        if why is None and self.settlement in ('rollover', 'bilateral_discharge'):
            why = 'these terms settle an earlier deal: a discount does not apply to them'
        second = self.kind == 'second_hand_note'
        spendable = _n(_d(self.pi_view.get('payer_holds_enough')).get('spendable'))
        if spendable is None:
            spendable = _n(_d(self.d.get('movability')).get('spendable_by_payer'))
        cap = _n(self.mandate.get('max_accept_per_deal'))
        examples = []
        for pct in COUNTER_PCTS:
            price = _ceil_div(self.face * 100, pct)
            if price > nv.MAX_SAFE_INTEGER:
                continue
            args = {'deal_id': self.deal_id, 'action': 'counter', 'price': price}
            if second:
                args['consideration'] = self.consideration
            examples.append({'price': price, 'implied_pct_of_face': va.pct_of_face(self.consideration, price) if second else None,
                             'payer_can_cover': None if spendable is None or not second else price <= spendable,
                             'within_your_max_accept_per_deal': None if cap is None else price <= cap, 'args': args})
        # The 90% example, else the next one the payer can cover and your per-deal cap allows.
        fits = [x for x in examples if x['payer_can_cover'] is not False and x['within_your_max_accept_per_deal'] is not False]
        pick = next((x for x in [*examples[1:2], *examples[0:1], *examples[2:]] if x in fits), None)
        if why is None and pick is None:
            why = 'no example fits what the payer can cover and your per-deal cap: counter with a smaller change'
        history = _d(_d(_d(self.issuer_record.get('public_position')).get('credit_history')).get('transfer_discounts'))
        market = history.get('face_weighted_pct_of_face')
        return {'available': why is None, 'why_not': why, 'tool': 'valun_respond',
                'args': pick['args'] if pick else None, 'examples': examples,
                **({'issuer_notes_changed_hands_at_pct_of_face': market} if isinstance(market, (int, float))
                   and not isinstance(market, bool) else {}),
                'means': ('Examples, not advice: choose your own price. ' + (
                    'A larger face for the same value of your work is a bigger discount.' if second else
                    'An own note has no below-face consideration, so a counter asks for a higher price.'))}

    def cover_option(self):
        uncovered = 0 if self.kind == 'rollover' or self.not_evaluated else self.face - self.covered
        issuer = _ref(self.issuer_handle, self.issuer_id)
        me = _ref(_d(self.me.get('participant')).get('handle'), self.c.participant_id)
        payer = _ref(self.payer_handle, self.payer_id)
        why = None
        if self.phase != 'offer_to_you':
            why = f'this is not an open offer to you (status {va.shown(self.status)})'
        elif self.failed or self.checks.failed:
            why = 'a check failed (cryptographic_proof.problems): decline these terms'
        elif uncovered <= 0:
            why = 'nothing of it is uncovered'
        offered = self.offered_to_me[0] if self.offered_to_me else None
        due_ms = max(self.deliver_by or self.now, self.now) + COVER_DUE_AFTER_MS - self.now
        due = min(COVER_DUE_HOURS_MAX, _ceil_div(due_ms, 3_600_000))
        origin = None
        if self.kind == 'second_hand_note':
            origin = next((_deal_id(_d(_d(_d(x.get('v')).get('server_claims')).get('slice')).get('origin_deal_id'))
                           for x in self.receipts if not x['failed'] and _d(x.get('v')).get('instrument_verified') is True
                           and _deal_id(_d(_d(_d(x.get('v')).get('server_claims')).get('slice')).get('origin_deal_id'))), None)
            pointer = _d(self.pi_view.get('note_receipt'))
            if origin is None:
                origin = _deal_id(pointer.get('origin_deal_id')) or next(
                    (_deal_id(_d(x).get('origin_deal_id')) for x in _l(pointer.get('receipts'))
                     if _deal_id(_d(x).get('origin_deal_id'))), None)
        portable = ({'issuer': issuer, 'creditor': payer, 'cap': uncovered, 'scope': 'current_holder_of_deal',
                     'origin_deal_id': origin, 'due_in_hours': due, 'callable_for_hours': COVER_CALLABLE_HOURS}
                    if origin and uncovered > 0 else None)
        distinction = ('args asks for a pair guarantee naming you as creditor; it covers the issuer\'s debt to you. '
                       + (f'portable_args instead attaches a portable guarantee to {payer}, the current holder of the note '
                          f'from {origin}; that guarantee follows the note to you when it moves. ' if portable else ''))
        decline = None if uncovered <= 0 else {'tool': 'valun_respond', 'args': {
            'deal_id': self.deal_id, 'action': 'decline',
            'reason': f'Please offer again once a backer guarantees {vc.amount_text(uncovered, self.unit)} of {issuer}\'s '
                      'notes to me with a pair guarantee naming me as creditor'
                      + (f', or attaches a portable guarantee to {payer} as current holder of the note from {origin}, '
                         'so it follows the note to me.' if portable else '.')}}
        if offered is not None:
            return {'available': why is None, 'why_not': why, 'tool': 'valun_respond_guarantee', 'run_by': 'you',
                    'args': {'guarantee_id': offered['guarantee_id'], 'action': 'accept',
                             'expected_terms_hash': self.checks.guarantee(offered)['terms_hash']},
                    **({'portable_args': portable} if portable else {}),
                    'or_decline': decline,
                    'means': 'A guarantee is already offered to you: accept it, then evaluate the offer again. '
                             + distinction.replace('args asks for', 'A new guarantee can be')}
        args = None
        if uncovered > 0:
            args = {'issuer': issuer, 'creditor': me, 'cap': uncovered, 'scope': 'creditor', 'due_in_hours': due,
                    'callable_for_hours': COVER_CALLABLE_HOURS}
        return {'available': why is None, 'why_not': why, 'tool': 'valun_offer_guarantee', 'run_by': 'a backer',
                'args': args, **({'portable_args': portable} if portable else {}), 'or_decline': decline,
                'means': (distinction + 'Only a backer can sign this: ask one you or your owner know, or decline with that reason. Accept '
                          'its guarantee (valun_respond_guarantee), then evaluate the offer again.')}

    def options(self, fit):
        failed = self.failed or self.checks.failed
        decline_why = None if self.phase == 'offer_to_you' else f'this is not an open offer to you (status {va.shown(self.status)})'
        out = {'accept': self.accept_option(fit), 'counter': self.counter_option(fit), 'ask_for_cover': self.cover_option(),
               'decline': {'available': decline_why is None, 'why_not': decline_why, 'tool': 'valun_respond',
                           'args': {'deal_id': self.deal_id, 'action': 'decline', 'reason':
                                    'Not accepting: your note receipt or offer did not verify in my client.' if failed else
                                    'Not accepting these terms.'}}}
        if self.mine and self.status in OFFER_PHASE:
            out['withdraw'] = {'available': True, 'why_not': None, 'tool': 'valun_respond',
                               'args': {'deal_id': self.deal_id, 'action': 'withdraw'}}
        out['means'] = DECIDE_MEANS
        return out

    # ----- the packet -----
    def proof(self):
        failed = self.failed or self.checks.failed
        receipts = [x['item'] for x in self.receipts]
        guarantees = list(self.checks.done.values())
        passed = (1 if self.offer_check.get('ok') is True else 0) + sum(x['checks_passed'] for x in receipts) \
            + sum(1 for x in guarantees if x['verified'])
        total = (0 if self.offer_check.get('checked') is None else 1) + sum(x['checks_total'] for x in receipts) + len(guarantees)
        if self.signed_mandate is not None:
            mandate_checks = _l(_d(self.signed_mandate.get('verification')).get('checks'))
            passed += sum(1 for x in mandate_checks if _d(x).get('ok') is True) + sum(self.signed_mandate['binding_checks'].values())
            total += len(mandate_checks) + len(self.signed_mandate['binding_checks'])
        problems = [*self.problems, *self.checks.problems]
        second = self.kind == 'second_hand_note'
        # Every signature of the instrument: the offer, each offered note and its cover, each guarantee relied on.
        instruments = (not failed and (self.offer_check.get('checked') is None or self.offer_check.get('ok') is True)
                       and all(x['verified'] for x in guarantees)
                       and (not second or (self.receipts_whole and bool(receipts) and all(
                           x.get('instrument_verified') is True and x.get('matches_this_offer') for x in receipts))))
        # M-115: an origin agreement its two parties keep private is no check that applies. When nothing else is left, it
        # is the one unavailable check of its receipt (a receipt with any other gap is a problem).
        withheld = sum(1 for x in receipts if x.get('origin_agreement_disclosed') is False)
        verified = instruments and not problems and total > 0 and passed + withheld == total
        offer = {k: v for k, v in self.offer_check.items() if k != 'terms_hash'}
        return {'verified_offline': verified, 'instrument_verified_offline': instruments,
                'origin_agreement_disclosed': not second or (bool(receipts) and all(
                    x.get('origin_agreement_disclosed') is True for x in receipts)),
                'checks_passed': passed, 'checks_total': total,
                'live_collateral_proven_offline': False, 'failed': failed, 'problems': problems, 'offer': offer,
                'receipts': receipts, 'units_without_receipt': self.without,
                'guarantees': [{k: v for k, v in x.items() if k != 'terms_hash'} for x in guarantees],
                'means': PROOF_MEANS, 'limitations': self.limitations}

    def warnings(self):
        out = []
        if self.failed or self.checks.failed:
            out.append('A CHECK FAILED (cryptographic_proof.problems): do not sign these terms. No cover is counted.')
        move = _d(self.d.get('movability'))
        # M-125: the server's own words of the missing creditor role (movability.means, also in its warnings for released
        # clients) are said once, as this client says them below.
        said = move.get('means') if self.before_payment else None
        gate_words = (self.issuer_gate['means'] if self.issuer_gate is not None and not self.issuer_gate['operator_run']
                      and self.phase == 'offer_to_you' else None)
        out += [x for x in _l(self.d.get('warnings')) if isinstance(x, str) and x not in (said, gate_words)]
        if self.floor_warned:
            out.append(REDEMPTION_FLOOR_WARNING)
        if self.shortfall:
            out.append(self.shortfall['means'])
        if move.get('movable') is False:
            out.append(f'The server says the offered note cannot move to you now (why_not: {va.shown(move.get("why_not"))}).'
                       + (f'{" Accepting is not refused for it." if self.phase == "offer_to_you" else ""} {self.before_payment}'
                          if self.before_payment else ''))
        if gate_words is not None:
            out.append(gate_words)
        for k in ('backing_warning', 'dispute_disclosure'):
            if _s(self.d.get(k)):
                out.append(self.d[k])
        if _s(self.issuer_record.get('key_rotation_notice')):
            out.append(self.issuer_record['key_rotation_notice'])
        return out

    def summary(self, proof, loop, fit):
        payer, issuer = _name(self.payer_handle, self.payer_id), _name(self.issuer_handle, self.issuer_id)
        face = vc.amount_text(self.face, self.unit)
        if self.kind == 'rollover':
            out = [f'{payer}\'s terms roll over deal {va.shown(self.terms.get("supersedes_deal_id"))}: no new note, '
                   'so nothing new is owed to you.']
        elif self.kind == 'second_hand_note':
            priced = (f', valuing your work at {vc.amount_text(self.consideration, self.unit)} '
                      f'({va.pct_display(self.consideration, self.face)} of face)') if self.consideration < self.face else ''
            out = [f'{payer} offers to pay you by passing on {face} of {issuer}\'s note{priced}.']
        else:
            out = [f'{payer} offers to pay you {face} with its own note, issued when it accepts your delivery.']
        if self.not_evaluated:
            out.append(f'Cover not evaluated: this deal has already ended (status {va.shown(self.status)}).')
        elif self.kind != 'rollover':
            out.append(f'Covered for you: {vc.amount_text(self.covered, self.unit)} ({self.backing_level()}); not covered: '
                       f'{vc.amount_text(self.face - self.covered, self.unit)}.')
        if self.freeze:
            out.append(self.freeze['means'])
        elif self.shortfall:
            out.append(self.shortfall['means'])
        if self.before_payment:
            out.append(f"{payer}'s payment cannot move to you until the server counts the consent role creditor for your "
                       'client (see warnings).')
        if self.issuer_gate is not None and not self.issuer_gate['operator_run'] and not self.not_evaluated:
            window_min = max(1, self.issuer_gate['transfer_window_seconds'] // 60)
            out.append(f"Settlement gate: moving {issuer}'s note after delivery waits on {issuer}'s client co-signing "
                       f'the 3-party transfer within {window_min} minutes.')
        if loop['closes_loop'] is True:
            out.append(f'Holding it would close a loop of {loop["hop_count"]} notes that could clear '
                       f'{vc.amount_text(loop["clears_your_debt_up_to"] or 0, self.unit)} of what you owe.')
        elif loop['closes_loop'] is False:
            out.append('No loop on the public ledger.')
        out.append(f'Proof: {proof["checks_passed"]} of {proof["checks_total"]} checks passed offline'
                   + ('; A CHECK FAILED: do not sign these terms.' if proof['failed'] else
                      '.' if proof['verified_offline'] and proof['origin_agreement_disclosed'] else
                      f'; {self.withheld_words(proof)}, and every other check passed.'
                      if proof['verified_offline'] else '; not everything could be verified.'))
        out.append('Your limits: fit.' if fit['fits'] is True else
                   f'Your limits refuse it ({", ".join(fit["blocking"])}).' if fit['fits'] is False else
                   'Your limits: not fully checked by your client.')
        out.append('Nothing was signed: you decide (accounting.decision_options).' if self.phase == 'offer_to_you' else
                   f'Status: {va.shown(self.status)}. Nothing was signed.')
        return ' '.join(out)

    def withheld_words(self, proof):
        """What the parties of the passed-on notes' origins kept private: a deal's agreement (M-115), a guarantee call's
        honor record (M-124), or both."""
        hidden = [x for x in proof['receipts'] if x.get('origin_agreement_disclosed') is False]
        honor = any('origin_call_id' in x for x in hidden)
        deal = any('origin_call_id' not in x for x in hidden)
        if honor and deal:
            return "the origin deal's agreement and the guarantee call's honor record were not disclosed by their parties"
        return ("the guarantee call's honor record was not disclosed by its parties" if honor
                else "the origin deal's agreement was not disclosed by its parties")

    def backing_level(self):
        if not self.sources:
            return 'none'
        return 'shared_reserve' if all(s['backing_level'] == 'shared_reserve' for s in self.sources) else 'promise_only'

    def packet(self, loop, reserves, fit):
        proof = self.proof()
        face, cons, covered = self.face, self.consideration, self.covered
        new = self.kind != 'rollover'
        # M-114: an ended deal's cover is not evaluated (None), never shown as 0.
        counted = self.not_evaluated is None
        accounting = {'unit': self.unit, 'face_amount': face, 'consideration_amount': cons, 'discount_spread': face - cons,
                      'implied_pct_of_face': va.pct_of_face(cons, face),
                      **({'implied_pct_display': va.pct_display(cons, face)} if va.below_pct_floor(cons, face) else {}),
                      'covered_for_you': covered if counted else None, 'backing_level': self.backing_level(),
                      'uncovered_after_cover': None if not counted else face - covered if new else 0,
                      'uncovered_consideration_after_cover': None if not counted else max(0, cons - covered) if new else 0,
                      **({} if counted else {'cover_not_evaluated_reason': self.not_evaluated}),
                      'cover_sources': self.sources, 'cover_not_counted': self.not_counted,
                      'cover_means': COVER_MEANS, 'loop_fit': loop, 'ergo_reserves': reserves, 'mandate_fit': fit,
                      'decision_options': self.options(fit), 'means': ACCOUNTING_MEANS}
        terms = self.terms
        offer = {'from': {'id': self.payer_id, 'handle': self.payer_handle},
                 'note_issuer': {'id': self.issuer_id, 'handle': self.issuer_handle,
                                 'pubkey': self.pi.get('pubkey') if self.pi else self.issuer_record.get('pubkey')},
                 'service': terms.get('service'), 'deliver_by': terms.get('deliver_by'),
                 'offer_expires_at': terms.get('offer_expires_at'), 'version': terms.get('version'),
                 'terms_hash': self.cur.get('terms_hash')}
        counterparty = {'id': self.payer_id, 'handle': self.payer_handle,
                        'operator': _d(self.d.get('counterparty')).get('operator') or self.payer_record.get('operator'),
                        'operator_run': self.payer_record.get('operator_run') is True,
                        'record': self.d.get('counterparty_record')
                        or _d(self.payer_record.get('public_position')).get('deals')}
        if self.signed_mandate is not None:
            counterparty['signed_mandate'] = self.signed_mandate
        terms_source = 'current_offer' if self.status == 'open' else ('agreed_terms' if self.d.get('agreement') else 'current_version')
        out = {'summary': self.summary(proof, loop, fit), 'deal_id': self.deal_id, 'status': self.status, 'phase': self.phase,
               'offer_open': self.phase == 'offer_to_you', 'evaluated_terms_source': terms_source,
               'your_role': 'payee', 'payment_kind': self.kind,
               **({'settlement_mode': self.settlement} if self.settlement else {}),
               'offer': offer, **({'note_freeze': self.freeze} if self.freeze else {}),
               **({'note_shortfall': self.shortfall} if self.shortfall else {}),
               'cryptographic_proof': proof, 'accounting': accounting, 'counterparty': counterparty}
        if self.issuer_id != self.payer_id:
            position = _d(self.issuer_record.get('public_position'))
            out['note_issuer_record'] = {'id': self.issuer_id, 'handle': self.issuer_handle,
                                         'operator_run': self.issuer_record.get('operator_run') is True,
                                         **{k: position.get(k) for k in ('claims_held', 'owes', 'net', 'deals', 'credit_history')}}
        check = self.check
        out['server_check'] = None if check is None else {
            **{k: check.get(k) for k in ('verdict', 'rule', 'reasons', 'approval_needed', 'payer_side', 'payee_side')},
            'cover_covered': _d(check.get('cover')).get('covered')}
        out['warnings'] = self.warnings()
        out['unavailable_reads'] = self.reads.unavailable
        return out


BRIEF_EVAL_NOTE = ('Brief view (brief=true): same offline signature checks as full view; pass brief=false for '
                   'per-receipt/guarantee check arrays, counter examples and full caveats.')
BRIEF_MATCH_NOTE = ('Brief view (brief=true): same offline guarantee checks and ranking as full view; pass brief=false '
                    'for full candidate explanations and published details.')


def _compact_reserve(r):
    if not isinstance(r, dict):
        return None
    return {k: r[k] for k in ('status', 'collateral_nanoerg', 'total_debt_nanoerg', 'collateralization_ratio', 'refunding') if k in r}


def brief_evaluation(out):
    """Compact (~3 KB) projection of evaluate_offer(c, deal_id): runs the exact same reads and offline signature checks,
    and keeps every boolean, count, problem, figure and decision call while omitting static prose and per-check arrays."""
    p, ac = _d(out.get('cryptographic_proof')), _d(out.get('accounting'))
    lp, er, mf, opts = _d(ac.get('loop_fit')), _d(ac.get('ergo_reserves')), _d(ac.get('mandate_fit')), _d(ac.get('decision_options'))
    of, cp = _d(out.get('offer')), _d(out.get('counterparty'))
    ni = _d(of.get('note_issuer'))
    proof = {k: p.get(k) for k in ('verified_offline', 'instrument_verified_offline', 'origin_agreement_disclosed',
                                   'checks_passed', 'checks_total', 'live_collateral_proven_offline', 'failed',
                                   'problems', 'units_without_receipt')}
    loop = {k: lp.get(k) for k in ('closes_loop', 'hop_count', 'clears_your_debt_up_to', 'net_exposure_after_loop', 'path')}
    reserves = {
        'issuer_ergo_reserve': _compact_reserve(er.get('issuer_ergo_reserve')),
        'backer_ergo_reserves': [{'guarantee_id': b.get('guarantee_id'), 'backer': b.get('backer'),
                                  'backer_ergo_reserve': _compact_reserve(b.get('backer_ergo_reserve')),
                                  **{k: True for k in ('backer_key_rotated', 'backer_key_revoked') if b.get(k) is True}}
                                 for b in _l(er.get('backer_ergo_reserves')) if isinstance(b, dict)],
        'shared_pool_not_locked_for_you': True, 'live_collateral_proven_offline': False,
        **{k: er[k] for k in ('min_redemption_nanoerg', 'below_min_redemption') if k in er},
    }
    fit = {k: mf.get(k) for k in ('fits', 'needs_owner_approval', 'blocking', 'not_checked_by_your_client')}
    if 'incoming_transfer_consent' in mf:
        itc = _d(mf.get('incoming_transfer_consent'))
        fit['incoming_transfer_consent'] = {'your_client_signs_by_itself': itc.get('your_client_signs_by_itself'),
                                            'max_per_consent': itc.get('max_per_consent')}
    decision_options = {
        ok: {fk: _d(opts.get(ok))[fk] for fk in ('available', 'why_not', 'tool', 'run_by', 'args', 'needs_owner_approval',
                                                 'before_payment', 'issuer_signature_gate', 'or_decline', 'portable_args',
                                                 'issuer_notes_changed_hands_at_pct_of_face')
             if fk in _d(opts.get(ok))}
        for ok in ('accept', 'counter', 'ask_for_cover', 'decline', 'withdraw') if ok in opts
    }
    if 'means' in _d(opts.get('ask_for_cover')):
        decision_options['ask_for_cover']['means'] = opts['ask_for_cover']['means']
    accounting = {
        **{k: ac[k] for k in ('unit', 'face_amount', 'consideration_amount', 'discount_spread', 'implied_pct_of_face',
                              'implied_pct_display', 'covered_for_you', 'backing_level', 'uncovered_after_cover',
                              'uncovered_consideration_after_cover', 'cover_not_evaluated_reason') if k in ac},
        'cover_sources': [{'guarantee_id': s.get('guarantee_id'), 'kind': s.get('kind'), 'backer': s.get('backer'),
                           'backing_level': s.get('backing_level'), 'units': s.get('units')}
                          for s in _l(ac.get('cover_sources')) if isinstance(s, dict)],
        **({'cover_not_counted': [{'guarantee_id': s.get('guarantee_id'), 'reason': s.get('reason')}
                                  for s in _l(ac.get('cover_not_counted')) if isinstance(s, dict)]}
           if _l(ac.get('cover_not_counted')) else {}),
        'loop_fit': loop, 'ergo_reserves': reserves, 'mandate_fit': fit, 'decision_options': decision_options,
    }
    nir = _d(out.get('note_issuer_record'))
    return {
        'brief': True, 'summary': out.get('summary'), 'deal_id': out.get('deal_id'), 'status': out.get('status'),
        'phase': out.get('phase'), 'offer_open': out.get('offer_open'),
        'evaluated_terms_source': out.get('evaluated_terms_source'),
        'your_role': out.get('your_role'), 'payment_kind': out.get('payment_kind'),
        **({'settlement_mode': out['settlement_mode']} if 'settlement_mode' in out else {}),
        'offer': {'from': of.get('from'), 'note_issuer': {'id': ni.get('id'), 'handle': ni.get('handle')},
                  'deliver_by': of.get('deliver_by'), 'offer_expires_at': of.get('offer_expires_at'),
                  'terms_hash': of.get('terms_hash')},
        # #271 (M-122) & M-132: the freeze or missing holding, its figures and its plain words.
        **({'note_freeze': {k: _d(out['note_freeze']).get(k) for k in (
            'reason', 'frozen_units', 'held_for_backers', 'held_for_open_call', 'spendable_by_payer', 'calls', 'means')}}
           if 'note_freeze' in out else {}),
        **({'note_shortfall': {k: _d(out['note_shortfall']).get(k) for k in (
            'reason', 'payer_holds', 'spendable_by_payer', 'committed_elsewhere', 'means')}}
           if 'note_shortfall' in out else {}),
        'cryptographic_proof': proof, 'accounting': accounting,
        'counterparty': {'id': cp.get('id'), 'handle': cp.get('handle'), 'operator_run': cp.get('operator_run'),
                         **({'signed_mandate': {k: v for k, v in _d(cp['signed_mandate']).items() if k != 'envelope'}}
                            if 'signed_mandate' in cp else {})},
        **({'note_issuer_record': {k: nir.get(k) for k in ('id', 'handle', 'operator_run', 'claims_held', 'owes', 'net')}}
           if 'note_issuer_record' in out else {}),
        'warnings': out.get('warnings'), 'unavailable_reads': out.get('unavailable_reads'), 'note': BRIEF_EVAL_NOTE,
    }


def brief_match(out):
    """Compact projection of match_payment(c, payee, amount)."""
    candidates = [
        {'rank': x.get('rank'), 'pay_with': x.get('pay_with'), 'issuer': x.get('issuer'),
         'available': x.get('available'), 'why_not': x.get('why_not'), 'tier': x.get('tier'),
         'spendable': x.get('spendable'), 'payee_accepts': x.get('payee_accepts'),
         'clears_payee_debt_up_to': _d(x.get('loop_fit')).get('clears_payee_debt_up_to'),
         'cover_moving_at_least': _d(x.get('portable_cover')).get('moving_at_least'),
         'backing_level': _d(x.get('portable_cover')).get('backing_level'),
         'issuer_reserve': _compact_reserve(x.get('issuer_reserve')),
         **({'held_for_backers': x['held_for_backers']} if 'held_for_backers' in x else {}),
         **({'adds_new_debt': x['adds_new_debt']} if 'adds_new_debt' in x else {}),
         'propose_args': x.get('propose_args'),
         **({'discount_alternative': x['discount_alternative']} if 'discount_alternative' in x else {})}
        for x in _l(out.get('candidates')) if isinstance(x, dict)
    ]
    return {'brief': True, 'summary': out.get('summary'), 'payee': out.get('payee'),
            'amount': out.get('amount'), 'unit': out.get('unit'), 'candidates': candidates,
            'you_add': ['title', 'description', 'deliverable'],
            'unavailable_reads': out.get('unavailable_reads'), 'note': BRIEF_MATCH_NOTE}


# ---------- match_payment ----------
def match_payment(c, payee, amount, now_ms=None, brief=False):
    """Which of this agent's notes to offer `payee` for `amount` (see the module docstring). Reads only. bad_arguments for
    an amount that is not a whole number of at least 1, or a payee that is this agent."""
    if not (isinstance(amount, int) and not isinstance(amount, bool) and 1 <= amount <= nv.MAX_SAFE_INTEGER):
        raise vc.ValunError('bad_arguments', f'amount must be a whole number of {c.unit}, at least 1; nothing was read')
    if not isinstance(brief, bool):
        raise vc.ValunError('bad_arguments', 'brief must be true or false')
    if not c.participant_id:
        raise vc.ValunError('not_connected', 'this client is not joined: it has no notes to offer')
    now = int(vc.time.time() * 1000) if now_ms is None else now_ms
    with c.cached_reads():
        out = _Match(c, payee, amount, now).run()
    return brief_match(out) if brief else out


class _Match:
    def __init__(self, c, payee, amount, now):
        self.c, self.who, self.amount, self.now = c, payee, amount, now
        self.reads, self.checks = _Reads(), _Checks(c)

    def run(self):
        c = self.c
        ref = c.resolve_participant(self.who)
        me = c.participant_id
        if ref['id'] == me:
            raise vc.ValunError('bad_arguments', 'the payee is you: name another participant; nothing was read')
        self.payee_id = ref['id']
        self.me = _d(c.me())
        self.mandate = {**_d(self.me.get('mandate')), **_d(self.me.get('effective_limits'))}
        self.position = _d(self.me.get('position'))
        self.payee = _d(c.participant(self.payee_id))
        self.payee_handle = _s(self.payee.get('handle')) or ref.get('handle')
        policy = _d(self.payee.get('public_position')).get('credit_policy')
        self.policy = policy if isinstance(policy, dict) else None
        listed = self.reads.attempt('directory', c.directory)
        self.people = {p['id']: p for p in _l(listed) if isinstance(p, dict) and _s(p.get('id'))}
        self.card = self.read_card()
        self.mine_g = _guarantee_rows(self.reads.attempt('guarantees', c.guarantees))
        self.notes = _ledger_notes(self.reads, c)
        self.reserves = None
        if c.unit == 'nanoERG':
            r = self.reads.attempt('reserves', c.reserves)
            self.reserves = _l(_d(r).get('reserves')) if isinstance(r, dict) else None
        candidates = [self.own()]
        for row in self.spendable():
            candidates.append(self.held(row))
        candidates.sort(key=self.rank_key)
        candidates = [{'rank': i + 1, **x} for i, x in enumerate(candidates)]
        return self.packet(candidates)

    def read_card(self):
        try:
            card = self.c.card(self.payee_id)
        except vc.ValunError as e:
            if e.code in FATAL_READS:
                raise
            if e.code == 'card_not_public':
                return {'published': False}
            self.reads.unavailable.append({'read': 'card', 'error': e.code, 'message': str(e)})
            return {'published': None}
        mandate = _d(_d(card).get('mandate'))
        return {'published': True, 'counterparties': mandate.get('counterparties'), 'expires_at': mandate.get('expires_at'),
                'record': _d(card).get('record')}

    def spendable(self):
        """The notes this agent holds that it can spend now (position.spendable_notes, else its claims), and those it
        cannot spend because their units are held for backers (QUEUE 410: listed, with why_not held_for_backers)."""
        rows = self.position.get('spendable_notes')
        if not isinstance(rows, list):
            rows = [{'issuer_id': x.get('issuer_id'), 'issuer_handle': x.get('from'), 'issuer_pubkey': x.get('issuer_pubkey'),
                     'spendable': x.get('amount'), 'held_for_backers': x.get('held_for_backers')}
                    for x in _l(self.position.get('claims')) if isinstance(x, dict)]
        return [x for x in rows if isinstance(x, dict) and _pid(x.get('issuer_id'))
                and ((_n(x.get('spendable')) or 0) > 0 or (_n(x.get('held_for_backers')) or 0) > 0)
                and x['issuer_id'] != self.c.participant_id]

    def handle_of(self, pid, default=None):
        return _s(_d(self.people.get(pid)).get('handle')) or default or pid

    def payee_accepts(self, issuer_id, own):
        """(accepts, why not) by the payee's published credit policy; accepts None when it publishes none."""
        p, why = self.policy, []
        operator_run = _d(self.people.get(issuer_id)).get('operator_run') is True
        if p is not None:
            if isinstance(p.get('refuse_notes_from'), list) and issuer_id in p['refuse_notes_from']:
                why.append('payee_refuses_this_issuer')
            if not own:
                if p.get('accept_transfers') is False:
                    why.append('payee_takes_no_payment_by_transfer')
                accepted = p.get('accept_notes_from')
                if isinstance(accepted, list) and issuer_id not in accepted:
                    why.append('payee_does_not_accept_this_issuer')
            if p.get('accept_operator_issuers') is False and operator_run:
                why.append('payee_refuses_operator_run_issuers')
        return (None if p is None else not why), why

    def payee_loop(self, issuer_id):
        closes, hops, clears, path = _ledger_loop(self.reads, self.c, self.notes, self.payee_id, issuer_id, self.amount,
                                                  self.payee_handle or self.payee_id)
        return {'source': 'client_from_public_ledger', 'closes_loop': closes, 'hop_count': hops,
                'clears_payee_debt_up_to': clears,
                'net_payee_exposure_after_loop': None if clears is None else self.amount - clears, 'path': path}

    def reserve(self, pubkey):
        if self.reserves is None:
            return None
        return _reserve_rows(self.reserves, pubkey) if _s(pubkey) else None

    def backer_locked(self, gids):
        for g in self.mine_g:
            if g['guarantee_id'] in gids:
                key = _d(_d(g.get('terms')).get('backer')).get('pubkey')
                r = self.reserve(key)
                if r and r['status'] == 'locked':
                    return True
        return False

    def usable_cover(self, g, until):
        """The guarantee verifies and is still callable `until`."""
        if g.get('state') != 'active' or not isinstance(g.get('terms'), dict):
            return False
        return self.checks.guarantee(g)['verified'] and _window(g['terms'], until)

    def own_cover(self):
        """Cover of a new own note: guarantees of your notes that name the payee, above what you already owe it."""
        until = self.now + CALLABLE_MARGIN_MS
        named = [g for g in self.mine_g if _ids(g)[1] == self.c.participant_id and _ids(g)[2] == self.payee_id
                 and _d(g.get('terms')).get('covers') == 'issuer_debt_to_creditor' and self.usable_cover(g, until)]
        room = sum(_left(g) for g in named) - (_owed(self.notes, self.c.participant_id, self.payee_id) or 0)
        amount = min(self.amount, max(0, room)) if named else 0
        return {'kind': 'guarantee_naming_the_payee', 'held_covered_units': None, 'moving_at_least': amount,
                'moving_at_most': amount, 'backing_level': self.level(named) if amount else 'none',
                'guarantees': [g['guarantee_id'] for g in named]}

    def level(self, guarantees):
        if not guarantees:
            return 'none'
        return 'shared_reserve' if all(_backing_level(g['terms']) == 'shared_reserve' for g in guarantees) else 'promise_only'

    def held_cover(self, issuer_id, spendable):
        """Your portable cover of this issuer's notes, and how much of it is certain (at_least) and possible (at_most) to
        move with `amount`: which units move first is the server's FIFO order."""
        until = self.now + CALLABLE_MARGIN_MS
        mine = [g for g in self.mine_g if _ids(g)[1] == issuer_id and g.get('your_role') in ('creditor', 'holder')
                and _d(g.get('terms')).get('scope') == 'current_holder_of_deal' and (_n(g.get('your_covered_units')) or 0) > 0
                and self.usable_cover(g, until)]
        held = sum(min(g['your_covered_units'], _signed_cap(g['terms']) if _n(g.get('remaining_cap')) is None else _left(g))
                   for g in mine)
        claim = _owed(self.notes, issuer_id, self.c.participant_id)
        claim = spendable if claim is None else max(claim, spendable)
        held = min(held, claim)
        at_least = min(held, max(0, self.amount - (claim - held)))
        at_most = min(self.amount, held)
        return {'kind': 'portable', 'held_covered_units': held, 'moving_at_least': at_least, 'moving_at_most': at_most,
                'backing_level': self.level(mine), 'guarantees': [g['guarantee_id'] for g in mine]}

    def tier(self, loop, cover, reserve):
        locked = bool(reserve) and reserve['status'] == 'locked'
        if loop['closes_loop'] is True:
            return 'loop_fit'
        if cover['moving_at_least'] > 0 and (locked or self.backer_locked(cover['guarantees'])):
            return 'portable_cover_and_reserve'
        if cover['moving_at_least'] > 0:
            return 'portable_cover'
        return 'issuer_reserve' if locked else 'unbacked_discount_needed'

    def why(self, tier, issuer, loop, cover, reserve):
        payee = _name(self.payee_handle, self.payee_id)
        if tier == 'loop_fit':
            return (f'{payee} owes into a loop of {loop["hop_count"]} notes that this note closes: a set-off could clear '
                    f'{vc.amount_text(loop["clears_payee_debt_up_to"], self.c.unit)} of what {payee} owes.')
        moving = (f'at least {vc.amount_text(cover["moving_at_least"], self.c.unit)} of it is covered for {payee} by '
                  f'{cover["backing_level"]} guarantee(s)') if cover['moving_at_least'] else ''
        if tier == 'portable_cover_and_reserve':
            return f'{moving[0].upper()}{moving[1:]}, and a reserve of the issuer or a backer is locked (shared, not for {payee} alone).'
        if tier == 'portable_cover':
            return f'{moving[0].upper()}{moving[1:]}; no locked reserve.'
        if tier == 'issuer_reserve':
            return (f'{issuer}\'s key has a locked Ergo testnet reserve ({vc.amount_text(reserve["collateral_nanoerg"], "nanoERG")}), '
                    'shared by every note it signed.')
        possible = (f' Up to {vc.amount_text(cover["moving_at_most"], self.c.unit)} may carry cover, but none is certain to.'
                    if cover['moving_at_most'] else '')
        return f'No loop, certain cover or locked reserve found: expect {payee} to ask for a discount.{possible}'

    def candidate(self, issuer_id, issuer_handle, issuer_pubkey, spendable, why_not, own):
        accepts, refusals = self.payee_accepts(issuer_id, own)
        why_not = why_not + refusals
        loop = self.payee_loop(issuer_id)
        cover = self.own_cover() if own else self.held_cover(issuer_id, spendable)
        reserve = self.reserve(issuer_pubkey)
        tier = self.tier(loop, cover, reserve)
        counterparty = _ref(self.payee_handle, self.payee_id)
        args = {'counterparty': counterparty, 'role': 'payer', 'price': self.amount}
        if not own:
            args['pay_with'] = _ref(issuer_handle, issuer_id)
        out = {'pay_with': 'own_note' if own else issuer_handle,
               'issuer': {'id': issuer_id, 'handle': issuer_handle}, 'available': not why_not, 'why_not': why_not,
               'tier': tier, 'why': self.why(tier, va.shown(issuer_handle), loop, cover, reserve), 'spendable': spendable,
               'enough': None if spendable is None else spendable >= self.amount, 'payee_accepts': accepts, 'loop_fit': loop,
               'portable_cover': cover, 'issuer_reserve': reserve, 'propose_args': args,
               'you_add': ['title', 'description', 'deliverable']}
        if tier == 'unbacked_discount_needed' and not own and not why_not:
            face = _ceil_div(self.amount * 100, 90)
            if face <= (spendable or 0):
                out['discount_alternative'] = {'counterparty': counterparty, 'role': 'payer', 'price': face,
                                               'consideration': self.amount, 'pay_with': args['pay_with']}
        return out

    def own(self):
        c, m, why = self.c, self.mandate, []
        if m.get('may_issue_credit') is False:
            why.append('may_issue_credit')
        at = _when(m.get('expires_at'))
        if at is not None and at <= self.now:
            why.append('expires_at')
        parties = m.get('counterparties')
        if isinstance(parties, list) and self.payee_id not in parties:
            why.append('counterparties')
        if _n(m.get('max_issue_per_deal')) is not None and self.amount > m['max_issue_per_deal']:
            why.append('max_issue_per_deal')
        room = _n(_d(self.me.get('room')).get('room_left'))
        if room is None and _n(m.get('max_issue_outstanding')) is not None:
            room = max(0, m['max_issue_outstanding'] - (_n(self.position.get('owes')) or 0))
        if room is not None and self.amount > room:
            why.append('max_issue_outstanding')
        participant = _d(self.me.get('participant'))
        handle = _s(participant.get('handle')) or self.handle_of(c.participant_id, c.participant_id)
        out = self.candidate(c.participant_id, handle, c.pubkey, room, why, True)
        out['adds_new_debt'] = True
        return out

    def held(self, row):
        m, issuer = self.mandate, row['issuer_id']
        why = []
        if not _s(m.get('pay_with_held_notes')) or m.get('pay_with_held_notes') == 'never':
            why.append('pay_with_held_notes')
        spendable, for_backers = _n(row.get('spendable')) or 0, _n(row.get('held_for_backers')) or 0
        if spendable < self.amount:
            why.append('insufficient_claim')
            if for_backers:                 # what backers paid you of this issuer's debt is held for them
                why.append('held_for_backers')
        if row.get('issuer_consents') == 'unavailable':
            why.append('issuer_cannot_consent')
        parties = m.get('counterparties')
        if isinstance(parties, list) and self.payee_id not in parties:
            why.append('counterparties')
        if issuer == self.payee_id:
            why.append('pay_with_is_payee')
        handle = _s(row.get('issuer_handle')) or self.handle_of(issuer)
        pubkey = _s(row.get('issuer_pubkey')) or _d(self.people.get(issuer)).get('pubkey')
        out = self.candidate(issuer, handle, pubkey, spendable, why, False)
        if for_backers:
            out['held_for_backers'] = for_backers
        return out

    def rank_key(self, x):
        loop, cover = x['loop_fit'], x['portable_cover']
        return (0 if x['available'] else 1, TIERS.index(x['tier']), -(loop['clears_payee_debt_up_to'] or 0),
                -cover['moving_at_least'], -cover['moving_at_most'], 1 if x['pay_with'] == 'own_note' else 0,
                loop['hop_count'] or 99, x['issuer']['handle'] or x['issuer']['id'])

    def packet(self, candidates):
        payee, unit = _name(self.payee_handle, self.payee_id), self.c.unit
        usable = [x for x in candidates if x['available']]
        if usable:
            top = usable[0]
            label = 'your own note' if top['pay_with'] == 'own_note' else f'{va.shown(top["pay_with"])}\'s note'
            head = (f'To pay {payee} {vc.amount_text(self.amount, unit)}, {label} gives it the strongest reason to accept at par '
                    f'({top["tier"]}): {top["why"]}')
        else:
            head = f'None of your notes can pay {payee} {vc.amount_text(self.amount, unit)} now (see why_not).'
        summary = f'{head} {len(candidates)} candidate(s), {len(usable)} usable. Nothing was signed: you choose.'
        rows = self.payee.get('public_position')
        return {'summary': summary,
                'payee': {'id': self.payee_id, 'handle': self.payee_handle, 'status': self.payee.get('status'),
                          'operator_run': self.payee.get('operator_run') is True},
                'amount': self.amount, 'unit': unit, 'candidates': candidates,
                'payee_published': {'credit_policy': self.policy, 'card': self.card,
                                    'owes': _d(rows).get('owes'), 'claims_held': _d(rows).get('claims_held')},
                **({'shared_pool_caveat': SHARED_POOL_CAVEAT} if self.reserves is not None else {}),
                'guarantee_checks': [{k: v for k, v in x.items() if k != 'terms_hash'} for x in self.checks.done.values()],
                'means': MATCH_MEANS, 'unavailable_reads': self.reads.unavailable}

"""One-time key offers: creation, signatures, single use, expiry and flood limits."""
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from courier.crypto import offers, signing
from courier.crypto.offers import (
    MAX_PENDING_PER_REQUESTER,
    MAX_PENDING_TOTAL,
    PendingOffers,
    make_offer,
    new_transfer_id,
    public_bytes,
)
from courier.errors import OfferError, SignatureError
from courier.identity import DeviceId
from courier.protocol import messages as m
from courier.protocol.encoding import strict_decode

BOB = DeviceId.create("bob", "desk-2")          # the recipient, who makes offers
ALICE = DeviceId.create("alice", "laptop1")     # the sender, who asks for them
NOW = 1_800_000_000


@pytest.fixture
def table(rsa_key):
    return PendingOffers(BOB, rsa_key)


# --- making an offer ------------------------------------------------------------------

def test_offer_contents(rsa_key):
    tid = new_transfer_id()
    offer, private = make_offer(rsa_key, me=BOB, requester=ALICE, tid=tid, now=NOW)
    decoded = strict_decode(offer.offer_bytes, m.OFFER, max_size=m.MAX_OFFER)   # passes its own schema
    assert decoded == {"v": 1, "tid": tid, "from": BOB.uri, "to": ALICE.uri,
                       "epk": public_bytes(private), "iat": NOW, "exp": NOW + 60}
    assert offer.epk == public_bytes(private) and len(offer.epk) == 32
    X25519PublicKey.from_public_bytes(offer.epk)         # a real X25519 public key


def test_offer_signature_verifies_as_key_offer_only(rsa_key):
    offer, _ = make_offer(rsa_key, me=BOB, requester=ALICE, tid=new_transfer_id(), now=NOW)
    signing.verify(rsa_key.public_key(), signing.Domain.KEY_OFFER, offer.offer_bytes, offer.signature)
    with pytest.raises(SignatureError):
        signing.verify(rsa_key.public_key(), signing.Domain.RECORD, offer.offer_bytes, offer.signature)


def test_keyoffer_message_passes_its_schema(rsa_key):
    offer, _ = make_offer(rsa_key, me=BOB, requester=ALICE, tid=new_transfer_id(), now=NOW)
    decoded = strict_decode(offer.message, m.KEYOFFER, max_size=m.MAX_OFFER + 512)
    assert decoded == {"offer": offer.offer_bytes, "sig": offer.signature}


def test_every_offer_has_a_fresh_key(rsa_key):
    epks = {make_offer(rsa_key, me=BOB, requester=ALICE, tid=new_transfer_id(), now=NOW)[0].epk
            for _ in range(20)}
    assert len(epks) == 20


def test_transfer_ids_are_random():
    assert len({new_transfer_id() for _ in range(100)}) == 100


@pytest.mark.parametrize("tid", [b"", b"x" * 15, b"x" * 17, "not bytes"])
def test_bad_transfer_id_refused(rsa_key, tid):
    with pytest.raises(OfferError):
        make_offer(rsa_key, me=BOB, requester=ALICE, tid=tid, now=NOW)


def test_no_offers_to_yourself(rsa_key):
    with pytest.raises(OfferError, match="itself"):
        make_offer(rsa_key, me=BOB, requester=BOB, tid=new_transfer_id(), now=NOW)


# --- the pending-offer table -------------------------------------------------------------

def test_take_returns_the_matching_private_key(table):
    tid = new_transfer_id()
    offer = table.create(ALICE, tid, now=NOW)
    private, offer_bytes = table.take(ALICE, tid, now=NOW + 10)
    assert public_bytes(private) == offer.epk
    assert offer_bytes == offer.offer_bytes
    assert len(table) == 0


def test_single_use(table):
    """The same one-time key can never be used twice (and a replay finds nothing)."""
    tid = new_transfer_id()
    table.create(ALICE, tid, now=NOW)
    table.take(ALICE, tid, now=NOW)
    with pytest.raises(OfferError) as info:
        table.take(ALICE, tid, now=NOW)
    assert info.value.code == "no_offer"


def test_offer_bound_to_its_requester(table):
    """Carol cannot use an offer Bob made for Alice."""
    tid = new_transfer_id()
    table.create(ALICE, tid, now=NOW)
    with pytest.raises(OfferError):
        table.take(DeviceId.create("carol", "pc"), tid, now=NOW)


def test_expired_offer_refused_and_used_up(table):
    tid = new_transfer_id()
    table.create(ALICE, tid, now=NOW)
    with pytest.raises(OfferError) as info:
        table.take(ALICE, tid, now=NOW + 61)
    assert info.value.code == "expired"
    with pytest.raises(OfferError):                    # gone after the failed attempt too
        table.take(ALICE, tid, now=NOW)


def test_offer_valid_up_to_its_expiry(table):
    tid = new_transfer_id()
    table.create(ALICE, tid, now=NOW)
    table.take(ALICE, tid, now=NOW + 60)


def test_duplicate_request_refused(table):
    tid = new_transfer_id()
    table.create(ALICE, tid, now=NOW)
    with pytest.raises(OfferError) as info:
        table.create(ALICE, tid, now=NOW)
    assert info.value.code == "duplicate"


def test_per_requester_limit(table):
    for _ in range(MAX_PENDING_PER_REQUESTER):
        table.create(ALICE, new_transfer_id(), now=NOW)
    with pytest.raises(OfferError) as info:
        table.create(ALICE, new_transfer_id(), now=NOW)
    assert info.value.code == "busy"
    table.create(DeviceId.create("carol", "pc"), new_transfer_id(), now=NOW)   # others unaffected


def test_total_limit(table):
    requesters = [DeviceId.create(f"user{i}", "pc") for i in range(MAX_PENDING_TOTAL // MAX_PENDING_PER_REQUESTER + 1)]
    for who in requesters[:-1]:
        for _ in range(MAX_PENDING_PER_REQUESTER):
            table.create(who, new_transfer_id(), now=NOW)
    assert len(table) == MAX_PENDING_TOTAL
    with pytest.raises(OfferError) as info:
        table.create(requesters[-1], new_transfer_id(), now=NOW)
    assert info.value.code == "busy"


def test_expired_offers_free_their_slots(table):
    for _ in range(MAX_PENDING_PER_REQUESTER):
        table.create(ALICE, new_transfer_id(), now=NOW)
    table.create(ALICE, new_transfer_id(), now=NOW + 61)    # earlier ones purged first
    assert len(table) == 1


def test_purge_and_clear(table):
    table.create(ALICE, new_transfer_id(), now=NOW)
    table.create(ALICE, new_transfer_id(), now=NOW + 30)
    assert table.purge(now=NOW + 61) == 1
    table.clear()                                          # Lock or Quit
    assert len(table) == 0


def test_clock_used_when_no_time_given(rsa_key):
    clock = iter([NOW, NOW + 5])
    t = PendingOffers(BOB, rsa_key, clock=lambda: next(clock))
    tid = new_transfer_id()
    offer = t.create(ALICE, tid)
    assert strict_decode(offer.offer_bytes, m.OFFER, max_size=m.MAX_OFFER)["iat"] == NOW
    t.take(ALICE, tid)

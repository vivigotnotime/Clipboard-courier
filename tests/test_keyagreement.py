"""The sender's offer checks, and X25519 + HKDF key agreement.

Roles: alice/laptop1 (from the `pki` fixture, with real CA-issued certificates)
is the RECIPIENT and makes offers; bob is the SENDER who checks them.
In the fixture, alice's TLS key is `rsa_key` and her signing key is `other_rsa_key`.
"""
import datetime
import hashlib

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ca.revocation import revoke
from courier.crypto import signing
from courier.crypto.keyagreement import CEK_INFO, derive_cek, recipient_agree, sender_agree
from courier.crypto.offers import PendingOffers, check_offer, make_offer, new_transfer_id, public_bytes
from courier.errors import KeyAgreementError, OfferError
from courier.identity import DeviceId
from courier.pki.purposes import KeyPurpose
from courier.protocol.encoding import canonical_dumps

BOB = DeviceId.create("bob", "desk-2")
CAROL = DeviceId.create("carol", "pc")


def _now(pki):
    return int(pki.now.timestamp())


def _offer(pki, other_rsa_key, *, tid=None, me=None, requester=BOB, now=None):
    tid = tid or new_transfer_id()
    offer, private = make_offer(other_rsa_key, me=me or pki.device, requester=requester,
                                tid=tid, now=now if now is not None else _now(pki))
    return tid, offer, private


def _check(pki, message, tid, *, recipient=None, cert=None, crl=None, now=None, me=BOB):
    return check_offer(message, tid=tid, me=me, recipient=recipient or pki.device,
                       recipient_cert=cert or pki.certs[KeyPurpose.SIGNING],
                       ca_cert=pki.ca.cert, crl=crl or pki.crl,
                       now=now if now is not None else _now(pki))


def _code(fn):
    with pytest.raises(OfferError) as info:
        fn()
    return info.value.code


def _resigned(pki, key, offer_fields, domain=signing.Domain.KEY_OFFER):
    """Build a KEYOFFER from raw fields, signed by `key` with `domain`."""
    offer_bytes = canonical_dumps(offer_fields)
    return canonical_dumps({"offer": offer_bytes, "sig": signing.sign(key, domain, offer_bytes)})


# --- accepting a good offer ----------------------------------------------------------------

def test_good_offer_accepted(pki, other_rsa_key):
    tid, offer, private = _offer(pki, other_rsa_key)
    verified = _check(pki, offer.message, tid)
    assert verified.epk == public_bytes(private)
    assert verified.offer_bytes == offer.offer_bytes
    assert verified.recipient == pki.device


# --- attacks on the offer -------------------------------------------------------------------

def test_relay_swaps_the_offered_key(pki, other_rsa_key):
    """Man-in-the-middle: the relay puts its own X25519 key in, keeping Alice's signature."""
    tid, offer, _ = _offer(pki, other_rsa_key)
    fields = cbor2.loads(offer.offer_bytes)
    fields["epk"] = public_bytes(X25519PrivateKey.generate())        # the relay's own key
    forged = canonical_dumps({"offer": canonical_dumps(fields), "sig": offer.signature})
    assert _code(lambda: _check(pki, forged, tid)) == "bad_signature"


def test_offer_signed_with_the_tls_key(pki, rsa_key):
    """Key separation: Alice's TLS key is not her signing key."""
    tid = new_transfer_id()
    msg = _resigned(pki, rsa_key, {"v": 1, "tid": tid, "from": pki.device.uri, "to": BOB.uri,
                                   "epk": bytes(32), "iat": _now(pki), "exp": _now(pki) + 60})
    assert _code(lambda: _check(pki, msg, tid)) == "bad_signature"


def test_record_signature_not_accepted_as_offer(pki, other_rsa_key):
    """Domain separation: right key, right bytes, but signed as a record."""
    tid = new_transfer_id()
    fields = {"v": 1, "tid": tid, "from": pki.device.uri, "to": BOB.uri,
              "epk": bytes(32), "iat": _now(pki), "exp": _now(pki) + 60}
    msg = _resigned(pki, other_rsa_key, fields, domain=signing.Domain.RECORD)
    assert _code(lambda: _check(pki, msg, tid)) == "bad_signature"


def test_tls_certificate_instead_of_signing_certificate(pki, other_rsa_key):
    tid, offer, _ = _offer(pki, other_rsa_key)
    assert _code(lambda: _check(pki, offer.message, tid, cert=pki.certs[KeyPurpose.TLS])) == "bad_cert"


def test_genuine_certificate_for_the_wrong_device(pki, other_rsa_key):
    """We asked Carol; the relay answers with a real offer from Alice, relabelled as Carol."""
    tid = new_transfer_id()
    msg = _resigned(pki, other_rsa_key, {"v": 1, "tid": tid, "from": CAROL.uri, "to": BOB.uri,
                                         "epk": bytes(32), "iat": _now(pki), "exp": _now(pki) + 60})
    assert _code(lambda: _check(pki, msg, tid, recipient=CAROL)) == "bad_cert"


def test_offer_from_a_different_device_than_asked(pki, other_rsa_key):
    tid, offer, _ = _offer(pki, other_rsa_key)
    assert _code(lambda: _check(pki, offer.message, tid, recipient=CAROL)) == "wrong_sender"


def test_offer_for_another_transfer(pki, other_rsa_key):
    _, offer, _ = _offer(pki, other_rsa_key)
    assert _code(lambda: _check(pki, offer.message, new_transfer_id())) == "wrong_tid"


def test_offer_meant_for_someone_else(pki, other_rsa_key):
    """An offer Alice made for Carol, passed to Bob by the relay."""
    tid, offer, _ = _offer(pki, other_rsa_key, requester=CAROL)
    assert _code(lambda: _check(pki, offer.message, tid)) == "not_for_me"


def test_expired_offer(pki, other_rsa_key):
    tid, offer, _ = _offer(pki, other_rsa_key)
    assert _code(lambda: _check(pki, offer.message, tid, now=_now(pki) + 61)) == "expired"


def test_offer_from_the_future(pki, other_rsa_key):
    tid, offer, _ = _offer(pki, other_rsa_key, now=_now(pki) + 600)
    assert _code(lambda: _check(pki, offer.message, tid)) == "future"


def test_revoked_recipient(pki, other_rsa_key):
    _, crl = revoke(pki.ca, pki.device.uri, "keyCompromise", now=pki.now)
    tid, offer, _ = _offer(pki, other_rsa_key)
    assert _code(lambda: _check(pki, offer.message, tid, crl=crl)) == "bad_cert"


def test_stale_crl_blocks_the_transfer(pki, other_rsa_key):
    later = _now(pki) + 25 * 3600
    tid, offer, _ = _offer(pki, other_rsa_key, now=later)
    assert _code(lambda: _check(pki, offer.message, tid, now=later)) == "bad_cert"


@pytest.mark.parametrize("message", [b"", b"\xa0", b"garbage", canonical_dumps({"offer": b"x", "sig": b"y"})])
def test_malformed_offer(pki, message):
    assert _code(lambda: _check(pki, message, new_transfer_id())) == "malformed"


# --- key agreement ---------------------------------------------------------------------------

def test_both_sides_derive_the_same_key(pki, other_rsa_key):
    tid, offer, recipient_private = _offer(pki, other_rsa_key)
    verified = _check(pki, offer.message, tid)
    cek_sender, sender_epk = sender_agree(verified.epk, tid=tid, offer_bytes=verified.offer_bytes)
    cek_recipient = recipient_agree(recipient_private, sender_epk, tid=tid, offer_bytes=offer.offer_bytes)
    assert cek_sender == cek_recipient and len(cek_sender) == 32


def test_full_exchange_through_the_pending_table(pki, other_rsa_key):
    """KEYREQ -> KEYOFFER -> checks -> both sides derive -> the one-time key is gone."""
    table = PendingOffers(pki.device, other_rsa_key)
    tid = new_transfer_id()
    offer = table.create(BOB, tid, now=_now(pki))                     # recipient answers KEYREQ
    verified = _check(pki, offer.message, tid)                        # sender checks KEYOFFER
    cek_s, sender_epk = sender_agree(verified.epk, tid=tid, offer_bytes=verified.offer_bytes)
    private, offer_bytes = table.take(BOB, tid, now=_now(pki))        # envelope arrives
    assert recipient_agree(private, sender_epk, tid=tid, offer_bytes=offer_bytes) == cek_s
    with pytest.raises(OfferError):                                   # forward secrecy: no second go
        table.take(BOB, tid, now=_now(pki))


def test_derivation_format(pki, other_rsa_key):
    """Documents the exact HKDF inputs from the design notes."""
    tid, offer, recipient_private = _offer(pki, other_rsa_key)
    sender_private = X25519PrivateKey.generate()
    es = public_bytes(sender_private)
    shared = sender_private.exchange(X25519PublicKey.from_public_bytes(offer.epk))
    expected = HKDF(hashes.SHA256(), 32, salt=tid,
                    info=b"courier-cek-v1\x00" + hashlib.sha256(offer.offer_bytes).digest() + es).derive(shared)
    assert CEK_INFO == b"courier-cek-v1\x00"
    assert derive_cek(recipient_private, es, tid=tid, offer_bytes=offer.offer_bytes, sender_epk=es) == expected


def test_every_transfer_gets_a_different_key(pki, other_rsa_key):
    tid, offer, _ = _offer(pki, other_rsa_key)
    keys = {sender_agree(offer.epk, tid=tid, offer_bytes=offer.offer_bytes)[0] for _ in range(10)}
    assert len(keys) == 10                     # fresh sender key each time


@pytest.mark.parametrize("change", ["tid", "offer", "epk"])
def test_key_is_bound_to_the_exchange(pki, other_rsa_key, change):
    """Changing the transfer ID, the offer, or the claimed sender key changes the derived key."""
    tid, offer, recipient_private = _offer(pki, other_rsa_key)
    cek, es = sender_agree(offer.epk, tid=tid, offer_bytes=offer.offer_bytes)
    kwargs = dict(tid=tid, offer_bytes=offer.offer_bytes)
    if change == "tid":
        kwargs["tid"] = new_transfer_id()
    elif change == "offer":
        kwargs["offer_bytes"] = offer.offer_bytes + b"\x00"
    if change == "epk":
        other_es = sender_agree(offer.epk, tid=tid, offer_bytes=offer.offer_bytes)[1]
        derived = derive_cek(recipient_private, es, sender_epk=other_es, **kwargs)
    else:
        derived = recipient_agree(recipient_private, es, **kwargs)
    assert derived != cek


@pytest.mark.parametrize("bad", [bytes(32), (1).to_bytes(32, "little"), bytes(31), b""])
def test_low_order_and_malformed_keys_rejected(pki, other_rsa_key, bad):
    """A malicious peer's key that would force a zero secret, or a key of the wrong size,
    is refused on both sides."""
    tid, offer, recipient_private = _offer(pki, other_rsa_key)
    with pytest.raises(KeyAgreementError):           # recipient receiving a bad sender key
        derive_cek(recipient_private, bad, tid=tid, offer_bytes=offer.offer_bytes, sender_epk=bytes(32))
    with pytest.raises(KeyAgreementError):           # sender receiving a bad offered key
        sender_agree(bad, tid=tid, offer_bytes=offer.offer_bytes)

"""One-time key offers: the recipient's half of each transfer's key exchange (design notes, 6.3).

For every transfer, the recipient makes a brand-new X25519 key pair, signs the
public half and sends it to the sender (KEYOFFER). The private half is kept
ONLY in memory, in the pending-offer table, and is removed the moment it is
used or expires. Once it is gone, nothing the recipient keeps can decrypt that
transfer: this is where forward secrecy comes from.

    offer = { "v": 1, "tid": 16 bytes, "from": recipient ID, "to": sender ID,
              "epk": 32-byte X25519 public key, "iat": now, "exp": now + 60 }
    KEYOFFER = { "offer": canonical CBOR of offer,
                 "sig":   RSA-PSS over "courier-keyoffer-v1\\0" + offer }

The signature stops a malicious relay replacing the offered key with its own
(a man-in-the-middle). Binding "tid" and "to" means an offer is good for exactly
one transfer, from exactly one sender.

Limits stop a flood of key requests from using up memory: at most 8 pending
offers per requesting device and 64 in total, each living at most 60 seconds.

Python cannot guarantee that memory is wiped, so "deleted" means every reference
is dropped and the key object can no longer be reached by this program. That is
a documented limitation (design notes, section 12).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from courier.crypto import signing
from courier.errors import OfferError
from courier.identity import DeviceId
from courier.protocol import messages as m
from courier.protocol.encoding import canonical_dumps

MAX_PENDING_PER_REQUESTER = 8
MAX_PENDING_TOTAL = 64


def new_transfer_id() -> bytes:
    """A fresh random 128-bit transfer ID."""
    return os.urandom(m.TID_LEN)


def public_bytes(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass(frozen=True)
class KeyOffer:
    """An offer as sent: its exact bytes and signature, plus the encoded KEYOFFER message."""

    offer_bytes: bytes
    signature: bytes
    epk: bytes
    expires: int

    @property
    def message(self) -> bytes:
        """The KEYOFFER message body: canonical CBOR {"offer", "sig"}."""
        return canonical_dumps({"offer": self.offer_bytes, "sig": self.signature})


def make_offer(
    signing_key: rsa.RSAPrivateKey,
    *,
    me: DeviceId,
    requester: DeviceId,
    tid: bytes,
    now: int,
) -> tuple[KeyOffer, X25519PrivateKey]:
    """Create and sign a one-time key offer. Returns (the offer, its private key)."""
    if not isinstance(tid, bytes) or len(tid) != m.TID_LEN:
        raise OfferError("bad_tid", f"transfer ID must be {m.TID_LEN} bytes")
    if requester == me:
        raise OfferError("self", "a device cannot make a key offer to itself")
    private = X25519PrivateKey.generate()          # fresh for every offer, from the OS RNG
    epk = public_bytes(private)
    expires = now + m.OFFER_LIFETIME
    offer_bytes = canonical_dumps({
        "v": 1, "tid": tid, "from": me.uri, "to": requester.uri,
        "epk": epk, "iat": now, "exp": expires,
    })
    signature = signing.sign(signing_key, signing.Domain.KEY_OFFER, offer_bytes)
    return KeyOffer(offer_bytes, signature, epk, expires), private


@dataclass
class _Pending:
    private: X25519PrivateKey
    offer_bytes: bytes
    expires: int


class PendingOffers:
    """The recipient's in-memory table of offers it has made and not yet used.

    Keyed by (requesting device, transfer ID). Every offer is single use: take()
    removes it whatever happens next, so the same one-time key can never be used
    twice, and a replayed envelope finds nothing to decrypt with.
    """

    def __init__(self, me: DeviceId, signing_key: rsa.RSAPrivateKey, *, clock=time.time):
        self._me = me
        self._signing_key = signing_key
        self._clock = clock
        self._table: dict[tuple[str, bytes], _Pending] = {}

    def _now(self, now: int | None) -> int:
        return int(self._clock()) if now is None else now

    def __len__(self) -> int:
        return len(self._table)

    def purge(self, now: int | None = None) -> int:
        """Drop expired offers. Returns how many were dropped."""
        now = self._now(now)
        expired = [k for k, p in self._table.items() if p.expires < now]
        for k in expired:
            del self._table[k]
        return len(expired)

    def create(self, requester: DeviceId, tid: bytes, *, now: int | None = None) -> KeyOffer:
        """Answer a KEYREQ: make, remember and return a signed one-time key offer."""
        now = self._now(now)
        self.purge(now)
        key = (requester.uri, tid)
        if key in self._table:
            raise OfferError("duplicate", "an offer for this transfer is already pending")
        if sum(1 for (who, _) in self._table if who == requester.uri) >= MAX_PENDING_PER_REQUESTER:
            raise OfferError("busy", f"too many pending offers for {requester}")
        if len(self._table) >= MAX_PENDING_TOTAL:
            raise OfferError("busy", "too many pending offers")
        offer, private = make_offer(self._signing_key, me=self._me, requester=requester,
                                    tid=tid, now=now)
        self._table[key] = _Pending(private, offer.offer_bytes, offer.expires)
        return offer

    def take(self, requester: DeviceId, tid: bytes, *, now: int | None = None) -> tuple[X25519PrivateKey, bytes]:
        """Remove and return (private key, offer bytes) for an arriving envelope.

        The entry is removed BEFORE anything else is checked, so every attempt
        uses the offer up, even one that later fails to decrypt.
        """
        now = self._now(now)
        pending = self._table.pop((requester.uri, tid), None)
        if pending is None:
            raise OfferError("no_offer", "no pending key offer for this transfer")
        if pending.expires < now:
            raise OfferError("expired", "the key offer for this transfer has expired")
        return pending.private, pending.offer_bytes

    def clear(self) -> None:
        """Forget every pending offer (on Lock or Quit)."""
        self._table.clear()

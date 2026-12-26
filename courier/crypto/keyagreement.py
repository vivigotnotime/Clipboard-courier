"""X25519 key agreement and HKDF key derivation (design notes, section 6.4).

Both devices hold a one-time X25519 key pair for this transfer: the recipient's
(eR, ER) from its signed offer, and the sender's (eS, ES) made just now.
Diffie-Hellman lets each side compute the SAME 32-byte shared secret from its own
private key and the other's public key, without the secret ever being sent:

    sender:    ss = X25519(eS, ER)
    recipient: ss = X25519(eR, ES)

The raw shared secret is not used as a key directly. HKDF-SHA256 turns it into a
uniformly random 256-bit AES key, and binds that key to this exact exchange:

    cek = HKDF-SHA256(ikm  = ss,
                      salt = tid,
                      info = b"courier-cek-v1\\0" + SHA-256(offer_bytes) + ES,
                      length = 32)

So a key derived for one offer, one sender key or one transfer ID is useless
for any other. Each cek is used for exactly one transfer, so AES-GCM key and
nonce reuse cannot happen.

A malicious peer can send a "low-order" public key that forces the shared
secret to zero. The library refuses such keys (it raises ValueError, measured
on the installed version), and the result is also checked here as a second line.

Forward secrecy: the sender drops eS as soon as cek is derived, and the
recipient drops eR as soon as it is taken from the pending table. After that,
nothing either device keeps can recompute ss.
"""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from courier.crypto.offers import public_bytes
from courier.errors import KeyAgreementError
from courier.protocol import messages as m

CEK_INFO = b"courier-cek-v1\x00"
CEK_LEN = 32


def derive_cek(
    private: X25519PrivateKey,
    peer_public: bytes,
    *,
    tid: bytes,
    offer_bytes: bytes,
    sender_epk: bytes,
) -> bytes:
    """Compute the shared secret with the peer and derive this transfer's AES-256 key."""
    if len(tid) != m.TID_LEN or len(sender_epk) != m.EPK_LEN:
        raise KeyAgreementError("transfer ID or sender key has the wrong length")
    try:
        peer = X25519PublicKey.from_public_bytes(peer_public)
        shared = private.exchange(peer)
    except (ValueError, TypeError):
        raise KeyAgreementError("key agreement failed: invalid or low-order public key") from None
    if shared == bytes(len(shared)):            # second line of defence against low-order keys
        raise KeyAgreementError("key agreement produced an all-zero secret")
    info = CEK_INFO + hashlib.sha256(offer_bytes).digest() + sender_epk
    return HKDF(algorithm=hashes.SHA256(), length=CEK_LEN, salt=tid, info=info).derive(shared)


def sender_agree(recipient_epk: bytes, *, tid: bytes, offer_bytes: bytes) -> tuple[bytes, bytes]:
    """Sender side: make a one-time key, derive cek, forget the private key.

    Returns (cek, sender_epk). The sender's private key exists only inside this
    function, so it is dropped as soon as the key is derived.
    """
    private = X25519PrivateKey.generate()
    sender_epk = public_bytes(private)
    cek = derive_cek(private, recipient_epk, tid=tid, offer_bytes=offer_bytes, sender_epk=sender_epk)
    del private
    return cek, sender_epk


def recipient_agree(private: X25519PrivateKey, sender_epk: bytes, *, tid: bytes, offer_bytes: bytes) -> bytes:
    """Recipient side: derive cek from the offer's private key (taken from PendingOffers)."""
    return derive_cek(private, sender_epk, tid=tid, offer_bytes=offer_bytes, sender_epk=sender_epk)

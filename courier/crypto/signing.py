"""RSA-PSS signatures with domain separation (design notes, section 6.2).

A device's signing key signs more than one kind of message: key offers now,
transfer records next, and possibly receipts later. If all of them were signed
as plain bytes, a signature made for one kind could, with a carefully chosen
message, be passed off as a signature on another kind. Domain separation stops
that: every signature covers a fixed prefix naming the message type, followed by
the message bytes, so a key-offer signature can never verify as a record
signature, whatever the bytes are.

    signed bytes = b"courier-keyoffer-v1\\x00" + offer_bytes
    signed bytes = b"courier-record-v1\\x00"   + record_bytes

RSA-PSS (Probabilistic Signature Scheme) is the modern way to sign with RSA:
each signature mixes in fresh random salt, and it has a security proof that the
older PKCS#1 v1.5 scheme lacks. Parameters: SHA-256, MGF1-SHA256, 32-byte salt.
"""
from __future__ import annotations

import enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from courier.errors import SignatureError
from courier.storage.keystore import RSA_KEY_SIZE

SALT_LENGTH = 32
SIGNATURE_LENGTH = RSA_KEY_SIZE // 8          # 384 bytes for RSA-3072


class Domain(enum.Enum):
    """The kinds of message a device signs. The value is the prefix that is signed."""

    KEY_OFFER = b"courier-keyoffer-v1\x00"
    RECORD = b"courier-record-v1\x00"
    RECEIPT = b"courier-receipt-v1\x00"       # reserved for the optional signed receipts


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LENGTH)


def sign(key: rsa.RSAPrivateKey, domain: Domain, data: bytes) -> bytes:
    """Sign `data` as a message of kind `domain`."""
    if not isinstance(domain, Domain):
        raise TypeError("domain must be a signing.Domain")
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != RSA_KEY_SIZE:
        raise TypeError(f"signing key must be RSA-{RSA_KEY_SIZE}")
    return key.sign(domain.value + data, _pss(), hashes.SHA256())


def verify(public_key: rsa.RSAPublicKey, domain: Domain, data: bytes, signature: bytes) -> None:
    """Raise SignatureError unless `signature` is a valid `domain` signature on `data`.

    Only call this with a public key taken from a certificate that has passed
    the certificate check rule for signing.
    """
    if not isinstance(domain, Domain):
        raise TypeError("domain must be a signing.Domain")
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != RSA_KEY_SIZE:
        raise SignatureError(f"verification key must be RSA-{RSA_KEY_SIZE}")
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_LENGTH:
        raise SignatureError("signature has the wrong length")
    try:
        public_key.verify(signature, domain.value + data, _pss(), hashes.SHA256())
    except InvalidSignature:
        raise SignatureError("signature does not verify") from None

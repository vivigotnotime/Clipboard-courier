"""RSA-PSS signing with domain separation."""
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from courier.crypto.signing import SALT_LENGTH, SIGNATURE_LENGTH, Domain, sign, verify
from courier.errors import SignatureError

DATA = b"some canonical message bytes"


@pytest.mark.parametrize("domain", list(Domain))
def test_round_trip(rsa_key, domain):
    sig = sign(rsa_key, domain, DATA)
    assert len(sig) == SIGNATURE_LENGTH == 384
    verify(rsa_key.public_key(), domain, DATA, sig)


def test_domain_separation(rsa_key):
    """A key-offer signature is never accepted as a record signature, or the reverse."""
    offer_sig = sign(rsa_key, Domain.KEY_OFFER, DATA)
    with pytest.raises(SignatureError):
        verify(rsa_key.public_key(), Domain.RECORD, DATA, offer_sig)
    record_sig = sign(rsa_key, Domain.RECORD, DATA)
    with pytest.raises(SignatureError):
        verify(rsa_key.public_key(), Domain.KEY_OFFER, DATA, record_sig)


def test_prefix_cannot_be_moved_into_the_data(rsa_key):
    """Signing "courier-record-v1\\0" + X as an offer is not a record signature on X."""
    sneaky = Domain.RECORD.value + DATA
    sig = sign(rsa_key, Domain.KEY_OFFER, sneaky)
    with pytest.raises(SignatureError):
        verify(rsa_key.public_key(), Domain.RECORD, DATA, sig)


def test_signed_bytes_are_prefix_plus_data(rsa_key):
    """Documents the exact format: plain PSS over prefix + data, salt 32, SHA-256."""
    sig = sign(rsa_key, Domain.RECORD, DATA)
    rsa_key.public_key().verify(
        sig, b"courier-record-v1\x00" + DATA,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LENGTH), hashes.SHA256(),
    )


def test_altered_data_rejected(rsa_key):
    sig = sign(rsa_key, Domain.RECORD, DATA)
    with pytest.raises(SignatureError):
        verify(rsa_key.public_key(), Domain.RECORD, DATA + b"!", sig)


def test_altered_signature_rejected(rsa_key):
    sig = bytearray(sign(rsa_key, Domain.RECORD, DATA))
    sig[100] ^= 0x01
    with pytest.raises(SignatureError):
        verify(rsa_key.public_key(), Domain.RECORD, DATA, bytes(sig))


def test_wrong_key_rejected(rsa_key, other_rsa_key):
    sig = sign(rsa_key, Domain.RECORD, DATA)
    with pytest.raises(SignatureError):
        verify(other_rsa_key.public_key(), Domain.RECORD, DATA, sig)


def test_pss_is_randomised(rsa_key):
    """Fresh salt each time: two signatures on the same data differ, and both verify."""
    a, b = sign(rsa_key, Domain.RECORD, DATA), sign(rsa_key, Domain.RECORD, DATA)
    assert a != b
    for s in (a, b):
        verify(rsa_key.public_key(), Domain.RECORD, DATA, s)


def test_wrong_length_signature_rejected(rsa_key):
    with pytest.raises(SignatureError, match="length"):
        verify(rsa_key.public_key(), Domain.RECORD, DATA, b"\x00" * 100)


def test_domain_must_be_given_explicitly(rsa_key):
    with pytest.raises(TypeError):
        sign(rsa_key, b"courier-record-v1\x00", DATA)

"""The certificate check rule and CRL acceptance rule, attacked one condition at a time."""
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from ca import authority
from ca.authority import init_ca, load_ca
from ca.crl import publish_crl
from ca.database import CADatabase
from ca.authority import CAPaths
from ca.issuing import build_certificate
from courier.errors import ValidationError
from courier.identity import DeviceId
from courier.pki.purposes import KeyPurpose
from courier.pki.validation import check_certificate, check_crl, crl_is_fresh, crl_number

HOUR = datetime.timedelta(hours=1)
DAY = datetime.timedelta(days=1)
BOB = DeviceId.create("bob", "desk-2")


def _check(pki, cert=None, *, purpose=KeyPurpose.SIGNING, crl=None, device="alice", now=None):
    return check_certificate(
        cert or pki.certs[purpose], ca_cert=pki.ca.cert, purpose=purpose,
        crl=crl or pki.crl, device=pki.device if device == "alice" else device,
        now=now or pki.now,
    )


@pytest.fixture
def foreign_ca(tmp_path, monkeypatch, passphrase, other_rsa_key, pki):
    """A second CA with the SAME name as ours but a different key."""
    monkeypatch.setattr(authority, "generate_rsa_key", lambda: other_rsa_key)
    init_ca(tmp_path / "evil-ca", "Test CA", passphrase, now=pki.now - DAY)
    return load_ca(tmp_path / "evil-ca", passphrase)


# --- certificate check rule ---------------------------------------------------------

def test_valid_certificates_accepted(pki):
    for purpose in (KeyPurpose.TLS, KeyPurpose.SIGNING):
        assert _check(pki, purpose=purpose) == pki.device


def test_any_device_when_none_given(pki):
    assert _check(pki, device=None) == pki.device


def test_expired_rejected(pki):
    with pytest.raises(ValidationError, match="expired"):
        _check(pki, now=pki.now + 181 * DAY)


def test_not_yet_valid_rejected(pki):
    with pytest.raises(ValidationError, match="not valid yet"):
        _check(pki, now=pki.now - HOUR)


def test_small_clock_skew_tolerated(pki):
    # issued with not_before = now - 5 min; a clock 6 min slow is still within skew
    _check(pki, now=pki.now - datetime.timedelta(minutes=6))


def test_foreign_ca_rejected(pki, foreign_ca):
    """Same CA name, different key: the signature check catches it."""
    forged = build_certificate(foreign_ca, pki.device, KeyPurpose.SIGNING,
                               pki.certs[KeyPurpose.SIGNING].public_key(), now=pki.now, validity_days=30)
    with pytest.raises(ValidationError, match="does not verify"):
        _check(pki, forged)


def test_wrong_purpose_rejected(pki):
    """Key separation: the TLS certificate presented as a signing certificate."""
    with pytest.raises(ValidationError, match="profile|key usage|extended"):
        _check(pki, pki.certs[KeyPurpose.TLS], purpose=KeyPurpose.SIGNING)
    with pytest.raises(ValidationError):
        _check(pki, pki.certs[KeyPurpose.SIGNING], purpose=KeyPurpose.TLS)


def test_san_mismatch_rejected(pki):
    """A relay serving Alice's genuine certificate when Bob's was asked for."""
    with pytest.raises(ValidationError, match="belongs to"):
        _check(pki, device=BOB)


def test_revoked_rejected(pki):
    db = CADatabase.load(CAPaths(pki.ca.root).database)
    for row in db.issued:
        row.revoked_at, row.reason = int(pki.now.timestamp()), "keyCompromise"
    db.save()
    crl = publish_crl(pki.ca, now=pki.now)
    with pytest.raises(ValidationError, match="revoked"):
        _check(pki, crl=crl)


def test_stale_crl_fails_closed(pki):
    later = pki.now + 25 * HOUR                     # CRL valid for 24 h
    with pytest.raises(ValidationError, match="revocation information expired"):
        _check(pki, now=later)


def test_ca_certificate_as_device_certificate_rejected(pki):
    """The CA's own certificate is validly signed (by itself) but is not a device cert."""
    with pytest.raises(ValidationError):
        _check(pki, pki.ca.cert)


def test_certificate_without_san_rejected(pki):
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
            .issuer_name(pki.ca.cert.subject)
            .public_key(pki.certs[KeyPurpose.SIGNING].public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(pki.now - HOUR).not_valid_after(pki.now + DAY)
            .sign(pki.ca.key, hashes.SHA256()))
    with pytest.raises(ValidationError, match="identity"):
        _check(pki, cert)


# --- CRL acceptance rule ---------------------------------------------------------------

def test_crl_accepted(pki):
    assert check_crl(pki.crl, ca_cert=pki.ca.cert, now=pki.now) == 1
    assert crl_number(pki.crl) == 1
    assert crl_is_fresh(pki.crl, pki.now) and not crl_is_fresh(pki.crl, pki.now + 25 * HOUR)


def test_crl_from_foreign_ca_rejected(pki, foreign_ca):
    """Same issuer name, different key: the signature check catches it."""
    forged = publish_crl(foreign_ca, now=pki.now)
    with pytest.raises(ValidationError, match="signature"):
        check_crl(forged, ca_cert=pki.ca.cert, now=pki.now)


def test_crl_rollback_rejected(pki):
    newer = publish_crl(pki.ca, now=pki.now)       # number 2
    assert check_crl(newer, ca_cert=pki.ca.cert, now=pki.now, previous_number=1) == 2
    with pytest.raises(ValidationError, match="rollback"):
        check_crl(pki.crl, ca_cert=pki.ca.cert, now=pki.now, previous_number=2)


def test_same_crl_again_accepted(pki):
    der = pki.crl.public_bytes(serialization.Encoding.DER)
    assert check_crl(pki.crl, ca_cert=pki.ca.cert, now=pki.now, previous_number=1, previous_der=der) == 1


def test_different_crl_with_same_number_rejected(pki):
    other = publish_crl(pki.ca, now=pki.now)       # number 2 ...
    der_other = other.public_bytes(serialization.Encoding.DER)
    with pytest.raises(ValidationError, match="different CRL"):
        # ... pretend we had already accepted a *different* CRL numbered 2
        check_crl(other, ca_cert=pki.ca.cert, now=pki.now, previous_number=2,
                  previous_der=der_other[:-1] + bytes([der_other[-1] ^ 1]))


def test_future_crl_rejected(pki):
    with pytest.raises(ValidationError, match="future"):
        check_crl(pki.crl, ca_cert=pki.ca.cert, now=pki.now - HOUR)


def test_crl_without_number_rejected(pki):
    crl = (x509.CertificateRevocationListBuilder()
           .issuer_name(pki.ca.cert.subject)
           .last_update(pki.now).next_update(pki.now + DAY)
           .sign(pki.ca.key, hashes.SHA256()))
    with pytest.raises(ValidationError, match="CRL Number"):
        check_crl(crl, ca_cert=pki.ca.cert, now=pki.now)

"""Revoking certificates, and what the rest of the system then does with the new CRL."""
import datetime

import pytest
from cryptography.hazmat.primitives import serialization

from ca.__main__ import main
from ca.authority import CAPaths
from ca.crl import load_published_crl
from ca.database import CADatabase
from ca.issuing import issue_device_certificates
from ca.revocation import normalise_serial, revoke
from courier.errors import CAError, ValidationError
from courier.pki.enrollment import build_csr, encode_request
from courier.pki.install import install_response
from courier.pki.purposes import KeyPurpose
from courier.pki.validation import check_certificate, check_crl, crl_number

DEVICE_URI = "courier://user/alice/device/laptop1"


def _rows(pki):
    return CADatabase.load(CAPaths(pki.ca.root).database).issued


# --- revoking ----------------------------------------------------------------------

def test_revoke_device_revokes_both_certificates(pki):
    rows, crl = revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    assert {r.purpose for r in rows} == {"tls", "sign"}
    for cert in pki.certs.values():
        assert crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None
    assert all(r.revoked_at and r.reason == "keyCompromise" for r in _rows(pki))
    assert crl_number(crl) == 2                       # the fixture already published number 1
    assert crl_number(load_published_crl(pki.ca.root)) == 2


def test_revoke_one_serial(pki):
    tls = pki.certs[KeyPurpose.TLS]
    rows, crl = revoke(pki.ca, f"{tls.serial_number:x}", "superseded", now=pki.now)
    assert [r.purpose for r in rows] == ["tls"]
    assert crl.get_revoked_certificate_by_serial_number(tls.serial_number) is not None
    assert crl.get_revoked_certificate_by_serial_number(pki.certs[KeyPurpose.SIGNING].serial_number) is None


def test_serial_formats_accepted(pki):
    serial = f"{pki.certs[KeyPurpose.SIGNING].serial_number:x}"
    as_openssl = ":".join(serial.upper().zfill(40)[i:i + 2] for i in range(0, 40, 2))
    assert normalise_serial(as_openssl) == serial
    assert normalise_serial("0x" + serial.upper()) == serial
    revoke(pki.ca, as_openssl, "superseded", now=pki.now)


def test_revoked_stays_revoked_in_later_crls(pki):
    revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    from ca.crl import publish_crl
    later = publish_crl(pki.ca, now=pki.now + datetime.timedelta(hours=1))
    for cert in pki.certs.values():
        assert later.get_revoked_certificate_by_serial_number(cert.serial_number) is not None


@pytest.mark.parametrize("target, message", [
    ("courier://user/bob/device/desk-2", "no certificates have been issued"),
    ("deadbeef", "no certificate with serial"),
    ("not a serial!", "neither a device ID nor"),
    ("courier://user/Bad/device/x", "invalid user name|malformed"),
])
def test_unknown_targets_refused(pki, target, message):
    with pytest.raises(CAError, match=message):
        revoke(pki.ca, target, "superseded", now=pki.now)


def test_revoking_twice_refused(pki):
    revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    with pytest.raises(CAError, match="already revoked"):
        revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)


def test_bad_reason_refused(pki):
    with pytest.raises(CAError, match="reason"):
        revoke(pki.ca, DEVICE_URI, "boredom", now=pki.now)
    assert all(r.revoked_at is None for r in _rows(pki))


def test_reenroll_after_revocation(pki, other_rsa_key, ca_rsa_key):
    """A lost laptop: revoke it, then the same device ID can enroll again with new keys."""
    revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    fresh = encode_request(pki.device, {KeyPurpose.TLS: build_csr(other_rsa_key, pki.device),
                                        KeyPurpose.SIGNING: build_csr(ca_rsa_key, pki.device)})
    issue_device_certificates(pki.ca, fresh, now=pki.now)


# --- what the device-side rules do with the new CRL -----------------------------------

def test_revoked_device_now_fails_the_certificate_check(pki):
    for purpose, cert in pki.certs.items():           # fine before
        check_certificate(cert, ca_cert=pki.ca.cert, purpose=purpose, crl=pki.crl,
                          device=pki.device, now=pki.now)
    _, crl = revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    check_crl(crl, ca_cert=pki.ca.cert, now=pki.now, previous_number=1)
    for purpose, cert in pki.certs.items():           # refused after
        with pytest.raises(ValidationError, match="revoked"):
            check_certificate(cert, ca_cert=pki.ca.cert, purpose=purpose, crl=crl,
                              device=pki.device, now=pki.now)


def test_old_crl_cannot_hide_the_revocation(pki):
    """A malicious relay replays CRL 1 (from before the revocation) to a device that has seen CRL 2."""
    _, crl2 = revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    accepted = check_crl(crl2, ca_cert=pki.ca.cert, now=pki.now, previous_number=1)
    with pytest.raises(ValidationError, match="rollback"):
        check_crl(pki.crl, ca_cert=pki.ca.cert, now=pki.now, previous_number=accepted,
                  previous_der=crl2.public_bytes(serialization.Encoding.DER))


def test_revoked_before_install_cannot_be_installed(pki):
    """The admin revokes between signing and install: the response's CRL still says valid,
    but a response rebuilt with the new CRL is refused."""
    from courier.pki.enrollment import encode_response
    _, crl = revoke(pki.ca, DEVICE_URI, "keyCompromise", now=pki.now)
    response = encode_response(pki.device, pki.certs, pki.ca.cert, crl)
    with pytest.raises(ValidationError, match="revoked"):
        install_response(pki.paths, response, now=pki.now)


# --- command line ----------------------------------------------------------------------

def test_cli_revoke(pki, monkeypatch, capsys, passphrase):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": passphrase.decode())
    assert main(["revoke", DEVICE_URI, "--reason", "keyCompromise", "--dir", str(pki.ca.root)]) == 0
    out = capsys.readouterr().out
    assert "CRL number 2" in out and "2 revoked" in out
    assert all(r.revoked_at for r in _rows(pki))


def test_cli_revoke_unknown(pki, monkeypatch, capsys, passphrase):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": passphrase.decode())
    assert main(["revoke", "courier://user/bob/device/x", "--reason", "superseded",
                 "--dir", str(pki.ca.root)]) == 1
    assert "no certificates" in capsys.readouterr().err

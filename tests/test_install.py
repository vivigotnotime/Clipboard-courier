"""Installing the CA's response: every way a response can be wrong is refused, and nothing is written."""
import datetime
import os
import stat

import pytest

from ca import authority
from ca.authority import init_ca, load_ca
from ca.crl import publish_crl
from ca.issuing import build_certificate
from courier.__main__ import main
from courier.errors import EnrollmentError, ValidationError
from courier.identity import DeviceId
from courier.pki.certs import fingerprint, format_fingerprint, load_certificate
from courier.pki.enrollment import encode_response, write_response_file
from courier.pki.install import fingerprints_match, install_response
from courier.pki.purposes import KeyPurpose

DAY = datetime.timedelta(days=1)


def _nothing_installed(pki):
    assert not pki.paths.ca_cert.exists()
    assert not pki.paths.crl.exists()
    assert pki.paths.pending_request.exists()


def _response(pki, *, certs=None, ca_cert=None, crl=None, device=None):
    return encode_response(device or pki.device, certs or pki.certs,
                           ca_cert or pki.ca.cert, crl or pki.crl)


# --- the happy path ---------------------------------------------------------------

def test_install(pki):
    number = install_response(pki.paths, pki.response, now=pki.now)
    assert number == 1
    paths = pki.paths
    assert load_certificate(paths.ca_cert) == pki.ca.cert
    assert load_certificate(paths.cert_file(KeyPurpose.TLS)) == pki.certs[KeyPurpose.TLS]
    assert load_certificate(paths.cert_file(KeyPurpose.SIGNING)) == pki.certs[KeyPurpose.SIGNING]
    assert paths.crl_number.read_text().strip() == "1"
    assert paths.crl.exists()
    assert not paths.pending_request.exists()
    assert stat.S_IMODE(os.stat(paths.crl_number).st_mode) == 0o600


def test_install_twice_refused(pki):
    install_response(pki.paths, pki.response, now=pki.now)
    with pytest.raises(EnrollmentError):
        install_response(pki.paths, pki.response, now=pki.now)




def test_fingerprint_formats(pki):
    shown = format_fingerprint(fingerprint(pki.ca.cert))
    assert fingerprints_match(shown, pki.ca.cert)                       # "4BD0 8378 ..."
    assert fingerprints_match(fingerprint(pki.ca.cert).hex(":"), pki.ca.cert)   # "4b:d0:..."
    assert not fingerprints_match(shown[:-1] + ("0" if shown[-1] != "0" else "1"), pki.ca.cert)


# --- responses that must be refused -------------------------------------------------

def test_no_pending_enrollment(pki):
    pki.paths.pending_request.unlink()
    with pytest.raises(EnrollmentError, match="no pending"):
        install_response(pki.paths, pki.response, now=pki.now)


def test_response_for_another_device(pki):
    bob = DeviceId.create("bob", "desk-2")
    with pytest.raises(EnrollmentError, match="is for"):
        install_response(pki.paths, _response(pki, device=bob), now=pki.now)
    _nothing_installed(pki)


def test_swapped_certificates_refused(pki):
    """TLS certificate in the signing slot and vice versa: key separation catches it."""
    swapped = {KeyPurpose.TLS: pki.certs[KeyPurpose.SIGNING], KeyPurpose.SIGNING: pki.certs[KeyPurpose.TLS]}
    with pytest.raises(ValidationError):
        install_response(pki.paths, _response(pki, certs=swapped), now=pki.now)
    _nothing_installed(pki)


def test_certificate_for_other_key_refused(pki, ca_rsa_key):
    """A genuine CA-signed certificate for alice, but carrying someone else's key."""
    wrong = dict(pki.certs)
    wrong[KeyPurpose.SIGNING] = build_certificate(pki.ca, pki.device, KeyPurpose.SIGNING,
                                                  ca_rsa_key.public_key(), now=pki.now, validity_days=30)
    with pytest.raises(ValidationError, match="not for this device's key"):
        install_response(pki.paths, _response(pki, certs=wrong), now=pki.now)
    _nothing_installed(pki)


def test_fake_ca_refused_by_signature(pki, tmp_path, monkeypatch, passphrase, other_rsa_key):
    """An attacker's CA ships its own ca.crt with our real certificates: they don't chain to it."""
    monkeypatch.setattr(authority, "generate_rsa_key", lambda: other_rsa_key)
    init_ca(tmp_path / "evil", "Test CA", passphrase, now=pki.now - DAY)
    evil = load_ca(tmp_path / "evil", passphrase)
    with pytest.raises(ValidationError):
        install_response(pki.paths, _response(pki, ca_cert=evil.cert, crl=publish_crl(evil, now=pki.now)),
                         now=pki.now)
    _nothing_installed(pki)


def test_stale_crl_refused(pki):
    with pytest.raises(ValidationError, match="expired"):
        install_response(pki.paths, pki.response, now=pki.now + 25 * datetime.timedelta(hours=1))
    _nothing_installed(pki)


def test_expired_ca_refused(pki):
    with pytest.raises(ValidationError):
        install_response(pki.paths, pki.response, now=pki.now + 800 * DAY)
    _nothing_installed(pki)


# --- command line -------------------------------------------------------------------

@pytest.fixture
def response_file(pki):
    path = pki.tmp / "alice-laptop1.response"
    write_response_file(path, pki.response)
    return path


def _run(pki, response_file, *extra):
    return main(["--data-dir", str(pki.paths.root), "install", str(response_file), *extra])


def test_cli_install_with_confirmation(pki, response_file, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert _run(pki, response_file) == 0
    out = capsys.readouterr().out
    assert format_fingerprint(fingerprint(pki.ca.cert)) in out
    assert pki.paths.ca_cert.exists()


def test_cli_install_declined(pki, response_file, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    assert _run(pki, response_file) == 1
    assert "not trusted" in capsys.readouterr().err
    _nothing_installed(pki)


def test_cli_install_with_fingerprint_option(pki, response_file, monkeypatch):
    def no_prompt(prompt=""):
        raise AssertionError("should not prompt")
    monkeypatch.setattr("builtins.input", no_prompt)
    shown = format_fingerprint(fingerprint(pki.ca.cert))
    assert _run(pki, response_file, "--ca-fingerprint", shown) == 0
    assert pki.paths.ca_cert.exists()


def test_cli_wrong_fingerprint_option(pki, response_file, capsys):
    assert _run(pki, response_file, "--ca-fingerprint", "00" * 32) == 1
    assert "does not match" in capsys.readouterr().err
    _nothing_installed(pki)

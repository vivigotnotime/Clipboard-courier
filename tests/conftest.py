"""Shared test fixtures.

RSA-3072 generation is slow, so keys are generated once per test session and reused.
scrypt is deliberately slow too, so tests lower its cost to the minimum allowed
(2**14); one test checks the production setting separately.
"""
import pytest

from courier.storage import keystore

PASSPHRASE = b"correct horse battery"


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch):
    monkeypatch.setattr(keystore, "DEFAULT_SCRYPT_LOG2N", keystore.MIN_SCRYPT_LOG2N)


@pytest.fixture(scope="session")
def rsa_key():
    return keystore.generate_rsa_key()


@pytest.fixture(scope="session")
def other_rsa_key():
    return keystore.generate_rsa_key()


@pytest.fixture
def passphrase():
    return PASSPHRASE


@pytest.fixture(scope="session")
def ca_rsa_key():
    return keystore.generate_rsa_key()


# --- a small PKI for validation and install tests ------------------------------------

import datetime
from types import SimpleNamespace


@pytest.fixture
def pki(tmp_path, monkeypatch, passphrase, rsa_key, other_rsa_key, ca_rsa_key):
    """A CA, an enrolled device (alice/laptop1) with its certificates issued, and a fresh CRL."""
    from ca import authority
    from ca.authority import init_ca, load_ca
    from ca.crl import publish_crl
    from ca.issuing import issue_device_certificates
    from courier.identity import DeviceId
    from courier.paths import DevicePaths
    from courier.pki.enrollment import decode_request, encode_response, enroll_device

    # Real current time, so command-line tests (which use the real clock) agree with it.
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    monkeypatch.setattr(authority, "generate_rsa_key", lambda: ca_rsa_key)
    init_ca(tmp_path / "ca-data", "Test CA", passphrase, now=now - datetime.timedelta(days=1))
    ca = load_ca(tmp_path / "ca-data", passphrase)

    device = DeviceId.create("alice", "laptop1")
    paths = DevicePaths(tmp_path / "device")
    keys = iter([rsa_key, other_rsa_key])
    request = enroll_device(paths, device, passphrase, generate=lambda: next(keys))
    certs = issue_device_certificates(ca, decode_request(request.raw), now=now)
    crl = publish_crl(ca, now=now)
    response = encode_response(device, certs, ca.cert, crl)
    return SimpleNamespace(now=now, ca=ca, device=device, paths=paths, request=request,
                           certs=certs, crl=crl, response=response, tmp=tmp_path)

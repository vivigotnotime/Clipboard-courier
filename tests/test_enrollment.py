import os
import re
import stat

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from courier.__main__ import main
from courier.errors import EnrollmentError
from courier.identity import DeviceId
from courier.paths import DevicePaths
from courier.pki import enrollment
from courier.pki.enrollment import (
    build_csr,
    check_request,
    decode_request,
    encode_request,
    enroll_device,
    request_code,
)
from courier.pki.purposes import KeyPurpose
from courier.storage.keystore import load_private_key

ALICE = DeviceId.create("alice", "laptop1")
BOB = DeviceId.create("bob", "desk-2")


@pytest.fixture
def keygen(rsa_key, other_rsa_key):
    """Hands out the two pre-generated session keys in turn (RSA-3072 generation is slow)."""
    keys = iter([rsa_key, other_rsa_key])
    return lambda: next(keys)


@pytest.fixture
def request_(rsa_key, other_rsa_key):
    return encode_request(ALICE, {
        KeyPurpose.TLS: build_csr(rsa_key, ALICE),
        KeyPurpose.SIGNING: build_csr(other_rsa_key, ALICE),
    })


def _body(req):
    return cbor2.loads(req.raw)


def _reencode(body):
    return cbor2.dumps(body, canonical=True)


# --- enroll_device ------------------------------------------------------------

def test_enroll_creates_two_encrypted_keys(tmp_path, keygen, passphrase, rsa_key, other_rsa_key):
    paths = DevicePaths(tmp_path / "dev")
    enroll_device(paths, ALICE, passphrase, generate=keygen)

    assert sorted(p.name for p in paths.keys.iterdir()) == ["sign.key", "tls.key"]
    for p in paths.keys.iterdir():
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(paths.root).st_mode) == 0o700

    tls = load_private_key(paths.key_file(KeyPurpose.TLS), passphrase, label="tls")
    sign = load_private_key(paths.key_file(KeyPurpose.SIGNING), passphrase, label="sign")
    assert tls.private_numbers() == rsa_key.private_numbers()
    assert sign.private_numbers() == other_rsa_key.private_numbers()


def test_enroll_request_matches_stored_keys(tmp_path, keygen, passphrase):
    paths = DevicePaths(tmp_path / "dev")
    req = enroll_device(paths, ALICE, passphrase, generate=keygen)
    check_request(req)
    assert paths.pending_request.read_bytes() == req.raw
    for purpose in (KeyPurpose.TLS, KeyPurpose.SIGNING):
        key = load_private_key(paths.key_file(purpose), passphrase, label=purpose.value)
        assert req.csrs[purpose].public_key().public_numbers() == key.public_key().public_numbers()


def test_enroll_refuses_when_keys_exist(tmp_path, keygen, passphrase, rsa_key, other_rsa_key):
    paths = DevicePaths(tmp_path / "dev")
    enroll_device(paths, ALICE, passphrase, generate=keygen)
    before = paths.key_file(KeyPurpose.SIGNING).read_bytes()
    with pytest.raises(EnrollmentError, match="already has keys"):
        enroll_device(paths, ALICE, passphrase, generate=iter([rsa_key, other_rsa_key]).__next__)
    assert paths.key_file(KeyPurpose.SIGNING).read_bytes() == before


def test_enroll_refuses_reused_key(tmp_path, passphrase, rsa_key):
    """A generator that returns the same key twice is caught before anything is written."""
    paths = DevicePaths(tmp_path / "dev")
    with pytest.raises(EnrollmentError, match="more than one CSR"):
        enroll_device(paths, ALICE, passphrase, generate=lambda: rsa_key)
    assert not paths.keys.exists() or not any(paths.keys.iterdir())


# --- encoding and request codes -----------------------------------------------

def test_round_trip(request_):
    again = decode_request(request_.raw)
    assert again.device == ALICE
    assert again.raw == request_.raw
    check_request(again)


def test_request_format(request_):
    body = _body(request_)
    assert set(body) == {"v", "user", "device", "csr_tls", "csr_sign"}
    assert body["v"] == 1 and body["user"] == "alice" and body["device"] == "laptop1"


def test_request_code_format_and_sensitivity(request_):
    code = request_.code
    assert re.fullmatch(r"[0-9A-F]{4}(-[0-9A-F]{4}){3}", code)
    assert request_code(request_.raw) == code                 # deterministic
    assert request_code(request_.raw + b"\x00") != code       # any change shows


def test_csr_carries_only_the_san_identity(request_):
    csr = request_.csrs[KeyPurpose.TLS]
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == [ALICE.uri]
    assert len(csr.extensions) == 1      # no keyUsage/EKU requested: the CA decides those


# --- decode_request rejects malformed input -------------------------------------

def test_rejects_trailing_bytes(request_):
    with pytest.raises(EnrollmentError, match="canonical"):
        decode_request(request_.raw + b"\x00")


def test_rejects_duplicate_keys(request_):
    """A map with "user" twice: cbor2 keeps the last one, so only the byte check catches it."""
    body = _body(request_)
    items = sorted(body.items(), key=lambda kv: cbor2.dumps(kv[0], canonical=True))
    encoded = [cbor2.dumps(k, canonical=True) + cbor2.dumps(v, canonical=True) for k, v in items]
    encoded.append(cbor2.dumps("user") + cbor2.dumps("mallory"))
    raw = bytes([0xA0 + len(encoded)]) + b"".join(encoded)
    with pytest.raises(EnrollmentError):
        decode_request(raw)


def test_rejects_non_canonical_order(request_):
    body = _body(request_)
    raw = cbor2.dumps(dict(reversed(list(body.items()))))    # default (insertion) order
    assert raw != request_.raw
    with pytest.raises(EnrollmentError, match="canonical"):
        decode_request(raw)


@pytest.mark.parametrize("change", [
    lambda b: b.pop("csr_sign"),                       # missing field
    lambda b: b.update(extra=1),                       # unexpected field
    lambda b: b.update(v=2),                           # wrong version
    lambda b: b.update(v=True),                        # wrong type for version
    lambda b: b.update(user="Alice"),                  # invalid user name
    lambda b: b.update(device=7),                      # wrong type
    lambda b: b.update(csr_tls=b"not a csr"),          # garbage CSR
    lambda b: b.update(csr_tls="text"),                # wrong type
])
def test_rejects_bad_fields(request_, change):
    body = _body(request_)
    change(body)
    with pytest.raises(EnrollmentError):
        decode_request(_reencode(body))


@pytest.mark.parametrize("raw", [b"", b"\xff\xff", cbor2.dumps([1, 2, 3]), cbor2.dumps("hello")])
def test_rejects_garbage(raw):
    with pytest.raises(EnrollmentError):
        decode_request(raw)


def test_rejects_oversized():
    with pytest.raises(EnrollmentError, match="too large"):
        decode_request(cbor2.dumps({"x": b"\x00" * 70_000}, canonical=True))


# --- check_request: the CA's checks --------------------------------------------

def _request_with(tls_csr, sign_csr, device=ALICE):
    return decode_request(encode_request(device, {KeyPurpose.TLS: tls_csr, KeyPurpose.SIGNING: sign_csr}).raw)


def test_invalid_csr_signature_rejected(rsa_key, other_rsa_key):
    """Flip a bit in the CSR's signature: no proof of possession."""
    der = bytearray(build_csr(rsa_key, ALICE).public_bytes(serialization.Encoding.DER))
    der[-5] ^= 0x01
    forged = x509.load_der_x509_csr(bytes(der))
    with pytest.raises(EnrollmentError, match="proof of key possession"):
        check_request(_request_with(forged, build_csr(other_rsa_key, ALICE)))


def test_csr_for_another_device_rejected(rsa_key, other_rsa_key):
    with pytest.raises(EnrollmentError, match="request is for"):
        check_request(_request_with(build_csr(rsa_key, BOB), build_csr(other_rsa_key, ALICE)))


def test_same_key_twice_rejected(rsa_key):
    with pytest.raises(EnrollmentError, match="more than one CSR"):
        check_request(_request_with(build_csr(rsa_key, ALICE), build_csr(rsa_key, ALICE)))


def test_small_key_rejected(other_rsa_key):
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(EnrollmentError, match="RSA-3072"):
        check_request(_request_with(build_csr(small, ALICE), build_csr(other_rsa_key, ALICE)))


def test_csr_without_san_rejected(rsa_key, other_rsa_key):
    bare = (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .sign(rsa_key, hashes.SHA256()))
    with pytest.raises(EnrollmentError, match="Subject Alternative Name"):
        check_request(_request_with(bare, build_csr(other_rsa_key, ALICE)))


# --- command line -----------------------------------------------------------------

def test_cli_enroll(tmp_path, monkeypatch, capsys, rsa_key, other_rsa_key):
    keys = iter([rsa_key, other_rsa_key])
    monkeypatch.setattr(enrollment, "generate_rsa_key", lambda: next(keys))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "device passphrase")
    out = tmp_path / "alice-laptop1.request"

    code = main(["--data-dir", str(tmp_path / "dev"), "enroll",
                 "--user", "alice", "--device", "laptop1", "--out", str(out)])
    assert code == 0
    printed = capsys.readouterr().out
    req = decode_request(out.read_bytes())
    assert req.code in printed
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o644


def test_cli_rejects_bad_name_before_prompting(tmp_path, monkeypatch, capsys):
    def no_prompt(prompt=""):
        raise AssertionError("should not ask for a passphrase")
    monkeypatch.setattr("getpass.getpass", no_prompt)
    assert main(["--data-dir", str(tmp_path / "dev"), "enroll",
                 "--user", "Alice!", "--device", "laptop1"]) == 1
    assert "invalid user name" in capsys.readouterr().err


def test_cli_refuses_existing_output(tmp_path, monkeypatch, capsys):
    out = tmp_path / "x.request"
    out.write_bytes(b"old")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "device passphrase")
    assert main(["--data-dir", str(tmp_path / "dev"), "enroll",
                 "--user", "alice", "--device", "laptop1", "--out", str(out)]) == 1
    assert out.read_bytes() == b"old"
    assert not (tmp_path / "dev").exists()


def test_cli_cancel_at_prompt(tmp_path, monkeypatch, capsys):
    def cancel(prompt=""):
        raise EOFError
    monkeypatch.setattr("getpass.getpass", cancel)
    assert main(["--data-dir", str(tmp_path / "dev"), "enroll",
                 "--user", "alice", "--device", "laptop1",
                 "--out", str(tmp_path / "r.request")]) == 1
    assert "cancelled" in capsys.readouterr().err
    assert not (tmp_path / "dev").exists()

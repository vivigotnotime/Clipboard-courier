import datetime
import json
import os
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ca import authority
from ca.__main__ import main
from ca.authority import CAPaths, init_ca, load_ca
from ca.crl import current_or_new_crl, is_fresh, load_published_crl, publish_crl
from ca.database import CADatabase
from ca.issuing import issue_device_certificates
from courier.errors import CAError, EnrollmentError
from courier.identity import DeviceId, device_id_from_certificate
from courier.pki.certs import fingerprint, format_fingerprint
from courier.pki.enrollment import (
    build_csr,
    decode_response,
    encode_request,
    encode_response,
    write_request_file,
)
from courier.pki.purposes import COURIER_SIGNING_OID, PROFILES, KeyPurpose

ALICE = DeviceId.create("alice", "laptop1")
BOB = DeviceId.create("bob", "desk-2")
NOW = datetime.datetime(2026, 12, 18, 10, 0, tzinfo=datetime.timezone.utc)


@pytest.fixture
def ca(tmp_path, monkeypatch, passphrase, ca_rsa_key):
    monkeypatch.setattr(authority, "generate_rsa_key", lambda: ca_rsa_key)
    root = tmp_path / "ca-data"
    init_ca(root, "Test CA", passphrase, now=NOW - datetime.timedelta(days=1))
    return load_ca(root, passphrase)


def _request(device, tls_key, sign_key):
    return encode_request(device, {KeyPurpose.TLS: build_csr(tls_key, device),
                                   KeyPurpose.SIGNING: build_csr(sign_key, device)})


@pytest.fixture
def alice_request(rsa_key, other_rsa_key):
    return _request(ALICE, rsa_key, other_rsa_key)


# --- issued certificates ----------------------------------------------------------

def test_issued_certificate_profiles(ca, alice_request):
    certs = issue_device_certificates(ca, alice_request, now=NOW)
    assert set(certs) == {KeyPurpose.TLS, KeyPurpose.SIGNING}
    for purpose, cert in certs.items():
        cert.verify_directly_issued_by(ca.cert)               # signed by our CA
        assert cert.issuer == ca.cert.subject
        assert device_id_from_certificate(cert) == ALICE
        assert cert.public_key().public_numbers() == \
            alice_request.csrs[purpose].public_key().public_numbers()

        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        assert bc.critical and bc.value.ca is False
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
        assert ku.critical and ku.value == PROFILES[purpose].key_usage
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        assert list(eku) == [PROFILES[purpose].eku]

        ca_ski = ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        assert aki.key_identifier == ca_ski.digest

        assert cert.not_valid_before_utc == NOW - datetime.timedelta(minutes=5)
        assert cert.not_valid_after_utc == NOW + datetime.timedelta(days=180)
        assert cert.subject.get_attributes_for_oid(NameOID.USER_ID)[0].value == "alice"

    assert list(certs[KeyPurpose.TLS].extensions.get_extension_for_class(
        x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert list(certs[KeyPurpose.SIGNING].extensions.get_extension_for_class(
        x509.ExtendedKeyUsage).value) == [COURIER_SIGNING_OID]
    assert certs[KeyPurpose.TLS].serial_number != certs[KeyPurpose.SIGNING].serial_number


def test_csr_extensions_are_ignored(ca, rsa_key, other_rsa_key):
    """A device asking for CA powers in its CSR still gets an ordinary certificate."""
    greedy = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "laptop1")]))
        .add_extension(ALICE.to_san(), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(rsa_key, hashes.SHA256())
    )
    request = encode_request(ALICE, {KeyPurpose.TLS: greedy,
                                     KeyPurpose.SIGNING: build_csr(other_rsa_key, ALICE)})
    cert = issue_device_certificates(ca, request, now=NOW)[KeyPurpose.TLS]
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign


def test_certificate_never_outlives_the_ca(tmp_path, monkeypatch, passphrase, ca_rsa_key, alice_request):
    monkeypatch.setattr(authority, "generate_rsa_key", lambda: ca_rsa_key)
    root = tmp_path / "short-ca"
    init_ca(root, "Short CA", passphrase, validity_days=30, now=NOW)
    short = load_ca(root, passphrase)
    certs = issue_device_certificates(short, alice_request, now=NOW)
    assert certs[KeyPurpose.SIGNING].not_valid_after_utc == short.cert.not_valid_after_utc


def test_expired_ca_cannot_issue(ca, alice_request):
    with pytest.raises(CAError, match="expired"):
        issue_device_certificates(ca, alice_request, now=NOW + datetime.timedelta(days=800))


def test_records_and_copies(ca, alice_request):
    certs = issue_device_certificates(ca, alice_request, now=NOW)
    paths = CAPaths(ca.root)
    assert stat.S_IMODE(os.stat(paths.database).st_mode) == 0o600
    rows = json.loads(paths.database.read_text())["issued"]
    assert {(r["device"], r["purpose"]) for r in rows} == {(ALICE.uri, "tls"), (ALICE.uri, "sign")}
    for cert in certs.values():
        assert (paths.issued / f"{cert.serial_number:x}.pem").exists()


# --- the uniqueness rule -----------------------------------------------------------

def test_second_active_certificate_refused(ca, alice_request, rsa_key, other_rsa_key):
    issue_device_certificates(ca, alice_request, now=NOW)
    again = _request(ALICE, other_rsa_key, rsa_key)        # even with different keys
    with pytest.raises(CAError, match="already has an active"):
        issue_device_certificates(ca, again, now=NOW)
    assert len(CADatabase.load(CAPaths(ca.root).database).issued) == 2


def test_reissue_allowed_after_revocation(ca, alice_request):
    issue_device_certificates(ca, alice_request, now=NOW)
    db = CADatabase.load(CAPaths(ca.root).database)
    for row in db.issued:
        row.revoked_at, row.reason = int(NOW.timestamp()), "superseded"
    db.save()
    issue_device_certificates(ca, alice_request, now=NOW)
    assert len(CADatabase.load(CAPaths(ca.root).database).issued) == 4


def test_reissue_allowed_after_expiry(ca, alice_request):
    issue_device_certificates(ca, alice_request, now=NOW, validity_days=1)
    issue_device_certificates(ca, alice_request, now=NOW + datetime.timedelta(days=2))


def test_other_devices_unaffected(ca, alice_request, rsa_key, other_rsa_key):
    issue_device_certificates(ca, alice_request, now=NOW)
    issue_device_certificates(ca, _request(BOB, rsa_key, other_rsa_key), now=NOW)


def test_bad_request_issues_nothing(ca, rsa_key, other_rsa_key):
    mixed = encode_request(ALICE, {KeyPurpose.TLS: build_csr(rsa_key, BOB),
                                   KeyPurpose.SIGNING: build_csr(other_rsa_key, ALICE)})
    with pytest.raises(EnrollmentError):
        issue_device_certificates(ca, mixed, now=NOW)
    assert not CAPaths(ca.root).database.exists()
    assert not CAPaths(ca.root).issued.exists()


def test_damaged_database_refused(ca, alice_request):
    CAPaths(ca.root).database.write_text("{ not json")
    with pytest.raises(CAError, match="damaged"):
        issue_device_certificates(ca, alice_request, now=NOW)


# --- CRLs ---------------------------------------------------------------------------

def _crl_number(crl):
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def test_publish_crl(ca):
    crl = publish_crl(ca, now=NOW)
    assert crl.is_signature_valid(ca.cert.public_key())
    assert crl.issuer == ca.cert.subject
    assert _crl_number(crl) == 1
    assert crl.last_update_utc == NOW
    assert crl.next_update_utc == NOW + datetime.timedelta(hours=24)
    assert len(crl) == 0
    der = serialization.Encoding.DER
    assert load_published_crl(ca.root).public_bytes(der) == crl.public_bytes(der)


def test_crl_number_increases(ca):
    numbers = [_crl_number(publish_crl(ca, now=NOW)) for _ in range(3)]
    assert numbers == [1, 2, 3]


def test_crl_lists_revoked_serials_with_reason(ca, alice_request):
    certs = issue_device_certificates(ca, alice_request, now=NOW)
    db = CADatabase.load(CAPaths(ca.root).database)
    for row in db.issued:
        row.revoked_at, row.reason = int(NOW.timestamp()), "keyCompromise"
    db.save()
    crl = publish_crl(ca, now=NOW)
    for cert in certs.values():
        entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        assert entry is not None
        reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
        assert reason == x509.ReasonFlags.key_compromise


def test_crl_validity_bounds(ca):
    with pytest.raises(CAError):
        publish_crl(ca, now=NOW, validity=datetime.timedelta(minutes=1))
    with pytest.raises(CAError):
        publish_crl(ca, now=NOW, validity=datetime.timedelta(days=30))


def test_current_or_new_crl(ca):
    first = current_or_new_crl(ca, now=NOW)
    assert _crl_number(first) == 1
    same = current_or_new_crl(ca, now=NOW + datetime.timedelta(hours=1))
    assert _crl_number(same) == 1                              # still fresh: reused
    assert not is_fresh(same, NOW + datetime.timedelta(hours=25))
    newer = current_or_new_crl(ca, now=NOW + datetime.timedelta(hours=25))
    assert _crl_number(newer) == 2                             # stale: a new one


# --- the response file --------------------------------------------------------------

def test_response_round_trip(ca, alice_request):
    certs = issue_device_certificates(ca, alice_request, now=NOW)
    crl = publish_crl(ca, now=NOW)
    resp = decode_response(encode_response(ALICE, certs, ca.cert, crl).raw)
    assert resp.device == ALICE
    assert resp.ca_cert == ca.cert
    assert resp.certs[KeyPurpose.SIGNING] == certs[KeyPurpose.SIGNING]
    assert _crl_number(resp.crl) == 1


def test_response_strictness(ca, alice_request):
    certs = issue_device_certificates(ca, alice_request, now=NOW)
    raw = encode_response(ALICE, certs, ca.cert, publish_crl(ca, now=NOW)).raw
    with pytest.raises(EnrollmentError):
        decode_response(raw + b"\x00")
    with pytest.raises(EnrollmentError):
        decode_response(raw[:-10])


# --- command line ------------------------------------------------------------------------

@pytest.fixture
def cli_env(tmp_path, monkeypatch, passphrase, ca_rsa_key, alice_request):
    monkeypatch.setattr(authority, "generate_rsa_key", lambda: ca_rsa_key)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": passphrase.decode())
    root = tmp_path / "ca-data"
    init_ca(root, "CLI CA", passphrase)
    req_file = tmp_path / "alice-laptop1.request"
    write_request_file(req_file, alice_request)
    return root, req_file


def test_cli_sign_request(cli_env, monkeypatch, capsys, alice_request):
    root, req_file = cli_env
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert main(["sign-request", str(req_file), "--dir", str(root)]) == 0
    out = capsys.readouterr().out
    assert alice_request.code in out
    ca_cert = load_ca(root, b"correct horse battery").cert
    assert format_fingerprint(fingerprint(ca_cert)) in out

    resp = decode_response(req_file.with_suffix(".response").read_bytes())
    assert resp.device == ALICE
    assert resp.ca_cert == ca_cert


def test_cli_not_approved(cli_env, monkeypatch, capsys):
    root, req_file = cli_env
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    assert main(["sign-request", str(req_file), "--dir", str(root)]) == 1
    assert "not approved" in capsys.readouterr().err
    assert not req_file.with_suffix(".response").exists()
    assert not CAPaths(root).database.exists()


def test_cli_bad_request_rejected_before_prompt(cli_env, monkeypatch, capsys, tmp_path):
    root, _ = cli_env
    bad = tmp_path / "bad.request"
    bad.write_bytes(b"\x00garbage")

    def no_prompt(prompt=""):
        raise AssertionError("should not prompt")
    monkeypatch.setattr("builtins.input", no_prompt)
    assert main(["sign-request", str(bad), "--dir", str(root)]) == 1
    assert "error" in capsys.readouterr().err


def test_cli_publish_crl(cli_env, capsys):
    root, _ = cli_env
    assert main(["publish-crl", "--dir", str(root), "--validity", "60m"]) == 0
    assert "CRL number 1" in capsys.readouterr().out
    crl = load_published_crl(root)
    assert crl.next_update_utc - crl.last_update_utc == datetime.timedelta(minutes=60)

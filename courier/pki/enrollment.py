"""Device enrollment: keys, CSRs and the enrollment request (design notes, section 4).

The device generates its two long-term key pairs (TLS and signing), keeps the
private keys encrypted on disk, and writes ONE request file for the admin:

    request = { "v": 1, "user": "alice", "device": "laptop1",
                "csr_tls": DER, "csr_sign": DER }      # canonical CBOR

Each CSR is signed by its own private key, which proves possession of that key.
The request code (16 hex digits of SHA-256 over the file) is shown on the device
and on the CA, and the admin checks they match before signing anything.

The CA (piece 4) calls decode_request() and check_request() from this module,
so both sides read and check requests with the same code.

The CA answers with ONE response file, which the device installs (piece 5):

    response = { "v": 1, "user": "alice", "device": "laptop1",
                 "cert_tls": DER, "cert_sign": DER,
                 "ca": DER of ca.crt, "crl": DER of the current CRL }   # canonical CBOR
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from courier.errors import CourierError, EnrollmentError, IdentityError
from courier.identity import DeviceId, device_id_from_certificate
from courier.paths import DevicePaths
from courier.pki.purposes import DEVICE_PURPOSES, KeyPurpose
from courier.storage.files import atomic_write
from courier.storage.keystore import (
    RSA_KEY_SIZE,
    ensure_private_dir,
    generate_rsa_key,
    save_private_key,
)

REQUEST_VERSION = 1
MAX_REQUEST_SIZE = 64 * 1024
_CSR_FIELD = {KeyPurpose.TLS: "csr_tls", KeyPurpose.SIGNING: "csr_sign"}
_REQUEST_KEYS = {"v", "user", "device", *_CSR_FIELD.values()}


@dataclass(frozen=True)
class EnrollmentRequest:
    """A parsed enrollment request. `raw` is the exact file bytes the code is computed over."""

    device: DeviceId
    csrs: dict[KeyPurpose, x509.CertificateSigningRequest]
    raw: bytes

    @property
    def code(self) -> str:
        return request_code(self.raw)


# --- building ------------------------------------------------------------------

def build_csr(key: rsa.RSAPrivateKey, device: DeviceId) -> x509.CertificateSigningRequest:
    """A CSR for `device`, signed by `key` itself (proof of possession).

    The subject is informational only; the CA sets the certificate's subject and
    extensions itself. The identity that counts is the SAN URI.
    """
    subject = x509.Name([
        x509.NameAttribute(NameOID.USER_ID, device.user),
        x509.NameAttribute(NameOID.COMMON_NAME, device.device),
    ])
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(device.to_san(), critical=False)
        .sign(key, hashes.SHA256())
    )


def encode_request(
    device: DeviceId, csrs: dict[KeyPurpose, x509.CertificateSigningRequest]
) -> EnrollmentRequest:
    if set(csrs) != set(DEVICE_PURPOSES):
        raise EnrollmentError("a request needs exactly one CSR per device key purpose")
    body = {"v": REQUEST_VERSION, "user": device.user, "device": device.device}
    for purpose, field in _CSR_FIELD.items():
        body[field] = csrs[purpose].public_bytes(serialization.Encoding.DER)
    return EnrollmentRequest(device=device, csrs=dict(csrs), raw=cbor2.dumps(body, canonical=True))


def request_code(raw: bytes) -> str:
    """First 16 hex digits of SHA-256(raw), as 4 groups: 'A1B2-C3D4-E5F6-0718'."""
    digest = hashlib.sha256(raw).hexdigest().upper()[:16]
    return "-".join(digest[i:i + 4] for i in range(0, 16, 4))


# --- reading and checking (used by the CA) ---------------------------------------

def _strict_cbor_map(raw: bytes, keys: set[str], what: str) -> dict:
    """Decode a canonical-CBOR map with exactly `keys`, version 1. Raises EnrollmentError.

    cbor2 silently ignores trailing bytes and keeps the last value of a duplicated
    key, so the decoded value is re-encoded canonically and must equal the input
    byte for byte. That rejects trailing data, duplicate keys and non-canonical
    encodings in one check.
    """
    if not isinstance(raw, bytes):
        raise EnrollmentError(f"{what} must be bytes")
    if len(raw) > MAX_REQUEST_SIZE:
        raise EnrollmentError(f"{what} is too large")
    try:
        body = cbor2.loads(raw)
        canonical = cbor2.dumps(body, canonical=True)
    except Exception:  # cbor2 raises several types for malformed input
        raise EnrollmentError(f"{what} is not valid CBOR") from None
    if canonical != raw:
        raise EnrollmentError(f"{what} is not canonically encoded (or has trailing or duplicate data)")
    if not isinstance(body, dict) or set(body) != keys:
        raise EnrollmentError(f"{what} has missing or unexpected fields")
    if type(body["v"]) is not int or body["v"] != REQUEST_VERSION:
        raise EnrollmentError(f"unsupported {what} version")
    return body


def _device_from(body: dict) -> DeviceId:
    if not isinstance(body["user"], str) or not isinstance(body["device"], str):
        raise EnrollmentError("user and device must be strings")
    try:
        return DeviceId.create(body["user"], body["device"])
    except IdentityError as exc:
        raise EnrollmentError(str(exc)) from None


def decode_request(raw: bytes) -> EnrollmentRequest:
    """Parse request bytes strictly. Raises EnrollmentError on anything unexpected."""
    body = _strict_cbor_map(raw, _REQUEST_KEYS, "request")
    device = _device_from(body)

    csrs = {}
    for purpose, field in _CSR_FIELD.items():
        der = body[field]
        if not isinstance(der, bytes):
            raise EnrollmentError(f"{field} must be bytes")
        try:
            csrs[purpose] = x509.load_der_x509_csr(der)
        except ValueError:
            raise EnrollmentError(f"{field} is not a valid CSR") from None
    return EnrollmentRequest(device=device, csrs=csrs, raw=raw)


def check_request(request: EnrollmentRequest) -> None:
    """The CA's checks on a request (design notes, section 4). Raises EnrollmentError.

    - every CSR's self-signature is valid (proof of possession);
    - every CSR's SAN is exactly the requested device ID;
    - every key is RSA-3072;
    - the keys are distinct (one key may not serve two purposes).
    """
    seen = []
    for purpose in DEVICE_PURPOSES:
        csr = request.csrs[purpose]
        label = purpose.value
        if not csr.is_signature_valid:
            raise EnrollmentError(f"{label} CSR signature is invalid (no proof of key possession)")
        try:
            san_id = device_id_from_certificate(csr)
        except IdentityError as exc:
            raise EnrollmentError(f"{label} CSR: {exc}") from None
        if san_id != request.device:
            raise EnrollmentError(f"{label} CSR is for {san_id}, but the request is for {request.device}")
        key = csr.public_key()
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_KEY_SIZE:
            raise EnrollmentError(f"{label} CSR key must be RSA-{RSA_KEY_SIZE}")
        numbers = key.public_numbers()
        if numbers in seen:
            raise EnrollmentError("the same key appears in more than one CSR")
        seen.append(numbers)


# --- the device side: enroll ------------------------------------------------------

def enroll_device(
    paths: DevicePaths,
    device: DeviceId,
    passphrase: bytes,
    *,
    generate: Callable[[], rsa.RSAPrivateKey] | None = None,
) -> EnrollmentRequest:
    """Generate and store the device's keys, and return its enrollment request.

    Refuses if any device key already exists: re-enrolling silently would throw
    away keys that certificates may already be issued for.
    A copy of the request is kept in state/ so piece 5 can match the CA's reply to it.
    """
    generate = generate or generate_rsa_key
    existing = [p for p in DEVICE_PURPOSES if paths.key_file(p).exists()]
    if existing:
        raise EnrollmentError(
            f"this device already has keys in {paths.keys}; refusing to enroll again"
        )
    ensure_private_dir(paths.root)

    keys = {purpose: generate() for purpose in DEVICE_PURPOSES}
    request = encode_request(device, {p: build_csr(k, device) for p, k in keys.items()})
    check_request(request)                      # never hand out a request the CA would reject

    written = []
    try:
        for purpose, key in keys.items():
            save_private_key(paths.key_file(purpose), key, passphrase, label=purpose.value)
            written.append(paths.key_file(purpose))
        ensure_private_dir(paths.state)
        atomic_write(paths.pending_request, request.raw, mode=0o600, overwrite=True)
    except BaseException:
        for path in written:                    # all or nothing: no half-enrolled device
            path.unlink(missing_ok=True)
        raise
    return request


def write_request_file(path: Path, request: EnrollmentRequest) -> None:
    """Write the request for the admin (public data, mode 0644). Refuses to overwrite."""
    try:
        atomic_write(Path(path), request.raw, mode=0o644)
    except FileExistsError as exc:
        raise CourierError(str(exc)) from None


# --- the CA's response ------------------------------------------------------------

_CERT_FIELD = {KeyPurpose.TLS: "cert_tls", KeyPurpose.SIGNING: "cert_sign"}
_RESPONSE_KEYS = {"v", "user", "device", "ca", "crl", *_CERT_FIELD.values()}


@dataclass(frozen=True)
class EnrollmentResponse:
    device: DeviceId
    certs: dict[KeyPurpose, x509.Certificate]
    ca_cert: x509.Certificate
    crl: x509.CertificateRevocationList
    raw: bytes


def encode_response(
    device: DeviceId,
    certs: dict[KeyPurpose, x509.Certificate],
    ca_cert: x509.Certificate,
    crl: x509.CertificateRevocationList,
) -> EnrollmentResponse:
    if set(certs) != set(DEVICE_PURPOSES):
        raise EnrollmentError("a response needs exactly one certificate per device key purpose")
    der = serialization.Encoding.DER
    body = {"v": REQUEST_VERSION, "user": device.user, "device": device.device,
            "ca": ca_cert.public_bytes(der), "crl": crl.public_bytes(der)}
    for purpose, field in _CERT_FIELD.items():
        body[field] = certs[purpose].public_bytes(der)
    return EnrollmentResponse(device, dict(certs), ca_cert, crl, cbor2.dumps(body, canonical=True))


def decode_response(raw: bytes) -> EnrollmentResponse:
    """Parse a CA response strictly. Trust decisions about its contents happen at install (piece 5)."""
    body = _strict_cbor_map(raw, _RESPONSE_KEYS, "response")
    device = _device_from(body)
    for field in ("ca", "crl", *_CERT_FIELD.values()):
        if not isinstance(body[field], bytes):
            raise EnrollmentError(f"{field} must be bytes")
    try:
        certs = {p: x509.load_der_x509_certificate(body[f]) for p, f in _CERT_FIELD.items()}
        ca_cert = x509.load_der_x509_certificate(body["ca"])
        crl = x509.load_der_x509_crl(body["crl"])
    except ValueError:
        raise EnrollmentError("response contains an invalid certificate or CRL") from None
    return EnrollmentResponse(device, certs, ca_cert, crl, raw)


def write_response_file(path: Path, response: EnrollmentResponse) -> None:
    try:
        atomic_write(Path(path), response.raw, mode=0o644)
    except FileExistsError as exc:
        raise CourierError(str(exc)) from None

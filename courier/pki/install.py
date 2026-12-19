"""Installing the CA's response on the device (design notes, section 4, step 5).

Install is the one moment the device has nothing to check the CA against, so a
person does it: the admin reads the CA fingerprint aloud and the device shows
the fingerprint of the ca.crt it received. Only if they match does ca.crt
become this device's trust anchor. Everything after that is checked by code:

  - the response is for the device that made the pending request;
  - ca.crt is a well-formed Courier CA certificate, currently valid;
  - the CRL is signed by that CA and fresh (and becomes CRL number one we know);
  - each certificate passes the certificate check rule for its purpose;
  - each certificate carries exactly the public key this device put in its CSR.

Nothing is written unless every check passes.
"""
from __future__ import annotations

import datetime
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from courier.errors import EnrollmentError, ValidationError
from courier.paths import DevicePaths
from courier.pki.certs import check_ca_certificate, fingerprint, save_certificate
from courier.pki.enrollment import EnrollmentResponse, decode_request
from courier.pki.purposes import DEVICE_PURPOSES
from courier.pki.validation import check_certificate, check_crl, crl_is_fresh
from courier.storage.files import atomic_write


def fingerprints_match(expected: str, cert: x509.Certificate) -> bool:
    """Compare a fingerprint typed or read aloud ('4BD0 8378 ...' or '4b:d0:...') to cert's."""
    cleaned = re.sub(r"[\s:\-]", "", expected).lower()
    return cleaned == fingerprint(cert).hex()


def verify_response(
    paths: DevicePaths,
    response: EnrollmentResponse,
    *,
    now: datetime.datetime | None = None,
) -> int:
    """Run every automatic check on a response. Returns the CRL number. Writes nothing.

    The fingerprint check is the caller's job, before calling install_response().
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not paths.pending_request.exists():
        raise EnrollmentError("this device has no pending enrollment request; run enroll first")
    if paths.ca_cert.exists():
        raise EnrollmentError("this device already has certificates installed")
    request = decode_request(paths.pending_request.read_bytes())
    if response.device != request.device:
        raise EnrollmentError(f"this response is for {response.device}, but this device is {request.device}")

    ca = response.ca_cert
    check_ca_certificate(ca)
    if not ca.not_valid_before_utc <= now <= ca.not_valid_after_utc:
        raise ValidationError("the CA certificate is not currently valid")

    number = check_crl(response.crl, ca_cert=ca, now=now)
    if not crl_is_fresh(response.crl, now):
        raise ValidationError("the CRL in this response has expired; ask the admin for a new response")

    for purpose in DEVICE_PURPOSES:
        cert = response.certs[purpose]
        check_certificate(cert, ca_cert=ca, purpose=purpose, crl=response.crl,
                          device=request.device, now=now)
        if cert.public_key().public_numbers() != request.csrs[purpose].public_key().public_numbers():
            raise ValidationError(f"the {purpose.value} certificate is not for this device's key")
    return number


def install_response(
    paths: DevicePaths,
    response: EnrollmentResponse,
    *,
    now: datetime.datetime | None = None,
) -> int:
    """Check and install. Returns the CRL number. All or nothing."""
    number = verify_response(paths, response, now=now)

    targets = [(paths.cert_file(p), response.certs[p]) for p in DEVICE_PURPOSES]
    targets.append((paths.ca_cert, response.ca_cert))
    written = []
    try:
        paths.certs.mkdir(mode=0o700, parents=True, exist_ok=True)
        paths.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        for path, cert in targets:
            save_certificate(path, cert, overwrite=True)
            written.append(path)
        atomic_write(paths.crl, response.crl.public_bytes(serialization.Encoding.PEM),
                     mode=0o644, overwrite=True)
        written.append(paths.crl)
        atomic_write(paths.crl_number, f"{number}\n".encode(), mode=0o600, overwrite=True)
        written.append(paths.crl_number)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    paths.pending_request.unlink()
    return number

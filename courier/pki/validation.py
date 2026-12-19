"""The trust checks every later part of Courier relies on (design notes, sections 2 and 5).

check_certificate() is the CERTIFICATE CHECK RULE: a certificate is accepted
for an operation only if all of these hold:
  1. it was issued by the CA (issuer name and signature);
  2. it is within its validity dates;
  3. its SAN is the device ID it is being used for;
  4. its key usage and EKU are exactly the profile for that purpose;
  5. it is not revoked according to a FRESH CRL.
Rule 3 stops a malicious relay passing off another enrolled device's genuine
certificate; rule 4 enforces key separation; rule 5 fails closed when
revocation information is out of date.

check_crl() is the CRL ACCEPTANCE RULE: CA signature and issuer, a sane
thisUpdate, and a CRL Number that never goes backwards (rollback protection).
Freshness is checked separately (crl_is_fresh), because a stale CRL must block
transfers but must not stop the client from fetching a newer one.
"""
from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from courier.errors import IdentityError, ValidationError
from courier.identity import DeviceId, device_id_from_certificate
from courier.pki.purposes import PROFILES, KeyPurpose
from courier.storage.keystore import RSA_KEY_SIZE

CLOCK_SKEW = datetime.timedelta(seconds=120)


def _now(now: datetime.datetime | None) -> datetime.datetime:
    return now or datetime.datetime.now(datetime.timezone.utc)


# --- CRLs -------------------------------------------------------------------------

def crl_number(crl: x509.CertificateRevocationList) -> int:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        raise ValidationError("CRL has no CRL Number") from None


def crl_is_fresh(crl: x509.CertificateRevocationList, now: datetime.datetime | None = None) -> bool:
    next_update = crl.next_update_utc
    return next_update is not None and _now(now) <= next_update


def check_crl(
    crl: x509.CertificateRevocationList,
    *,
    ca_cert: x509.Certificate,
    now: datetime.datetime | None = None,
    previous_number: int | None = None,
    previous_der: bytes | None = None,
) -> int:
    """Accept a CRL or raise ValidationError. Returns its CRL Number.

    previous_number / previous_der describe the last CRL this device accepted;
    an older number is a rollback, and the same number with different bytes is
    two different CRLs claiming to be the same one.
    """
    now = _now(now)
    if crl.issuer != ca_cert.subject:
        raise ValidationError("CRL was not issued by our CA")
    if not crl.is_signature_valid(ca_cert.public_key()):
        raise ValidationError("CRL signature is invalid")
    if crl.last_update_utc > now + CLOCK_SKEW:
        raise ValidationError("CRL claims to be from the future")
    number = crl_number(crl)
    if previous_number is not None:
        if number < previous_number:
            raise ValidationError(
                f"CRL number {number} is older than the {previous_number} already accepted (rollback)"
            )
        if number == previous_number:
            der = crl.public_bytes(serialization.Encoding.DER)
            if previous_der is not None and der != previous_der:
                raise ValidationError(f"a different CRL already has number {number}")
    return number


# --- certificates -----------------------------------------------------------------

def check_certificate(
    cert: x509.Certificate,
    *,
    ca_cert: x509.Certificate,
    purpose: KeyPurpose,
    crl: x509.CertificateRevocationList,
    device: DeviceId | None = None,
    now: datetime.datetime | None = None,
) -> DeviceId:
    """Apply the certificate check rule. Returns the certificate's device ID.

    `device` is the identity the certificate is being used for (the selected
    recipient, or a message's `from`); None only where any enrolled device is
    acceptable and the caller compares the result itself.
    `crl` must already have passed check_crl(); here it must also be fresh.
    """
    now = _now(now)

    # 1. issued by our CA
    if cert.issuer != ca_cert.subject:
        raise ValidationError("certificate was not issued by our CA")
    try:
        cert.verify_directly_issued_by(ca_cert)
    except Exception:  # InvalidSignature, ValueError or TypeError depending on the fault
        raise ValidationError("certificate signature does not verify with our CA") from None

    # 2. validity dates
    if now + CLOCK_SKEW < cert.not_valid_before_utc:
        raise ValidationError("certificate is not valid yet")
    if now > cert.not_valid_after_utc:
        raise ValidationError("certificate has expired")

    # 3. identity
    try:
        cert_device = device_id_from_certificate(cert)
    except IdentityError as exc:
        raise ValidationError(f"certificate identity: {exc}") from None
    if device is not None and cert_device != device:
        raise ValidationError(f"certificate belongs to {cert_device}, not {device}")

    # 4. purpose (key separation) and key type
    _check_profile(cert, purpose)
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_KEY_SIZE:
        raise ValidationError(f"certificate key must be RSA-{RSA_KEY_SIZE}")

    # 5. revocation, failing closed on stale information
    if not crl_is_fresh(crl, now):
        raise ValidationError("revocation information expired; get a fresh CRL first")
    if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
        raise ValidationError("certificate has been revoked")
    return cert_device


def _check_profile(cert: x509.Certificate, purpose: KeyPurpose) -> None:
    profile = PROFILES[purpose]
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValidationError(f"certificate is missing a required extension ({exc})") from None
    if bc.value.ca:
        raise ValidationError("a CA certificate cannot be used as a device certificate")
    if not ku.critical or ku.value != profile.key_usage:
        raise ValidationError(f"certificate key usage is not the {purpose.value} profile")
    if list(eku) != [profile.eku]:
        raise ValidationError(f"certificate is not for {purpose.value} use (wrong extended key usage)")

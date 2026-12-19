"""Issuing device certificates from an enrollment request (design notes, sections 3-4).

The CA trusts nothing in a CSR except its public key and the identity it asks
for, and only after check_request() has confirmed proof of possession and a
consistent identity. Every extension in an issued certificate is chosen here,
from the PROFILES table: the CA never copies extensions from a CSR, so a device
cannot ask for CA powers or a different key usage.
"""
from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from ca.authority import CLOCK_SKEW, ORGANIZATION, CAPaths, CertificateAuthority
from ca.database import CADatabase, IssuedCert
from courier.errors import CAError
from courier.identity import DeviceId
from courier.pki.certs import save_certificate
from courier.pki.enrollment import EnrollmentRequest, check_request
from courier.pki.purposes import DEVICE_PURPOSES, PROFILES, KeyPurpose

DEVICE_CERT_VALIDITY_DAYS = 180


def issue_device_certificates(
    ca: CertificateAuthority,
    request: EnrollmentRequest,
    *,
    now: datetime.datetime | None = None,
    validity_days: int = DEVICE_CERT_VALIDITY_DAYS,
) -> dict[KeyPurpose, x509.Certificate]:
    """Check `request`, enforce the uniqueness rule, issue and record one certificate per purpose.

    All or nothing: if any check fails, nothing is issued or recorded.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not 1 <= validity_days <= 365:
        raise CAError("device certificate validity must be between 1 and 365 days")
    if now >= ca.cert.not_valid_after_utc:
        raise CAError("the CA certificate has expired; it cannot issue certificates")

    check_request(request)
    paths = CAPaths(ca.root)
    db = CADatabase.load(paths.database)
    for purpose in DEVICE_PURPOSES:
        if db.active(request.device.uri, purpose.value, now):
            raise CAError(
                f"{request.device} already has an active {purpose.value} certificate; "
                "revoke it before issuing a replacement"
            )

    certs = {
        purpose: build_certificate(ca, request.device, purpose, request.csrs[purpose].public_key(),
                                   now=now, validity_days=validity_days)
        for purpose in DEVICE_PURPOSES
    }

    paths.issued.mkdir(mode=0o700, exist_ok=True)
    for purpose, cert in certs.items():
        serial = format(cert.serial_number, "x")
        save_certificate(paths.issued / f"{serial}.pem", cert)
        db.add(IssuedCert(serial=serial, device=request.device.uri, purpose=purpose.value,
                          not_after=int(cert.not_valid_after_utc.timestamp())))
    db.save()
    return certs


def build_certificate(
    ca: CertificateAuthority,
    device: DeviceId,
    purpose: KeyPurpose,
    public_key,
    *,
    now: datetime.datetime,
    validity_days: int,
) -> x509.Certificate:
    """One end-entity certificate with the profile for `purpose`."""
    profile = PROFILES[purpose]
    not_after = min(now + datetime.timedelta(days=validity_days), ca.cert.not_valid_after_utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION),
        x509.NameAttribute(NameOID.USER_ID, device.user),
        x509.NameAttribute(NameOID.COMMON_NAME, device.device),
    ])
    ca_ski = ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca.cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW)
        .not_valid_after(not_after)                       # never outlives the CA
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(profile.key_usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([profile.eku]), critical=False)
        .add_extension(device.to_san(), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                       critical=False)
        .sign(ca.key, hashes.SHA256())
    )

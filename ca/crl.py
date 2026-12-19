"""Publishing certificate revocation lists (design notes, section 5).

Every CRL is signed by the CA and carries a CRL Number one higher than the last,
so clients can reject an older list once they have seen a newer one (rollback).
nextUpdate bounds how long a client may rely on it: after that the client
blocks transfers until it receives a fresh one (fail closed).
"""
from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from ca.authority import CAPaths, CertificateAuthority
from ca.database import CADatabase
from courier.errors import CAError
from courier.storage.files import atomic_write

DEFAULT_CRL_VALIDITY = datetime.timedelta(hours=24)
MAX_CRL_VALIDITY = datetime.timedelta(days=7)
_REASONS = {
    "keyCompromise": x509.ReasonFlags.key_compromise,
    "superseded": x509.ReasonFlags.superseded,
    "cessationOfOperation": x509.ReasonFlags.cessation_of_operation,
}


def publish_crl(
    ca: CertificateAuthority,
    *,
    now: datetime.datetime | None = None,
    validity: datetime.timedelta = DEFAULT_CRL_VALIDITY,
) -> x509.CertificateRevocationList:
    """Build, sign and save a new CRL listing every revoked certificate. Returns it."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not datetime.timedelta(minutes=5) <= validity <= MAX_CRL_VALIDITY:
        raise CAError("CRL validity must be between 5 minutes and 7 days")

    paths = CAPaths(ca.root)
    db = CADatabase.load(paths.database)
    number = db.next_crl_number()
    ca_ski = ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.cert.subject)
        .last_update(now)
        .next_update(now + validity)
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                       critical=False)
    )
    for row in db.revoked():
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(row.serial, 16))
            .revocation_date(datetime.datetime.fromtimestamp(row.revoked_at, datetime.timezone.utc))
        )
        if row.reason in _REASONS:
            entry = entry.add_extension(x509.CRLReason(_REASONS[row.reason]), critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    crl = builder.sign(ca.key, hashes.SHA256())

    atomic_write(paths.crl, crl.public_bytes(serialization.Encoding.PEM), mode=0o644, overwrite=True)
    db.save()                       # only after the CRL is safely written
    return crl


def load_published_crl(root) -> x509.CertificateRevocationList | None:
    path = CAPaths(root).crl
    if not path.exists():
        return None
    try:
        return x509.load_pem_x509_crl(path.read_bytes())
    except ValueError:
        raise CAError(f"{path} is not a valid CRL") from None


def is_fresh(crl: x509.CertificateRevocationList, now: datetime.datetime | None = None) -> bool:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return crl.next_update_utc is not None and now < crl.next_update_utc


def current_or_new_crl(ca: CertificateAuthority, *, now: datetime.datetime | None = None):
    """The published CRL if it is still fresh, otherwise a newly published one."""
    crl = load_published_crl(ca.root)
    if crl is not None and is_fresh(crl, now):
        return crl
    return publish_crl(ca, now=now)

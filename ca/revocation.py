"""Revoking certificates (design notes, section 5).

    ca revoke courier://user/alice/device/laptop1 --reason keyCompromise
    ca revoke 659aae0caf6c60ba... --reason superseded

Revoking a DEVICE revokes every certificate it still holds (TLS and signing),
because a lost laptop has lost both keys. Revoking a SERIAL revokes just that
one certificate. Either way a new CRL is published straight away, so the
revocation reaches the relay and the devices as soon as the admin copies
crl.pem to the relay.

Revocation is recorded in the CA database first and the CRL is built from it,
so a revoked certificate can never drop off later CRLs.
"""
from __future__ import annotations

import datetime
import re

from cryptography import x509

from ca.authority import CAPaths, CertificateAuthority
from ca.crl import DEFAULT_CRL_VALIDITY, publish_crl
from ca.database import REVOCATION_REASONS, CADatabase, IssuedCert
from courier.errors import CAError, IdentityError
from courier.identity import DeviceId

_SERIAL_RE = re.compile(r"^[0-9a-f]{1,40}$")


def normalise_serial(text: str) -> str:
    """'65:9A:AE...', '0x659aae...' or '659aae...' -> '659aae...' (lowercase hex, no leading zeros)."""
    cleaned = re.sub(r"[\s:]", "", text).lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("0") or "0"
    if not _SERIAL_RE.fullmatch(cleaned):
        raise CAError(f"{text!r} is neither a device ID nor a certificate serial number")
    return cleaned


def find_targets(db: CADatabase, target: str) -> list[IssuedCert]:
    """The not-yet-revoked certificates that `target` (a device ID or a serial) names."""
    if target.startswith("courier://"):
        try:
            device = DeviceId.parse(target).uri
        except IdentityError as exc:
            raise CAError(str(exc)) from None
        rows = [r for r in db.issued if r.device == device]
        if not rows:
            raise CAError(f"no certificates have been issued to {device}")
    else:
        serial = normalise_serial(target)
        rows = [r for r in db.issued if r.serial == serial]
        if not rows:
            raise CAError(f"no certificate with serial {serial} was issued by this CA")
    live = [r for r in rows if r.revoked_at is None]
    if not live:
        raise CAError("everything named is already revoked")
    return live


def revoke(
    ca: CertificateAuthority,
    target: str,
    reason: str,
    *,
    now: datetime.datetime | None = None,
    crl_validity: datetime.timedelta = DEFAULT_CRL_VALIDITY,
) -> tuple[list[IssuedCert], x509.CertificateRevocationList]:
    """Revoke what `target` names and publish a new CRL. Returns (revoked rows, new CRL)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if reason not in REVOCATION_REASONS:
        raise CAError(f"reason must be one of: {', '.join(REVOCATION_REASONS)}")

    paths = CAPaths(ca.root)
    db = CADatabase.load(paths.database)
    rows = find_targets(db, target)
    for row in rows:
        row.revoked_at = int(now.timestamp())
        row.reason = reason
    db.save()                                  # recorded before the CRL is built from it
    crl = publish_crl(ca, now=now, validity=crl_validity)
    return rows, crl

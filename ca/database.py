"""The CA's record of what it has issued (design notes, sections 3 and 5).

Stored as ca-data/state.json (mode 0600, written atomically):

    {
      "version": 1,
      "crl_number": 3,                       # last CRL Number used
      "issued": [
        {"serial": "5f3a...", "device": "courier://user/alice/device/laptop1",
         "purpose": "sign", "not_after": 1797000000,
         "revoked_at": null, "reason": null},
        ...
      ]
    }

It answers two questions: "does this device already hold an active certificate
for this purpose?" (the uniqueness rule) and "which serials are revoked?" (for
the CRL). JSON keeps it readable for the admin and in the report.
"""
from __future__ import annotations

import datetime
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from courier.errors import CAError
from courier.storage.files import atomic_write

DB_VERSION = 1
REVOCATION_REASONS = ("keyCompromise", "superseded", "cessationOfOperation")


@dataclass
class IssuedCert:
    serial: str                  # lowercase hex
    device: str                  # device ID URI
    purpose: str                 # KeyPurpose value: "tls", "sign", "relay-tls"
    not_after: int               # Unix seconds
    revoked_at: int | None = None
    reason: str | None = None

    def is_active(self, now: datetime.datetime) -> bool:
        return self.revoked_at is None and self.not_after > now.timestamp()


class CADatabase:
    def __init__(self, path: Path, crl_number: int = 0, issued: list[IssuedCert] | None = None):
        self.path = Path(path)
        self.crl_number = crl_number
        self.issued = issued or []

    @classmethod
    def load(cls, path: Path) -> "CADatabase":
        path = Path(path)
        if not path.exists():
            return cls(path)
        try:
            data = json.loads(path.read_text())
            if data.get("version") != DB_VERSION:
                raise ValueError("unsupported version")
            crl_number = data["crl_number"]
            if type(crl_number) is not int or crl_number < 0:
                raise ValueError("bad crl_number")
            issued = [IssuedCert(**row) for row in data["issued"]]
        except (ValueError, KeyError, TypeError) as exc:
            raise CAError(f"{path} is damaged ({exc}); restore it from a backup") from None
        return cls(path, crl_number, issued)

    def save(self) -> None:
        data = {"version": DB_VERSION, "crl_number": self.crl_number,
                "issued": [asdict(row) for row in self.issued]}
        atomic_write(self.path, (json.dumps(data, indent=2) + "\n").encode(), mode=0o600, overwrite=True)

    def active(self, device: str, purpose: str, now: datetime.datetime) -> list[IssuedCert]:
        return [r for r in self.issued if r.device == device and r.purpose == purpose and r.is_active(now)]

    def revoked(self) -> list[IssuedCert]:
        return [r for r in self.issued if r.revoked_at is not None]

    def add(self, row: IssuedCert) -> None:
        if any(r.serial == row.serial for r in self.issued):
            raise CAError(f"serial {row.serial} already issued")
        self.issued.append(row)

    def next_crl_number(self) -> int:
        self.crl_number += 1
        return self.crl_number

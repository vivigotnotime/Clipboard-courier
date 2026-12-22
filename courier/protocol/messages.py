"""Schemas for every protocol structure (design notes, sections 6 and 7).

These say exactly what a well-formed key offer, transfer record and envelope
look like. strict_decode() applies them, so code that receives one of these
can rely on every field being present, of the right type and length, and in
range, before any cryptography runs.
"""
from __future__ import annotations

from courier.errors import IdentityError
from courier.identity import DeviceId
from courier.protocol.encoding import DecodeError, Field, Schema

# --- limits (design notes, section 7) ---------------------------------------------------
MAX_FRAME = 10 * 1024 * 1024
MAX_ENVELOPE = 9 * 1024 * 1024
MAX_TEXT_BODY = 1 * 1024 * 1024
MAX_IMAGE_BODY = 8 * 1024 * 1024
MAX_OFFER = 4096
RECORD_LIFETIME = 300          # seconds: 0 < exp - iat <= 300
OFFER_LIFETIME = 60            # seconds: 0 < exp - iat <= 60
MAX_TIME = 2 ** 40             # sane upper bound for Unix seconds

TID_LEN, NONCE_LEN, EPK_LEN, HASH_LEN = 16, 12, 32, 32
MAX_DEVICE_ID = 100            # "courier://user/" + 32 + "/device/" + 32 = 87
CTYPE_TEXT = "text/plain;charset=utf-8"
CTYPE_PNG = "image/png"
VERSION = Field(int, min=1, max=1)
TIME = Field(int, min=0, max=MAX_TIME)
DEVICE = Field(str, max_size=MAX_DEVICE_ID)


def _device_ids(*names: str):
    def check(value: dict) -> None:
        for name in names:
            try:
                DeviceId.parse(value[name])
            except IdentityError:
                raise DecodeError("value", f"{name} is not a valid device ID") from None
    return check


def _lifetime(limit: int):
    def check(value: dict) -> None:
        if not 0 < value["exp"] - value["iat"] <= limit:
            raise DecodeError("range", f"exp - iat must be between 1 and {limit} seconds")
    return check


def _all(*checks):
    def check(value: dict) -> None:
        for c in checks:
            c(value)
    return check


def _body_matches_type(value: dict) -> None:
    body = value["body"]
    if value["ctype"] == CTYPE_TEXT:
        if len(body) > MAX_TEXT_BODY:
            raise DecodeError("length", "text body is larger than 1 MiB")
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            raise DecodeError("value", "text body is not valid UTF-8") from None
    elif not body.startswith(b"\x89PNG\r\n\x1a\n"):
        raise DecodeError("value", "image body is not a PNG")


# --- key offer (6.3) -----------------------------------------------------------------------
OFFER = Schema("offer", {
    "v": VERSION,
    "tid": Field(bytes, size=TID_LEN),
    "from": DEVICE,
    "to": DEVICE,
    "epk": Field(bytes, size=EPK_LEN),
    "iat": TIME,
    "exp": TIME,
}, check=_all(_device_ids("from", "to"), _lifetime(OFFER_LIFETIME)))

KEYOFFER = Schema("keyoffer", {
    "offer": Field(bytes, max_size=MAX_OFFER),
    "sig": Field(bytes, size=384),                 # RSA-3072 signature
})

# --- transfer record (6.5) -------------------------------------------------------------------
RECORD = Schema("record", {
    "v": VERSION,
    "tid": Field(bytes, size=TID_LEN),
    "from": DEVICE,
    "from_fp": Field(bytes, size=HASH_LEN),
    "to": DEVICE,
    "to_fp": Field(bytes, size=HASH_LEN),
    "offer_hash": Field(bytes, size=HASH_LEN),
    "epk": Field(bytes, size=EPK_LEN),
    "iat": TIME,
    "exp": TIME,
    "ctype": Field(str, choices=(CTYPE_TEXT, CTYPE_PNG)),
    "body": Field(bytes, max_size=MAX_IMAGE_BODY),
}, check=_all(_device_ids("from", "to"), _lifetime(RECORD_LIFETIME), _body_matches_type))

INNER = Schema("inner", {
    "rec": Field(bytes, max_size=MAX_ENVELOPE),
    "sig": Field(bytes, size=384),
})

# --- envelope (6.6) -------------------------------------------------------------------------
HEADER = Schema("header", {
    "v": VERSION,
    "tid": Field(bytes, size=TID_LEN),
    "from": DEVICE,
    "to": DEVICE,
    "nonce": Field(bytes, size=NONCE_LEN),
    "epk": Field(bytes, size=EPK_LEN),
}, check=_device_ids("from", "to"))

ENVELOPE = Schema("envelope", {
    "h": Field(HEADER),
    "ct": Field(bytes, max_size=MAX_ENVELOPE),
})

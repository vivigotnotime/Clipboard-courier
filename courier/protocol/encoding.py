"""Strict canonical CBOR: the one gate every incoming structure passes (design notes, 6.1).

Encoding is easy: cbor2.dumps(value, canonical=True) always writes the same
bytes for the same value. Decoding strictly is the hard part, because cbor2 is
lenient on purpose. Measured on the installed version:

  - trailing bytes after the value are ignored;
  - a duplicated map key silently keeps the last value;
  - indefinite-length and non-shortest encodings are accepted;
  - tag 1 becomes a datetime and tag 2 a huge integer WITHOUT reaching any
    tag hook, and a bignum even re-encodes to identical bytes.

So strict_decode() applies, in order:

  1. size:      input no longer than the caller's limit;
  2. decode:    any CBOR error is a rejection;
  3. types:     only int (64-bit range), str, bytes, list and map with string
                keys; nothing else (floats, null, booleans, tags, dates,
                simple values), and at most MAX_DEPTH levels of nesting;
  4. canonical: re-encode canonically and require the bytes to equal the input
                exactly, which rejects trailing data, duplicate keys,
                indefinite lengths, non-shortest numbers and unsorted maps;
  5. schema:    exactly the expected keys, each of the expected type, with
                exact lengths, size limits, ranges and allowed values;
  6. extra:     cross-field rules a schema adds (such as 0 < exp - iat <= 300).

Each failure raises DecodeError with a short machine-readable `code` for the
diagnostic log, and never includes the rejected content itself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

import cbor2

from courier.errors import CourierError

MAX_DEPTH = 4
INT_MIN = -(2 ** 63)
INT_MAX = 2 ** 64 - 1


class DecodeError(CourierError):
    """Input failed strict decoding. `code` names the rule that failed."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Field:
    """What one map entry must be.

    kind:     int, str, bytes, or Schema (a nested map)
    size:     exact length (bytes or str)
    max_size: maximum length (bytes or str)
    min, max: allowed range (int)
    choices:  allowed values (str or int)
    """

    kind: Any
    size: int | None = None
    max_size: int | None = None
    min: int | None = None
    max: int | None = None
    choices: tuple | None = None


@dataclass(frozen=True)
class Schema:
    """An exact set of fields, plus an optional cross-field check that raises DecodeError."""

    name: str
    fields: dict[str, Field]
    check: Callable[[dict], None] | None = field(default=None, compare=False)


def canonical_dumps(value: Any) -> bytes:
    """Encode deterministically. Only the types strict_decode() accepts are allowed."""
    _check_types(value, depth=1)
    return cbor2.dumps(value, canonical=True)


def strict_decode(raw: bytes, schema: Schema, *, max_size: int) -> dict:
    """Decode `raw` as exactly one canonical CBOR map matching `schema`. Raises DecodeError."""
    what = schema.name
    if not isinstance(raw, bytes):
        raise DecodeError("type", f"{what} must be bytes")
    if len(raw) > max_size:
        raise DecodeError("too_large", f"{what} is too large ({len(raw)} > {max_size} bytes)")
    try:
        value = cbor2.loads(raw)
    except Exception:  # cbor2 raises several exception types for malformed input
        raise DecodeError("not_cbor", f"{what} is not valid CBOR") from None
    _check_types(value, depth=1, what=what)
    if cbor2.dumps(value, canonical=True) != raw:
        raise DecodeError("non_canonical",
                          f"{what} is not canonically encoded (or has trailing or duplicate data)")
    check_schema(value, schema)
    return value


def check_schema(value: Any, schema: Schema) -> None:
    """Apply a schema to an already-decoded value (used for nested maps too)."""
    what = schema.name
    if not isinstance(value, dict):
        raise DecodeError("schema", f"{what} must be a map")
    if set(value) != set(schema.fields):
        missing = sorted(set(schema.fields) - set(value))
        extra = sorted(set(value) - set(schema.fields))
        raise DecodeError("schema", f"{what} has missing fields {missing} or unexpected fields {extra}")
    for name, spec in schema.fields.items():
        _check_field(value[name], spec, f"{what}.{name}")
    if schema.check is not None:
        schema.check(value)


def _check_field(value: Any, spec: Field, label: str) -> None:
    if isinstance(spec.kind, Schema):
        check_schema(value, spec.kind)
        return
    if type(value) is not spec.kind:       # `type is`, so True is not accepted as an int
        raise DecodeError("type", f"{label} must be {spec.kind.__name__}")
    if spec.kind in (bytes, str):
        if spec.size is not None and len(value) != spec.size:
            raise DecodeError("length", f"{label} must be exactly {spec.size} long")
        if spec.max_size is not None and len(value) > spec.max_size:
            raise DecodeError("length", f"{label} is longer than {spec.max_size}")
    if spec.kind is int:
        if spec.min is not None and value < spec.min:
            raise DecodeError("range", f"{label} is below {spec.min}")
        if spec.max is not None and value > spec.max:
            raise DecodeError("range", f"{label} is above {spec.max}")
    if spec.choices is not None and value not in spec.choices:
        raise DecodeError("value", f"{label} is not an allowed value")


def _check_types(value: Any, *, depth: int, what: str = "value") -> None:
    if depth > MAX_DEPTH:
        raise DecodeError("depth", f"{what} is nested more than {MAX_DEPTH} levels deep")
    kind = type(value)
    if kind is int:
        if not INT_MIN <= value <= INT_MAX:
            raise DecodeError("type", f"{what} contains an integer outside the 64-bit range")
    elif kind in (str, bytes):
        pass
    elif kind is list:
        for item in value:
            _check_types(item, depth=depth + 1, what=what)
    elif kind is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise DecodeError("type", f"{what} has a map key that is not a string")
            _check_types(item, depth=depth + 1, what=what)
    else:
        # float, bool, None, undefined, simple values, CBORTag, datetime, Decimal, UUID, ...
        raise DecodeError("type", f"{what} contains a value of a forbidden type ({kind.__name__})")

"""strict_decode(): one negative test per rule (design notes 6.1), on real CBOR edge cases."""
import os

import cbor2
import pytest

from courier.protocol import messages as m
from courier.protocol.encoding import (
    MAX_DEPTH,
    DecodeError,
    Field,
    Schema,
    canonical_dumps,
    strict_decode,
)

POINT = Schema("point", {"x": Field(int, min=0, max=100), "name": Field(str, choices=("a", "b"))})


def _code(raw, schema=POINT, max_size=1024):
    with pytest.raises(DecodeError) as info:
        strict_decode(raw, schema, max_size=max_size)
    return info.value.code


def _map(*pairs: bytes) -> bytes:
    """Hand-build a CBOR map from already-encoded key/value pairs, in the order given."""
    return bytes([0xA0 + len(pairs)]) + b"".join(pairs)


def _kv(key: str, value) -> bytes:
    return cbor2.dumps(key, canonical=True) + cbor2.dumps(value, canonical=True)


GOOD = canonical_dumps({"x": 5, "name": "a"})


def test_good_input_decodes():
    assert strict_decode(GOOD, POINT, max_size=1024) == {"x": 5, "name": "a"}


# --- rule 1: size --------------------------------------------------------------------
def test_too_large():
    assert _code(GOOD, max_size=len(GOOD) - 1) == "too_large"


# --- rule 2: decoding ------------------------------------------------------------------
@pytest.mark.parametrize("raw", [b"", b"\xff", bytes.fromhex("62c328"), b"\xa1\x61"])
def test_not_cbor(raw):
    """Empty, a stray break byte, invalid UTF-8 text, truncated map."""
    assert _code(raw) == "not_cbor"


# --- rule 3: types and depth -------------------------------------------------------------
@pytest.mark.parametrize("value_hex, label", [
    ("f93e00", "float"),
    ("f6", "null"),
    ("f7", "undefined"),
    ("f5", "true"),
    ("f0", "simple value"),
    ("c11a5f5e1000", "tag 1: cbor2 turns it into a datetime without calling any tag hook"),
    ("c249010000000000000000", "tag 2: a bignum, which even re-encodes byte for byte"),
    ("d903e701", "unknown tag 999"),
])
def test_forbidden_types(value_hex, label):
    raw = _map(_kv("name", "a"), cbor2.dumps("x") + bytes.fromhex(value_hex))
    assert _code(raw) == "type", label


def test_non_string_map_key():
    raw = _map(_kv("name", "a"), cbor2.dumps(1) + cbor2.dumps(5))
    assert _code(raw) == "type"


def test_nesting_too_deep():
    value = 1
    for _ in range(MAX_DEPTH):
        value = [value]
    deep = Schema("deep", {"x": Field(int)})
    raw = cbor2.dumps({"x": value}, canonical=True)
    assert _code(raw, deep) == "depth"


def test_canonical_dumps_refuses_forbidden_types():
    with pytest.raises(DecodeError):
        canonical_dumps({"x": 1.5})


# --- rule 4: canonical encoding ----------------------------------------------------------
def test_trailing_bytes():
    assert _code(GOOD + b"\x00") == "non_canonical"


def test_duplicate_key():
    """cbor2 keeps the second "x"; only the byte comparison notices the first."""
    raw = _map(_kv("x", 5), _kv("x", 7), _kv("name", "a"))
    assert cbor2.loads(raw) == {"x": 7, "name": "a"}
    assert _code(raw) == "non_canonical"


def test_unsorted_map():
    """Canonical CBOR sorts keys shortest first, so "x" must come before "name"."""
    assert GOOD == _map(_kv("x", 5), _kv("name", "a"))
    assert _code(_map(_kv("name", "a"), _kv("x", 5))) == "non_canonical"


def test_non_shortest_integer():
    raw = _map(cbor2.dumps("x") + bytes.fromhex("1805"), _kv("name", "a"))   # 5 in two bytes
    assert _code(raw) == "non_canonical"


def test_indefinite_length_string():
    raw = _map(_kv("x", 5), cbor2.dumps("name") + bytes.fromhex("7f6161ff"))  # "a" in chunks
    assert _code(raw) == "non_canonical"


# --- rule 5: schema -----------------------------------------------------------------------
@pytest.mark.parametrize("value, code", [
    ({"x": 5}, "schema"),                              # missing field
    ({"x": 5, "name": "a", "z": 1}, "schema"),         # unexpected field
    ({"x": "5", "name": "a"}, "type"),                 # wrong type
    ({"x": 101, "name": "a"}, "range"),                # above max
    ({"x": -1, "name": "a"}, "range"),                 # below min
    ({"x": 5, "name": "c"}, "value"),                  # not an allowed value
])
def test_schema_rules(value, code):
    assert _code(canonical_dumps(value)) == code


def test_not_a_map():
    assert _code(canonical_dumps([1, 2])) == "schema"


def test_error_never_contains_the_input():
    secret = "TOP-SECRET-CONTENT"
    with pytest.raises(DecodeError) as info:
        strict_decode(canonical_dumps({"x": 5, "name": secret}), POINT, max_size=1024)
    assert secret not in str(info.value)


# --- the protocol schemas -----------------------------------------------------------------
NOW = 1_800_000_000
ALICE, BOB = "courier://user/alice/device/laptop1", "courier://user/bob/device/desk-2"


def _offer(**changes):
    offer = {"v": 1, "tid": os.urandom(16), "from": BOB, "to": ALICE,
             "epk": os.urandom(32), "iat": NOW, "exp": NOW + 60}
    offer.update(changes)
    return canonical_dumps(offer)


def _record(**changes):
    record = {"v": 1, "tid": os.urandom(16), "from": ALICE, "from_fp": os.urandom(32),
              "to": BOB, "to_fp": os.urandom(32), "offer_hash": os.urandom(32),
              "epk": os.urandom(32), "iat": NOW, "exp": NOW + 300,
              "ctype": m.CTYPE_TEXT, "body": "hello".encode()}
    record.update(changes)
    return canonical_dumps(record)


def test_good_offer_and_record():
    strict_decode(_offer(), m.OFFER, max_size=m.MAX_OFFER)
    strict_decode(_record(), m.RECORD, max_size=m.MAX_ENVELOPE)
    strict_decode(_record(ctype=m.CTYPE_PNG, body=b"\x89PNG\r\n\x1a\n" + b"x" * 10),
                  m.RECORD, max_size=m.MAX_ENVELOPE)


@pytest.mark.parametrize("changes, code", [
    (dict(tid=os.urandom(15)), "length"),              # transfer ID must be 16 bytes
    (dict(epk=os.urandom(33)), "length"),              # X25519 public key must be 32 bytes
    (dict(exp=NOW + 61), "range"),                     # offers live at most 60 s
    (dict(exp=NOW), "range"),                          # and more than 0 s
    (dict(v=2), "range"),                              # unknown version
    (dict(to="alice"), "value"),                       # not a device ID
])
def test_bad_offers(changes, code):
    with pytest.raises(DecodeError) as info:
        strict_decode(_offer(**changes), m.OFFER, max_size=m.MAX_OFFER)
    assert info.value.code == code


@pytest.mark.parametrize("changes, code", [
    (dict(exp=NOW + 301), "range"),                    # records live at most 300 s
    (dict(from_fp=os.urandom(20)), "length"),          # SHA-256 fingerprints are 32 bytes
    (dict(ctype="text/html"), "value"),                # only text or PNG
    (dict(body=b"\xff\xfe not utf-8"), "value"),       # text must be valid UTF-8
    (dict(ctype=m.CTYPE_PNG, body=b"GIF89a..."), "value"),   # image must be a PNG
    (dict(body=b"a" * (m.MAX_TEXT_BODY + 1)), "length"),     # text at most 1 MiB
])
def test_bad_records(changes, code):
    with pytest.raises(DecodeError) as info:
        strict_decode(_record(**changes), m.RECORD, max_size=m.MAX_ENVELOPE)
    assert info.value.code == code


def test_envelope_with_nested_header():
    header = {"v": 1, "tid": os.urandom(16), "from": ALICE, "to": BOB,
              "nonce": os.urandom(12), "epk": os.urandom(32)}
    raw = canonical_dumps({"h": header, "ct": os.urandom(64)})
    assert strict_decode(raw, m.ENVELOPE, max_size=m.MAX_ENVELOPE)["h"]["to"] == BOB
    header["nonce"] = os.urandom(8)
    with pytest.raises(DecodeError) as info:
        strict_decode(canonical_dumps({"h": header, "ct": b""}), m.ENVELOPE, max_size=m.MAX_ENVELOPE)
    assert info.value.code == "length"

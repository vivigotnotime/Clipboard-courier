from courier.pki.purposes import DEVICE_PURPOSES, PROFILES, KeyPurpose


def test_every_purpose_has_a_profile():
    assert set(PROFILES) == set(KeyPurpose)


def test_ekus_are_distinct():
    ekus = [PROFILES[p].eku for p in KeyPurpose]
    assert len(set(ekus)) == len(ekus)


def test_no_device_key_can_sign_certificates_or_crls():
    for p in KeyPurpose:
        ku = PROFILES[p].key_usage
        assert not ku.key_cert_sign and not ku.crl_sign


def test_no_long_term_key_can_encrypt():
    """Content keys come from one-time X25519 keys, never from a certified key."""
    for p in KeyPurpose:
        ku = PROFILES[p].key_usage
        assert not ku.key_encipherment and not ku.data_encipherment and not ku.key_agreement


def test_every_key_can_only_sign():
    for p in KeyPurpose:
        assert PROFILES[p].key_usage.digital_signature


def test_device_purposes():
    assert DEVICE_PURPOSES == (KeyPurpose.TLS, KeyPurpose.SIGNING)

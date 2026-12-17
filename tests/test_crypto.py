"""Wire-encoding and HOTP/RSA helpers (crypto.py)."""
import pytest
from h3csvpn.crypto import hotp, rsa_encrypt_password_b64, urlencode_body

# RFC 4226 Appendix D test vectors (secret = ASCII "12345678901234567890").
RFC4226 = ["755224", "287082", "359152", "969429", "338314",
           "254676", "287922", "162583", "399871", "520489"]


def test_urlencode_keeps_alnum_and_maps_space_to_plus():
    body = urlencode_body("<data>first last</data>")
    assert body.startswith("request=")
    assert "first+last" in body
    assert "%3Cdata%3E" in body


def test_urlencode_encodes_rfc3986_unreserved_too():
    # iNode's encoder keeps ONLY [A-Za-z0-9] verbatim: - . _ ~ are encoded.
    assert urlencode_body("a-b.c_d~e").endswith("a%2Db%2Ec%5Fd%7Ee")


def test_urlencode_utf8_bytes():
    assert urlencode_body("é").endswith("%C3%A9")


@pytest.mark.parametrize("counter,expected", list(enumerate(RFC4226)))
def test_hotp_rfc4226_vectors(counter, expected):
    assert hotp(b"12345678901234567890", counter, digits=6) == expected


def test_hotp_checksum_appends_luhn_digit():
    out = hotp(b"12345678901234567890", 0, digits=5, add_checksum=True)
    assert len(out) == 6 and out.isdigit()


@pytest.mark.parametrize("bad_digits", [0, -1, 9, 100])
def test_hotp_rejects_out_of_range_digits(bad_digits):
    with pytest.raises(ValueError):
        hotp(b"k", 0, digits=bad_digits)


def test_rsa_bad_key_is_clean_runtime_error():
    pytest.importorskip("cryptography")
    with pytest.raises(RuntimeError, match="PEM or DER"):
        rsa_encrypt_password_b64(b"not a key at all", "secret")


def test_rsa_roundtrip():
    pytest.importorskip("cryptography")
    import base64

    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for pem in (key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
            key.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo)):
        ct = base64.b64decode(rsa_encrypt_password_b64(pem, "hunter2"))
        assert key.decrypt(ct, PKCS1v15()) == b"hunter2"
    # sanity: private PEM helper import stays used
    assert PrivateFormat.PKCS8 and NoEncryption()

import secrets
import pytest
from cryptography.exceptions import InvalidTag, InvalidSignature
from kms.aes_kms import (
    KeyStore,
    enc_gcm,
    dec_gcm,
    enc_cbc_hmac,
    dec_cbc_hmac,
    read_container_header,
)


def test_gcm_roundtrip(tmp_path):
    ks = KeyStore(path=tmp_path / "keystore.json")
    ks.new_key("default", "pass123")
    data = secrets.token_bytes(1024)
    in_file = tmp_path / "in.bin"
    enc_file = tmp_path / "enc.gcm"
    dec_file = tmp_path / "dec.bin"
    in_file.write_bytes(data)

    rec, key = ks.get_active_key("default", "pass123")
    enc_gcm(str(in_file), str(enc_file), key, rec["key_id"])
    dec_gcm(str(enc_file), str(dec_file), key)
    assert dec_file.read_bytes() == data


def test_cbc_hmac_roundtrip(tmp_path):
    ks = KeyStore(path=tmp_path / "keystore.json")
    ks.new_key("default", "pass123")
    data = secrets.token_bytes(2048)
    in_file = tmp_path / "in.bin"
    enc_file = tmp_path / "enc.cbc"
    dec_file = tmp_path / "dec.bin"
    in_file.write_bytes(data)

    rec, key = ks.get_active_key("default", "pass123")
    enc_cbc_hmac(str(in_file), str(enc_file), key, rec["key_id"])
    dec_cbc_hmac(str(enc_file), str(dec_file), key)
    assert dec_file.read_bytes() == data


def test_gcm_tamper_fails(tmp_path):
    ks = KeyStore(path=tmp_path / "keystore.json")
    ks.new_key("default", "pass123")
    in_file = tmp_path / "in.bin"
    enc_file = tmp_path / "enc.gcm"
    dec_file = tmp_path / "dec.bin"
    in_file.write_bytes(b"sensitive payload")

    rec, key = ks.get_active_key("default", "pass123")
    enc_gcm(str(in_file), str(enc_file), key, rec["key_id"])

    raw = bytearray(enc_file.read_bytes())
    raw[-1] ^= 0xFF
    enc_file.write_bytes(raw)

    with pytest.raises(InvalidTag):
        dec_gcm(str(enc_file), str(dec_file), key)


def test_cbc_hmac_tamper_fails(tmp_path):
    ks = KeyStore(path=tmp_path / "keystore.json")
    ks.new_key("default", "pass123")
    in_file = tmp_path / "in.bin"
    enc_file = tmp_path / "enc.cbc"
    dec_file = tmp_path / "dec.bin"
    in_file.write_bytes(b"sensitive payload")

    rec, key = ks.get_active_key("default", "pass123")
    enc_cbc_hmac(str(in_file), str(enc_file), key, rec["key_id"])

    raw = bytearray(enc_file.read_bytes())
    raw[-1] ^= 0xFF
    enc_file.write_bytes(raw)

    with pytest.raises(InvalidSignature):
        dec_cbc_hmac(str(enc_file), str(dec_file), key)


def test_wrong_password_fails(tmp_path):
    ks = KeyStore(path=tmp_path / "keystore.json")
    ks.new_key("default", "correct_pass")
    with pytest.raises(InvalidTag):
        ks.get_active_key("default", "wrong_pass")


def test_invalid_header_fails(tmp_path):
    bad_file = tmp_path / "bad.gcm"
    bad_file.write_bytes(b"XXXXinvalid")
    with pytest.raises(ValueError):
        read_container_header(str(bad_file))


def test_key_rotation_dual_read(tmp_path):
    ks = KeyStore(path=tmp_path / "keystore.json")
    meta1 = ks.new_key("default", "pass123")
    in_file = tmp_path / "in.bin"
    enc1 = tmp_path / "old.gcm"
    dec1 = tmp_path / "old.dec"
    in_file.write_bytes(b"before rotation")

    rec1, key1 = ks.get_active_key("default", "pass123")
    enc_gcm(str(in_file), str(enc1), key1, rec1["key_id"])

    meta2 = ks.rotate("default", "pass123")
    assert meta2.key_id != meta1.key_id

    # Old file can still be decrypted by key_id (retiring key)
    hdr = read_container_header(str(enc1))
    _, old_key = ks.get_key_by_id(hdr["key_id"], "pass123")
    dec_gcm(str(enc1), str(dec1), old_key)
    assert dec1.read_bytes() == b"before rotation"

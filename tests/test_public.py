"""Public smoke tests for SRTP key management."""

from __future__ import annotations

import pytest

from srtpkm import (
    STAGES,
    check_lengths,
    derive,
    derive_material,
    parse_profile,
    process_key,
    srtcp_index,
    suite_shape,
)

PROFILE = (
    "suite=AES_CM_128_HMAC_SHA1_80;"
    "mkey=00112233445566778899aabbccddeeff;"
    "msalt=00112233445566778899aabbccdd;"
    "mki=a1b2c3d4"
)
GCM = (
    "suite=AEAD_AES_128_GCM;"
    "mkey=00112233445566778899aabbccddeeff;"
    "msalt=00112233445566778899aabbccdd;"
    "mki=00"
)


def _profile(mkey, mki="00"):
    return (
        "suite=AES_CM_128_HMAC_SHA1_80;mkey=%s;"
        "msalt=00112233445566778899aabbccdd;mki=%s" % (mkey, mki)
    )


def test_suite_shapes_are_closed() -> None:
    assert suite_shape("AES_CM_128_HMAC_SHA1_80") == {
        "key": 16,
        "salt": 14,
        "tag": 0,
        "auth": 10,
        "lifetime": 2147483648,
    }
    assert suite_shape("AES_256_CM_HMAC_SHA1_80")["key"] == 32
    assert suite_shape("AEAD_AES_128_GCM") == {
        "key": 16,
        "salt": 12,
        "tag": 16,
        "auth": 0,
        "lifetime": 268435456,
    }


def test_master_material_lengths_are_exact() -> None:
    profile = parse_profile(PROFILE)
    assert check_lengths(profile) == {"state": "ok", "reason": ""}
    long_key = parse_profile(_profile("00" * 32))
    assert check_lengths(long_key)["reason"] == "master_key"
    short_key = parse_profile(_profile("00112233"))
    assert check_lengths(short_key)["reason"] == "master_key"
    with pytest.raises(ValueError):
        parse_profile(_profile("00112233445566778899AABBCCDDEEFF"))
    assert check_lengths(parse_profile(_profile("00" * 16, "ab" * 16)))["state"] == "ok"


def test_derived_material_folds_the_label() -> None:
    assert derive(bytes(range(4)), 1, 6).hex() == "00080c141c24"
    material = derive_material(parse_profile(PROFILE))
    assert material == {
        "key": "00182c2458704c44b0d8ecf498808c94",
        "salt": "031b2f275b734f47b3dbeff79b83",
        "mki": "a1b2c3d4",
    }
    assert derive_material(parse_profile(GCM))["salt"] == "031b2f275b734f47b3dbeff7"


def test_srtcp_index_sets_the_encryption_bit() -> None:
    assert srtcp_index(5, True) == 2147483653
    assert srtcp_index(5, False) == 5
    assert srtcp_index(0, True) == 2147483648
    with pytest.raises(ValueError):
        srtcp_index(1 << 31, True)


def test_key_walk_publishes_and_stops() -> None:
    outcome = process_key(PROFILE, {}, {})
    assert outcome["state"] == "accepted"
    assert outcome["stages"] == list(STAGES)
    assert outcome["key"] == "00182c2458704c44b0d8ecf498808c94"
    assert outcome["next_state"] == {
        "index": 1,
        "key": "00182c2458704c44b0d8ecf498808c94",
        "salt": "031b2f275b734f47b3dbeff79b83",
        "mki": "a1b2c3d4",
        "sent": 1,
    }
    edge = process_key(PROFILE, {"count": "1"}, {"index": 2147483647})
    assert edge["state"] == "accepted"
    assert edge["next_state"]["index"] == 2147483648
    over = process_key(PROFILE, {"count": "2"}, {"index": 2147483647})
    assert over["stage"] == "rollover"
    assert over["reason"] == "lifetime_exceeded"
    assert over["stages"] == ["parse", "lengths", "derive", "rollover"]
    assert over["next_state"] == {"index": 2147483647}
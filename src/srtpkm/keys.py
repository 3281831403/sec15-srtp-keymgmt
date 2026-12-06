"""SRTP key management over one session profile.

A profile names a protective suite, a master key, a master salt and an MKI.
The walk is parse, lengths, derive, rollover and emit: parsing closes the
profile shape, the length stage closes the master key, the master salt and the
MKI against the suite, derivation folds the master material into a session key
and a session salt, rollover closes the next packet index against the suite
lifetime, and emit publishes the material and the counters.  A refusal stops
at its own stage, keeps the stages already walked and hands the caller's
counters back untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid key profile"
STAGES = ("parse", "lengths", "derive", "rollover", "emit")
PROFILE_FIELDS = ("suite", "mkey", "msalt", "mki")
SUITES = {
    "AEAD_AES_128_GCM": {"key": 16, "salt": 12, "tag": 16, "auth": 0, "lifetime": 268435456},
    "AES_CM_128_HMAC_SHA1_80": {"key": 16, "salt": 14, "tag": 0, "auth": 10, "lifetime": 2147483648},
    "AES_256_CM_HMAC_SHA1_80": {"key": 32, "salt": 14, "tag": 0, "auth": 10, "lifetime": 2147483648},
}
MAX_MKI = 16
WIRE_SALT = 14
HEX = re.compile(r"[0-9a-f]{2,64}")
DIGITS = re.compile(r"[0-9]+")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _int(value, low, high):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def _hex(value, limit):
    text = _text(value, limit)
    if not HEX.fullmatch(text) or len(text) % 2:
        raise ValueError(ERROR)
    return bytes.fromhex(text)


def suite_shape(suite):
    """Return the key, salt, tag, auth and lifetime shape of one suite."""
    if suite not in SUITES:
        raise ValueError(ERROR)
    return dict(SUITES[suite])


def parse_profile(text):
    """Decode one session profile into its suite and material."""
    body = _text(text, 512)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or name not in PROFILE_FIELDS or name in fields or not value:
            raise ValueError(ERROR)
        fields[name] = value
    for name in PROFILE_FIELDS:
        if name not in fields:
            raise ValueError(ERROR)
    if fields["suite"] not in SUITES:
        raise ValueError(ERROR)
    return {
        "suite": fields["suite"],
        "mkey": _hex(fields["mkey"], 64),
        "msalt": _hex(fields["msalt"], 28),
        "mki": _hex(fields["mki"], 34),
    }


def check_lengths(profile):
    """Close the master key, the wire salt and the MKI against the suite."""
    shape = suite_shape(profile["suite"])
    if len(profile["mkey"]) != shape["key"]:
        return {"state": "rejected", "reason": "master_key"}
    if len(profile["msalt"]) != WIRE_SALT:
        return {"state": "rejected", "reason": "master_salt"}
    if len(profile["mki"]) > MAX_MKI:
        return {"state": "rejected", "reason": "mki"}
    return {"state": "ok", "reason": ""}


def derive(master, label, length):
    """Fold the master material into a derived block."""
    return bytes(
        (master[index % len(master)] ^ label ^ (((index * 7) + 1) & 0xFF))
        for index in range(length)
    )


def derive_material(profile):
    """Derive the session key and the session salt of one profile."""
    shape = suite_shape(profile["suite"])
    key = derive(profile["mkey"], 1, shape["key"])
    salt = derive(profile["msalt"], 2, shape["salt"])
    return {"key": key.hex(), "salt": salt.hex(), "mki": profile["mki"].hex()}


def srtcp_index(index, encrypted):
    """Place one packet index into the SRTCP index with its encryption bit."""
    if not 0 <= index < (1 << 31):
        raise ValueError(ERROR)
    return index | ((1 << 31) if encrypted else 0)


def _reject(result, stage, reason, state):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        key="",
        salt="",
        mki="",
        next_state=_summary(state),
    )
    return result


def process_key(text, policy=None, state=None):
    """Walk parse, lengths, derive, rollover and emit for one profile."""
    policy = dict(policy or {})
    state = _summary(state)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "key": "",
        "salt": "",
        "mki": "",
        "next_state": _summary(state),
    }
    try:
        profile = parse_profile(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_profile", state)
    checked = check_lengths(profile)
    if checked["state"] != "ok":
        return _reject(result, "lengths", checked["reason"], state)
    material = derive_material(profile)
    shape = suite_shape(profile["suite"])
    try:
        count = _int(policy.get("count", 1), 1, 1024)
    except (TypeError, ValueError):
        return _reject(result, "rollover", "bad_policy", state)
    index = int(state.get("index", 0))
    if index + count > shape["lifetime"]:
        return _reject(result, "rollover", "lifetime_exceeded", state)
    next_state = {
        "index": index + count,
        "key": material["key"],
        "salt": material["salt"],
        "mki": material["mki"],
        "sent": int(state.get("sent", 0)) + count,
    }
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        key=material["key"],
        salt=material["salt"],
        mki=material["mki"],
        next_state=next_state,
    )
    return result
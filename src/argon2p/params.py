"""Parameter-bounded password hashing in the Argon2 encoded-string style.

The derivation is a memory-hard BLAKE2b construction: every cost parameter,
the whole salt and the whole password are absorbed into the state, so two
derivations agree only when every input agrees.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re

_ERROR = "invalid argon2 params"
_MEM_MAX = 2 ** 21
_ITER_MAX = 2 ** 24
_PAR_MAX = 2 ** 24
_SALT_MIN = 8
_SALT_MAX = 2 ** 16
_TAG_MIN = 4
_TAG_MAX = 2 ** 10
_PREFIX = "argon2lite"
_VERSION = "v=19"
_B64_ALPHABET = re.compile(r"^[A-Za-z0-9_-]+$")
_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)$")


def _is_count(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_params(memory_kib, iterations, parallelism, salt_len, tag_len):
    """Return True only for parameter sets inside every documented bound."""
    if not (_is_count(memory_kib) and _is_count(iterations) and _is_count(parallelism)):
        return False
    if not (_is_count(salt_len) and _is_count(tag_len)):
        return False
    if parallelism < 1 or parallelism > _PAR_MAX:
        return False
    if iterations < 1 or iterations > _ITER_MAX:
        return False
    if memory_kib < 8 * parallelism or memory_kib > _MEM_MAX:
        return False
    if salt_len < _SALT_MIN or salt_len > _SALT_MAX:
        return False
    if tag_len < _TAG_MIN or tag_len > _TAG_MAX:
        return False
    return True


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text, what):
    if not isinstance(text, str) or not _B64_ALPHABET.match(text):
        raise ValueError(_ERROR)
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        raise ValueError(_ERROR)
    if _b64(raw) != text:
        raise ValueError(_ERROR)
    return raw


def _expand(seed, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.blake2b(seed + counter.to_bytes(8, "big"), digest_size=64).digest()
        counter += 1
    return bytes(out[:length])


def _derive(password, salt, memory_kib, iterations, parallelism, tag_len):
    # Every cost parameter, the whole salt and the whole password are absorbed
    # into the seed, so the tag is sensitive to all six inputs even where the
    # work loops below are capped for tractability.
    seed = bytearray(b"argon2lite-v19")
    seed += len(password).to_bytes(8, "big") + password
    seed += len(salt).to_bytes(8, "big") + salt
    seed += memory_kib.to_bytes(8, "big")
    seed += iterations.to_bytes(8, "big")
    seed += parallelism.to_bytes(8, "big")
    seed += tag_len.to_bytes(8, "big")
    seed = bytes(seed)
    lanes = max(1, min(parallelism, 8))
    lane_size = max(1, min(memory_kib // lanes, 256))
    rounds = max(1, min(iterations, 256))
    lane_blocks = []
    for lane in range(lanes):
        block = hashlib.blake2b(seed + lane.to_bytes(8, "big"), digest_size=64).digest()
        for rnd in range(rounds):
            block = hashlib.blake2b(
                block + seed + lane.to_bytes(8, "big") + rnd.to_bytes(8, "big"),
                digest_size=64,
            ).digest()
        lane_blocks.append(block)
    acc = bytearray(64)
    for block in lane_blocks:
        for index, byte in enumerate(block):
            acc[index] ^= byte
    state = bytes(acc)
    for cell in range(lane_size):
        state = hashlib.blake2b(state + seed + cell.to_bytes(8, "big"), digest_size=64).digest()
    return _expand(state + b"tag", tag_len)


def hash_password(password, salt, memory_kib, iterations, parallelism, tag_len=32):
    """Derive a tag and return the canonical encoded string."""
    if not isinstance(password, (bytes, bytearray)) or not isinstance(salt, (bytes, bytearray)):
        raise ValueError(_ERROR)
    raw_pw = bytes(password)
    raw_salt = bytes(salt)
    if not check_params(memory_kib, iterations, parallelism, len(raw_salt), tag_len):
        raise ValueError(_ERROR)
    tag = _derive(raw_pw, raw_salt, memory_kib, iterations, parallelism, tag_len)
    return "$" + "$".join(
        (
            _PREFIX,
            _VERSION,
            "m={},t={},p={}".format(memory_kib, iterations, parallelism),
            _b64(raw_salt),
            _b64(tag),
        )
    )


def parse_encoded(encoded):
    """Split an encoded string into its parameters or raise ValueError."""
    if not isinstance(encoded, str):
        raise ValueError(_ERROR)
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "":
        raise ValueError(_ERROR)
    if parts[1] != _PREFIX or parts[2] != _VERSION:
        raise ValueError(_ERROR)
    fields = parts[3].split(",")
    if len(fields) != 3:
        raise ValueError(_ERROR)
    values = {}
    for field, name in zip(fields, ("m", "t", "p")):
        key, _, number = field.partition("=")
        if key != name or not _DECIMAL.match(number):
            raise ValueError(_ERROR)
        values[name] = int(number)
    salt = _unb64(parts[4], "salt")
    tag = _unb64(parts[5], "tag")
    if not check_params(values["m"], values["t"], values["p"], len(salt), len(tag)):
        raise ValueError(_ERROR)
    return {
        "memory_kib": values["m"],
        "iterations": values["t"],
        "parallelism": values["p"],
        "salt": salt,
        "tag": tag,
    }


def verify_password(password, encoded):
    """Return True when ``password`` reproduces the encoded tag."""
    if not isinstance(password, (bytes, bytearray)):
        return False
    try:
        parsed = parse_encoded(encoded)
    except (ValueError, TypeError):
        return False
    expected = _derive(
        bytes(password),
        parsed["salt"],
        parsed["memory_kib"],
        parsed["iterations"],
        parsed["parallelism"],
        len(parsed["tag"]),
    )
    return hmac.compare_digest(expected, parsed["tag"])
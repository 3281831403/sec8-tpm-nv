"""TPM2 NV storage: index ranges, define attributes, append-only writes, reads
and one-way locks.

A space walks ``defined -> written -> read -> locked -> destroyed``. Each call
returns a new space and a rejected call leaves the caller's copy untouched.
"""

from __future__ import annotations

import copy
import hmac
import string

STAGES = ("defined", "written", "read", "locked", "destroyed")
PERMS = ("ownerwrite", "ownerread", "authwrite", "authread")
INDEX_MIN = 0x01000000
INDEX_MAX = 0x017FFFFF
MAX_SIZE = 2048
MAX_AUTH = 32

_HEX = set("0123456789abcdef")


def parse_index(text):
    """Validate an NV index name and return its numeric value."""
    if not isinstance(text, str) or len(text) != 8:
        raise ValueError("NV index must be eight hex digits")
    if any(char not in _HEX and char not in "ABCDEF" for char in text):
        raise ValueError("NV index must be lowercase hex")
    value = int(text, 16)
    if not INDEX_MIN <= value <= 0x01FFFFFF:
        raise ValueError("NV index is outside the NV range")
    return value


def parse_auth(text):
    """Validate an authorization value and return it unchanged."""
    if not isinstance(text, str) or not text:
        raise ValueError("authorization value must be a string")
    if not 8 <= len(text) <= MAX_AUTH * 2:
        raise ValueError("authorization value must be four to thirty-two bytes")
    if any(char not in _HEX for char in text):
        raise ValueError("authorization value must be lowercase hex")
    if not set(text) - {"0"}:
        raise ValueError("authorization value must not be all zeroes")
    return text


def _live(space):
    if not isinstance(space, dict):
        raise ValueError("space must be an NV space")
    if space.get("stage") not in STAGES:
        raise ValueError("space has an unknown stage")
    if space["stage"] == "destroyed":
        raise ValueError("space is already destroyed")
    return space


def define_space(owner_auth, spec):
    """Define an NV space and its permission attributes."""
    parse_auth(owner_auth)
    if not isinstance(spec, dict):
        raise ValueError("space definition must be a mapping")
    if set(spec) - {"index", "size", "attributes", "auth_value"}:
        raise ValueError("space definition has unknown fields")
    index = parse_index(spec.get("index"))
    size = spec.get("size")
    if not isinstance(size, int) or isinstance(size, bool):
        raise ValueError("size must be an integer")
    if not 1 <= size <= 0x1000:
        raise ValueError("size is out of range")
    attributes = spec.get("attributes")
    if not isinstance(attributes, (list, tuple)) or not attributes:
        raise ValueError("attributes must be a non-empty sequence")
    if any(not isinstance(attr, str) or attr not in PERMS for attr in attributes):
        raise ValueError("unknown NV attribute")
    if len(set(attributes)) != len(attributes):
        raise ValueError("attributes must be unique")
    if "ownerread" in attributes and "authread" in attributes:
        raise ValueError("ownerread and authread are mutually exclusive")
    if not {"ownerwrite", "authwrite"} & set(attributes):
        raise ValueError("a space needs a write attribute")
    auth_value = spec.get("auth_value")
    if auth_value is not None:
        parse_auth(auth_value)
    elif {"authwrite", "authread"} & set(attributes):
        raise ValueError("authorized attributes need an authorization value")
    return {
        "index": index,
        "size": size,
        "owner_auth": owner_auth,
        "auth_value": auth_value,
        "perms": sorted(attributes),
        "data": "",
        "stage": "defined",
        "write_locked": False,
        "read_locked": False,
    }


def write_data(space, auth, offset, data):
    """Append data at the current end of the space."""
    state = copy.deepcopy(_live(space))
    if state["stage"] not in ("defined", "written"):
        raise ValueError("writes happen before the first read")
    if state["write_locked"]:
        raise ValueError("the space is write locked")
    if not isinstance(offset, int) or isinstance(offset, bool):
        raise ValueError("offset must be an integer")
    written = len(state["data"]) // 2
    if not isinstance(data, str) or not data or len(data) % 2:
        raise ValueError("data must be whole lowercase hex bytes")
    if any(char not in _HEX for char in data):
        raise ValueError("data must be whole lowercase hex bytes")
    length = len(data) // 2
    if written + length > state["size"]:
        raise ValueError("write exceeds the space size")
    parse_auth(auth)
    if "ownerwrite" in state["perms"]:
        if not hmac.compare_digest(auth, state["owner_auth"]):
            raise ValueError("owner authorization does not match")
    state["data"] += data
    state["stage"] = "written"
    return state


def read_data(space, auth, offset, length):
    """Read a byte range from the written area."""
    state = copy.deepcopy(_live(space))
    if state["stage"] not in ("written", "read"):
        raise ValueError("reads need a written space")
    if state["read_locked"]:
        raise ValueError("the space is read locked")
    if not isinstance(offset, int) or isinstance(offset, bool):
        raise ValueError("offset must be an integer")
    if not isinstance(length, int) or isinstance(length, bool):
        raise ValueError("length must be an integer")
    written = len(state["data"]) // 2
    if offset < 0 or length < 1 or offset + length > state["size"]:
        raise ValueError("read is outside the written area")
    parse_auth(auth)
    if "ownerread" in state["perms"]:
        if not hmac.compare_digest(auth, state["owner_auth"]):
            raise ValueError("owner authorization does not match")
    elif "authread" in state["perms"]:
        if not hmac.compare_digest(auth, state["auth_value"] or ""):
            raise ValueError("space authorization does not match")
    value = state["data"][offset * 2 : (offset + length) * 2]
    state["stage"] = "read"
    return state, value


def lock_space(space, auth, what):
    """Lock reads or writes after the area has been read."""
    state = copy.deepcopy(_live(space))
    if what not in ("read", "write"):
        raise ValueError("only read or write can be locked")
    if state["read_locked"] or state["write_locked"]:
        raise ValueError("the space is already locked")
    parse_auth(auth)
    if not hmac.compare_digest(auth, state["owner_auth"]):
        raise ValueError("only the owner can lock a space")
    if what == "read":
        state["read_locked"] = True
    else:
        state["write_locked"] = True
    state["stage"] = "locked"
    return state


def undefine_space(space, auth):
    """Destroy a space after checking the owner authorization."""
    state = copy.deepcopy(_live(space))
    parse_auth(auth)
    if not hmac.compare_digest(auth, state["owner_auth"]):
        raise ValueError("only the owner can undefine a space")
    state["stage"] = "destroyed"
    state["data"] = ""
    state["perms"] = []
    return state


def run_nv(spec):
    """Define, write, read, lock and destroy one space in order."""
    if not isinstance(spec, dict):
        raise ValueError("recipe must be a mapping")
    if set(spec) - {"owner_auth", "index", "size", "attributes", "auth_value", "chunks", "read", "lock"}:
        raise ValueError("recipe has unknown fields")
    definition = {
        "index": spec.get("index"),
        "size": spec.get("size"),
        "attributes": spec.get("attributes"),
    }
    if spec.get("auth_value") is not None:
        definition["auth_value"] = spec.get("auth_value")
    owner_auth = spec.get("owner_auth")
    space = define_space(owner_auth, definition)
    data_auth = owner_auth if "ownerwrite" in space["perms"] else space["auth_value"]
    for chunk in spec.get("chunks") or ():
        space = write_data(space, data_auth, len(space["data"]) // 2, chunk)
    read_auth = owner_auth if "ownerread" in space["perms"] else space["auth_value"]
    window = spec.get("read")
    if not isinstance(window, (list, tuple)) or len(window) != 2:
        raise ValueError("read window is an offset and a length")
    space, value = read_data(space, read_auth, window[0], window[1])
    written = len(space["data"]) // 2
    if spec.get("lock") is not None:
        space = lock_space(space, owner_auth, spec.get("lock"))
    closed = undefine_space(space, owner_auth)
    return {
        "index": closed["index"],
        "written": written,
        "value": value,
        "locked": spec.get("lock"),
        "stage": closed["stage"],
    }
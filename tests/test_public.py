"""Public contract tests for TPM2 NV storage."""

from __future__ import annotations

import pytest

from tpmnv import (
    define_space,
    lock_space,
    parse_auth,
    parse_index,
    read_data,
    run_nv,
    undefine_space,
    write_data,
)

OWNER = "a1b2c3d4e5f60718"
SPACE_AUTH = "0f1e2d3c4b5a6978"


def definition(**kwargs):
    base = {
        "index": "01000020",
        "size": 64,
        "attributes": ["ownerwrite", "ownerread"],
    }
    base.update(kwargs)
    return define_space(OWNER, base)


def test_index_and_auth_are_canonical() -> None:
    assert parse_index("01000020") == 0x01000020
    assert parse_index("017fffff") == 0x017FFFFF
    for bad in ("0100002A", "0100002", "01fffff", "", 0x01000020):
        with pytest.raises(ValueError):
            parse_index(bad)
    with pytest.raises(ValueError):
        parse_index("00ffffff")
    with pytest.raises(ValueError):
        parse_index("01800000")
    assert parse_auth(OWNER) == OWNER
    with pytest.raises(ValueError):
        parse_auth("a1b2c3d4e")
    with pytest.raises(ValueError):
        parse_auth("00000000")
    with pytest.raises(ValueError):
        parse_auth("A1B2C3D4")
    with pytest.raises(ValueError):
        parse_auth("a1b2c3")


def test_definition_attributes_and_size() -> None:
    space = definition()
    assert space["stage"] == "defined"
    assert space["perms"] == ["ownerread", "ownerwrite"]
    with pytest.raises(ValueError):
        definition(size=0)
    with pytest.raises(ValueError):
        definition(size=2049)
    with pytest.raises(ValueError):
        definition(size=4096)
    with pytest.raises(ValueError):
        definition(attributes=["ownerwrite"])
    with pytest.raises(ValueError):
        definition(attributes=["ownerwrite", "authwrite", "ownerread"], auth_value=SPACE_AUTH)
    with pytest.raises(ValueError):
        definition(attributes=["authwrite", "authread"])
    with pytest.raises(ValueError):
        definition(attributes=["ownerwrite", "ownerread", "policywrite"])


def test_writes_are_ordered_appends() -> None:
    space = definition()
    first = write_data(space, OWNER, 0, "0011")
    assert first["data"] == "0011"
    assert first["stage"] == "written"
    second = write_data(first, OWNER, 2, "2233")
    assert second["data"] == "00112233"
    with pytest.raises(ValueError):
        write_data(second, OWNER, 1, "44")
    with pytest.raises(ValueError):
        write_data(second, OWNER, 5, "44")
    with pytest.raises(ValueError):
        write_data(first, OWNER, 2, "a" * 200)
    with pytest.raises(ValueError):
        write_data(first, "ffffffffffffffff", 2, "44")


def test_reads_and_locks_follow_the_stage_order() -> None:
    space = write_data(definition(), OWNER, 0, "00112233")
    state, value = read_data(space, OWNER, 1, 2)
    assert value == "1122"
    assert state["stage"] == "read"
    with pytest.raises(ValueError):
        read_data(state, OWNER, 3, 2)
    with pytest.raises(ValueError):
        read_data(state, OWNER, 0, 0)
    with pytest.raises(ValueError):
        lock_space(space, OWNER, "read")
    locked = lock_space(state, OWNER, "read")
    assert locked["stage"] == "locked"
    with pytest.raises(ValueError):
        read_data(locked, OWNER, 0, 1)
    with pytest.raises(ValueError):
        lock_space(locked, OWNER, "write")
    with pytest.raises(ValueError):
        undefine_space(locked, "ffffffffffffffff")


def test_recipe_runs_define_to_destroy() -> None:
    spec = {
        "owner_auth": OWNER,
        "index": "01000020",
        "size": 64,
        "attributes": ["ownerwrite", "ownerread"],
        "chunks": ["0011", "2233"],
        "read": [0, 4],
        "lock": "write",
    }
    result = run_nv(spec)
    assert result["stage"] == "destroyed"
    assert result["index"] == 0x01000020
    assert result["written"] == 4
    assert result["value"] == "00112233"
    with pytest.raises(ValueError):
        run_nv(dict(spec, read=[4, 1]))
    with pytest.raises(ValueError):
        run_nv(dict(spec, size=4096))
    with pytest.raises(ValueError):
        run_nv(dict(spec, extra=1))
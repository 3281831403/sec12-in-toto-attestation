"""Public smoke tests for in-toto layout verification."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from intotopro import (
    STAGES,
    canonical_link,
    check_chain,
    judge_policy,
    keyid_for,
    parse_layout,
    parse_link,
    profile,
    run_layout,
    verify_links,
)

D1 = "a" * 64
D2 = "b" * 64
D3 = "c" * 64
D4 = "d" * 64
NOW = 1_700_000_000
FUTURE = NOW + 1000
FIELDS = ("name", "command", "materials", "products", "byproducts")


def pair(name):
    public = "pub-" + name
    return keyid_for(public), public


def keymap(*names):
    return dict(pair(name) for name in names)


def sign(name, payload):
    keyid, public = pair(name)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
    return {
        "keyid": keyid,
        "sig": hmac.new(public.encode("ascii"), body, hashlib.sha256).hexdigest(),
    }


def step(name, names, command, threshold=2):
    return {
        "name": name,
        "pubkeys": [pair(item)[0] for item in names],
        "threshold": threshold,
        "command": list(command),
    }


def layout_doc(steps, keys, inspect=None, expires=FUTURE, version=1):
    return {
        "keys": keys,
        "steps": steps,
        "inspect": list(inspect or []),
        "expires": expires,
        "version": version,
    }


def link_doc(name, command, materials, products, signers, ret=0):
    payload = {
        "name": name,
        "command": list(command),
        "materials": {path: {"sha256": digest} for path, digest in materials.items()},
        "products": {path: {"sha256": digest} for path, digest in products.items()},
        "byproducts": {"return": ret},
    }
    document = {field: payload[field] for field in FIELDS}
    document["signatures"] = [sign(item, payload) for item in signers]
    return document


def chain_setup():
    keys = keymap("a1", "a2", "b1", "b2")
    steps = [
        step("build", ("a1", "a2"), ["cc", "-o"]),
        step("pack", ("b1", "b2"), ["tar"]),
    ]
    layout = parse_layout(layout_doc(steps, keys))
    build = link_doc("build", ["cc", "-o"], {"src/x.c": D1}, {"out/x.o": D2, "out/extra": D4}, ("a1", "a2"))
    pack = link_doc("pack", ["tar"], {"out/x.o": D2}, {"pkg.tar": D3}, ("b1", "b2"))
    return keys, layout, build, pack


def test_profile_and_canonical_bytes():
    front = profile()
    assert front["policy"] == "strict"
    assert front["max_steps"] == 8 and front["max_artifacts"] == 16
    assert front["stages"] == list(STAGES)
    assert canonical_link({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    payload = {"name": "build", "command": ["cc"], "materials": {}, "products": {}, "byproducts": {"return": 0}}
    raw = canonical_link(payload)
    assert b" " not in raw and raw.startswith(b'{"byproducts"')
    with pytest.raises(ValueError):
        profile("loose")


def test_layout_shape_and_step_names():
    keys = keymap("a1", "a2", "b1")
    steps = [step("build", ("a1", "a2"), ["cc", "-o"]), step("pack", ("b1",), ["tar"], threshold=1)]
    parsed = parse_layout(layout_doc(steps, keys))
    assert parsed["state"] == "layout" and parsed["stages"] == ["layout"]
    assert [item["name"] for item in parsed["steps"]] == ["build", "pack"]

    doubled = [step("build", ("a1", "a2"), ["cc"]), step("build", ("b1",), ["tar"], threshold=1)]
    with pytest.raises(ValueError):
        parse_layout(layout_doc(doubled, keys))

    thin = [step("build", ("a1",), ["cc"], threshold=2)]
    with pytest.raises(ValueError):
        parse_layout(layout_doc(thin, keys))

    unknown = [step("build", ("zz",), ["cc"], threshold=1)]
    with pytest.raises(ValueError):
        parse_layout(layout_doc(unknown, keys))

    collided = layout_doc(steps, keys, inspect=[{"name": "build", "run": ["scan"]}])
    with pytest.raises(ValueError):
        parse_layout(collided)


def test_link_shape_and_artifact_paths():
    good = link_doc("build", ["cc"], {"src/a.c": D1}, {"out/a.o": D2}, ("a1", "a2"))
    parsed = parse_link(good)
    assert parsed["state"] == "link" and parsed["stages"] == list(STAGES[:2])
    assert [item["path"] for item in parsed["materials"]] == ["src/a.c"]

    for path in ("../a.c", "/abs.c", "dir\\file.c"):
        with pytest.raises(ValueError):
            parse_link(link_doc("build", ["cc"], {path: D1}, {}, ("a1",)))

    upper = link_doc("build", ["cc"], {}, {"out/a.o": D2.upper()}, ("a1",))
    with pytest.raises(ValueError):
        parse_link(upper)

    missing = link_doc("build", ["cc"], {}, {}, ("a1",))
    del missing["byproducts"]
    with pytest.raises(ValueError):
        parse_link(missing)

    noisy = link_doc("build", ["cc"], {}, {}, ("a1",))
    noisy["byproducts"] = {"return": 0, "stdout": "build log"}
    with pytest.raises(ValueError):
        parse_link(noisy)


def test_link_signatures_and_commands():
    keys, layout, _, _ = chain_setup()
    good = link_doc("build", ["cc", "-o"], {}, {"out/x.o": D2}, ("a1", "a2"))
    verified = verify_links(layout, {"build": parse_link(good), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)
    assert verified["state"] == "verified" and verified["stages"] == list(STAGES[:3])
    assert verified["steps"][0]["signers"] == sorted([pair("a1")[0], pair("a2")[0]])

    mismatch = link_doc("build", ["cc", "-O2"], {}, {"out/x.o": D2}, ("a1", "a2"))
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(mismatch), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)

    single = link_doc("build", ["cc", "-o"], {}, {"out/x.o": D2}, ("a1",))
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(single), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)

    doubled = link_doc("build", ["cc", "-o"], {}, {"out/x.o": D2}, ("a1", "a1", "a2"))
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(doubled), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)

    shouty = link_doc("build", ["cc", "-o"], {}, {"out/x.o": D2}, ("a1", "a2"))
    shouty["signatures"] = [dict(entry, sig=entry["sig"].upper()) for entry in shouty["signatures"]]
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(shouty), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)

    tail = link_doc("build", ["cc", "-o"], {}, {"out/x.o": D2}, ("a1", "a2"))
    tail["signatures"][0] = dict(tail["signatures"][0], sig=tail["signatures"][0]["sig"][:32] + "0" * 32)
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(tail), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)

    foreign = link_doc("build", ["cc", "-o"], {}, {"out/x.o": D2}, ("a1", "b1"))
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(foreign), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2")))}, keys)

    spare = link_doc("extra", ["x"], {}, {}, ("a1",))
    with pytest.raises(ValueError):
        verify_links(layout, {"build": parse_link(good), "pack": parse_link(link_doc("pack", ["tar"], {}, {}, ("b1", "b2"))), "extra": parse_link(spare)}, keys)


def test_chain_continuity_and_policy():
    keys, layout, build, pack = chain_setup()
    verified = verify_links(layout, {"build": parse_link(build), "pack": parse_link(pack)}, keys)
    chained = check_chain(verified, {"pkg.tar": D3})
    assert chained["state"] == "chained" and chained["stages"] == list(STAGES[:4])
    assert chained["products"] == [{"path": "pkg.tar", "sha256": D3}]

    broken = link_doc("pack", ["tar"], {"out/x.o": D4}, {"pkg.tar": D3}, ("b1", "b2"))
    with pytest.raises(ValueError):
        check_chain(verify_links(layout, {"build": parse_link(build), "pack": parse_link(broken)}, keys), {"pkg.tar": D3})

    with pytest.raises(ValueError):
        check_chain(verified, {"pkg.tar": D3, "other.tar": D3})

    thin = [
        step("build", ("a1", "a2"), ["cc", "-o"], threshold=1),
        step("pack", ("b1", "b2"), ["tar"]),
    ]
    thin_layout = parse_layout(layout_doc(thin, keys))
    thin_build = link_doc("build", ["cc", "-o"], {"src/x.c": D1}, {"out/x.o": D2}, ("a1",))
    tested = check_chain(verify_links(thin_layout, {"build": parse_link(thin_build), "pack": parse_link(pack)}, keys), {"pkg.tar": D3})
    relaxed = judge_policy(tested, "relaxed", now=0)
    assert relaxed["state"] == "judged" and relaxed["weak"] == ["build"] and relaxed["returns"] == []
    with pytest.raises(ValueError):
        judge_policy(tested, "strict", now=0)

    out = run_layout(layout_doc(thin, keys), {"build": thin_build, "pack": pack}, keys, {"pkg.tar": D3}, "relaxed", now=0)
    assert out["state"] == "attested" and out["stages"] == list(STAGES)
    assert out["weak"] == ["build"] and out["products"] == [{"path": "pkg.tar", "sha256": D3}]

    stale = run_layout(layout_doc(thin, keys), {"build": thin_build, "pack": pack}, keys, {"pkg.tar": D3}, "relaxed", now=FUTURE)
    assert stale["state"] == "rejected" and stale["stage"] == "policy" and stale["stages"] == list(STAGES[:5])
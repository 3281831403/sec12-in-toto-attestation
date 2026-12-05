"""in-toto layout attestation: links, thresholds, chain continuity."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid link metadata"
STAGES = ("layout", "links", "verify", "chain", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
HEX_CHARS = frozenset("0123456789abcdef")
HASH_ALGS = ("sha256",)
STRICT_THRESHOLD = 2
MAX_KEYS = 8
MAX_STEPS = 8
MAX_STEP_KEYS = 3
MAX_INSPECT = 4
MAX_ARTIFACTS = 16
MAX_SIGNATURES = 4
MAX_COMMAND = 6
MAX_TOKEN = 64
MAX_PATH = 128
MAX_NAME = 32
MAX_THRESHOLD = 3
FIELDS = ("name", "command", "materials", "products", "byproducts")
BYPRODUCT_FIELDS = ("return",)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME)
    if not text[0].islower():
        raise ValueError(ERROR)
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in text):
        raise ValueError(ERROR)
    return text


def _path(value):
    text = _text(value, MAX_PATH)
    if text.startswith(("/", "\\")) or "\\" in text or ".." in text:
        raise ValueError(ERROR)
    return text


def keyid_for(public):
    """Derive the key id that a verifier expects for one public key string."""
    text = _text(public, MAX_TOKEN)
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:32]


def canonical_link(payload):
    """Serialize the signed part of a link into canonical bytes."""
    return json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def _command(value):
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_COMMAND:
        raise ValueError(ERROR)
    return [_text(item, MAX_TOKEN) for item in value]


def _artifacts(value):
    if not isinstance(value, dict) or len(value) > MAX_ARTIFACTS:
        raise ValueError(ERROR)
    out = []
    for path, digests in value.items():
        name = _path(path)
        if not isinstance(digests, dict) or set(digests) != set(HASH_ALGS):
            raise ValueError(ERROR)
        out.append({"path": name, "sha256": _hexid(digests["sha256"], 64)})
    return sorted(out, key=lambda item: item["path"])


def _signatures(entries):
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SIGNATURES:
        raise ValueError(ERROR)
    out = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"keyid", "sig"}:
            raise ValueError(ERROR)
        out.append({"keyid": _hexid(entry["keyid"], 32), "sig": entry["sig"]})
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "steps": [],
        "weak": [],
        "returns": [],
        "products": [],
    }


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the layout budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "strict_threshold": STRICT_THRESHOLD,
        "max_steps": MAX_STEPS,
        "max_step_keys": MAX_STEP_KEYS,
        "max_artifacts": MAX_ARTIFACTS,
        "max_signatures": MAX_SIGNATURES,
        "hash_algs": list(HASH_ALGS),
        "stages": list(STAGES),
    }


def parse_layout(document):
    """Validate a layout and normalize its keys, steps and inspections."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"keys", "steps", "inspect", "expires", "version"}:
        raise ValueError(ERROR)
    expires = _count(document["expires"], 0, 10**10)
    version = _count(document["version"], 1, 10**6)
    raw_keys = document["keys"]
    if not isinstance(raw_keys, dict) or not 1 <= len(raw_keys) <= MAX_KEYS:
        raise ValueError(ERROR)
    keys = {}
    for keyid, public in raw_keys.items():
        _hexid(keyid, 32)
        text = _text(public, MAX_TOKEN)
        if keyid_for(text) != keyid:
            raise ValueError(ERROR)
        keys[keyid] = text
    raw_steps = document["steps"]
    if not isinstance(raw_steps, list) or not 1 <= len(raw_steps) <= MAX_STEPS:
        raise ValueError(ERROR)
    steps = []
    names = []
    for entry in raw_steps:
        if not isinstance(entry, dict):
            raise ValueError(ERROR)
        if set(entry) != {"name", "pubkeys", "threshold", "command"}:
            raise ValueError(ERROR)
        name = _name(entry["name"])
        if name in names:
            raise ValueError(ERROR)
        names.append(name)
        pubkeys = entry["pubkeys"]
        if not isinstance(pubkeys, list) or not 1 <= len(pubkeys) <= MAX_STEP_KEYS:
            raise ValueError(ERROR)
        resolved = []
        for item in pubkeys:
            keyid = _hexid(item, 32)
            if keyid not in keys or keyid in resolved:
                raise ValueError(ERROR)
            resolved.append(keyid)
        threshold = _count(entry["threshold"], 1, MAX_THRESHOLD)
        if threshold > len(resolved):
            raise ValueError(ERROR)
        steps.append(
            {
                "name": name,
                "pubkeys": tuple(resolved),
                "threshold": threshold,
                "command": _command(entry["command"]),
            }
        )
    raw_inspect = document["inspect"]
    if not isinstance(raw_inspect, list) or len(raw_inspect) > MAX_INSPECT:
        raise ValueError(ERROR)
    inspect = []
    for entry in raw_inspect:
        if not isinstance(entry, dict) or set(entry) != {"name", "run"}:
            raise ValueError(ERROR)
        name = _name(entry["name"])
        if name in names:
            raise ValueError(ERROR)
        names.append(name)
        inspect.append({"name": name, "run": _command(entry["run"])})
    return {
        "state": "layout",
        "stage": "layout",
        "stages": list(STAGES[:1]),
        "expires": expires,
        "version": version,
        "keys": keys,
        "steps": steps,
        "inspect": inspect,
    }


def parse_link(document):
    """Validate one link document and normalize its artifact sets."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != set(FIELDS) | {"signatures"}:
        raise ValueError(ERROR)
    payload = {
        "name": _name(document["name"]),
        "command": _command(document["command"]),
        "materials": {
            item["path"]: {"sha256": item["sha256"]}
            for item in _artifacts(document["materials"])
        },
        "products": {
            item["path"]: {"sha256": item["sha256"]}
            for item in _artifacts(document["products"])
        },
        "byproducts": _byproducts(document["byproducts"]),
    }
    return {
        "state": "link",
        "stage": "links",
        "stages": list(STAGES[:2]),
        "name": payload["name"],
        "payload": payload,
        "materials": _artifacts(document["materials"]),
        "products": _artifacts(document["products"]),
        "signatures": _signatures(document["signatures"]),
    }


def _byproducts(value):
    if not isinstance(value, dict) or set(value) != {"return"}:
        raise ValueError(ERROR)
    return {"return": _count(value["return"], 0, 255)}


def _proof(signature):
    if not isinstance(signature, str) or len(signature) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in signature):
        raise ValueError(ERROR)
    return signature


def _verify(payload, entries, keys, allowed, threshold):
    payload_bytes = canonical_link(payload)
    seen = []
    for entry in entries:
        keyid = entry["keyid"]
        if keyid not in keys or keyid not in allowed:
            raise ValueError(ERROR)
        expected = hmac.new(
            keys[keyid].encode("ascii"), payload_bytes, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, _proof(entry["sig"])):
            raise ValueError(ERROR)
        seen.append(keyid)
    if len(seen) != len(set(seen)):
        raise ValueError(ERROR)
    if len(set(seen)) < threshold:
        raise ValueError(ERROR)
    return sorted(set(seen))


def verify_links(layout, links, keys):
    """Check link names, commands and per-step signature thresholds."""
    if layout.get("state") != "layout":
        return layout
    if not isinstance(links, dict) or not links:
        raise ValueError(ERROR)
    wanted = [step["name"] for step in layout["steps"]]
    if set(links) != set(wanted):
        raise ValueError(ERROR)
    steps = []
    for step in layout["steps"]:
        name = step["name"]
        link = links[name]
        if link.get("state") != "link":
            raise ValueError(ERROR)
        if list(link["payload"]["command"]) != list(step["command"]):
            raise ValueError(ERROR)
        signers = _verify(
            link["payload"], link["signatures"], keys, step["pubkeys"], step["threshold"]
        )
        steps.append(
            {
                "name": name,
                "threshold": step["threshold"],
                "command": list(step["command"]),
                "signers": signers,
                "materials": link["materials"],
                "products": link["products"],
                "return": link["payload"]["byproducts"]["return"],
            }
        )
    return {
        "state": "verified",
        "stage": "verify",
        "stages": list(STAGES[:3]),
        "expires": layout["expires"],
        "version": layout["version"],
        "steps": steps,
        "weak": [],
        "returns": [],
        "products": [],
    }


def _map(entries):
    return {item["path"]: item["sha256"] for item in entries}


def check_chain(state, targets):
    """Check that each step consumes what the previous step produced."""
    if state.get("state") != "verified":
        return state
    if not isinstance(targets, dict) or not targets:
        raise ValueError(ERROR)
    for path, digest in targets.items():
        _path(path)
        _hexid(digest, 64)
    steps = state["steps"]
    for index in range(1, len(steps)):
        produced = _map(steps[index - 1]["products"])
        consumed = _map(steps[index]["materials"])
        for path, digest in consumed.items():
            if produced.get(path) != digest:
                raise ValueError(ERROR)
    final = _map(steps[-1]["products"])
    if set(final) != set(targets):
        raise ValueError(ERROR)
    for path, digest in targets.items():
        if final[path] != digest:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "chained"
    out["stage"] = "chain"
    out["stages"] = list(STAGES[:4])
    out["products"] = [{"path": path, "sha256": final[path]} for path in sorted(final)]
    return out


def judge_policy(state, policy=DEFAULT_POLICY, now=0, floor=1):
    """Judge freshness, anti rollback and the step hardening policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "chained":
        return state
    if state["expires"] <= now:
        raise ValueError(ERROR)
    if state["version"] < floor:
        raise ValueError(ERROR)
    weak = sorted(step["name"] for step in state["steps"] if step["threshold"] < STRICT_THRESHOLD)
    returns = sorted(step["name"] for step in state["steps"] if step["return"] != 0)
    if policy == "strict":
        if weak or returns:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:5])
    out["weak"] = weak
    out["returns"] = returns
    out["policy"] = policy
    return out


def run_layout(layout, links, keys, targets, policy=DEFAULT_POLICY, now=0, floor=1):
    """Walk layout, links, verify, chain, policy and verdict over one run."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_layout(layout)
    except ValueError:
        return _reject("layout", "malformed_layout")
    if not isinstance(links, dict):
        return _reject("links", "malformed_link")
    try:
        parsed_links = {}
        for name, document in links.items():
            parsed_links[name] = parse_link(document)
    except ValueError:
        return _reject("links", "malformed_link")
    try:
        verified = verify_links(parsed, parsed_links, keys)
    except ValueError:
        return _reject("verify", "link_verification")
    try:
        chained = check_chain(verified, targets)
    except ValueError:
        return _reject("chain", "chain_broken")
    try:
        judged = judge_policy(chained, policy, now, floor)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "attested",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "steps": [step["name"] for step in judged["steps"]],
        "weak": list(judged["weak"]),
        "returns": list(judged["returns"]),
        "products": [dict(item) for item in judged["products"]],
        "policy": policy,
    }
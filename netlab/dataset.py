"""Local, model-free snapshot diagnosis corpus. No imported reports, tickets, prose or model outputs."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import tempfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from netlab.generate import generate
from netlab.history import world_at
from netlab.orchestrate import var_dir
from netlab.render import acl_line
from netlab.schemas import GenerationConfig, ScenarioSpec
from netlab.store import seal, unseal
from netlab.versions import GENERATOR_VERSION
from netlab.world import World

FORMAT = "netlab-snapshot-1"
SPLITS = ("train", "validation", "benchmark")
CHUNK = 256
# All variants of a given pair of site sizes stay together, even across independent builds.
# Hold out every HQ size and four branch sizes in both evaluation partitions.
BENCHMARK = {(2, 3), (3, 5), (4, 2), (5, 6)}
VALIDATION = {(2, 6), (3, 2), (4, 4), (5, 3)}
GROUPS = {
    "train": sorted({(h, b) for h in range(2, 6) for b in range(2, 7)} - VALIDATION - BENCHMARK),
    "validation": sorted(VALIDATION),
    "benchmark": sorted(BENCHMARK),
}


def compact(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _config(hq: int, branch: int) -> GenerationConfig:
    return GenerationConfig(hq_workstations=(hq, hq), branch_workstations=(branch, branch), evidence_completeness=1)


def _snapshot(w: World) -> dict[str, Any]:
    """Allowlist device observations. Never serialize the spec, evaluator annotations or internal path reasons."""
    result: dict[str, Any] = {"dns": w.topo.dns_zone, "devices": {}}
    for n, d in w.devices.items():
        entry: dict[str, Any] = {}
        if d.kind == "edge":
            entry["interfaces"] = {i.name: [i.ip, i.peer, i.admin_up] for i in d.interfaces.values()}
            entry["routes"] = {r.prefix: r.next_hop for r in d.routes}
            entry["acl"] = {name: [acl_line(r) for r in rules] for name, rules in d.acls.items()}
            entry["acl_in"] = d.acl_in
        elif d.kind == "switch":
            entry["ports"] = {i.name: [i.peer, i.vlan] for i in d.interfaces.values() if i.peer}
        else:
            entry["ip"] = w.primary_ip(n)
            if d.services:
                entry["services"] = {k: [s.port, s.running] for k, s in d.services.items()}
        result["devices"][n] = entry
    return result


def _observed_changes(spec: ScenarioSpec, current: World) -> list[tuple[str, str]]:
    """Independently check injected labels against actual state changes, including masked second faults."""
    changes = []
    for name, ip in spec.topology.dns_zone.items():
        if current.topo.dns_zone[name] != ip:
            changes.append(("dns_misconfiguration", f"dns:{name}"))
    for name, d in spec.topology.devices.items():
        live = current.device(name)
        for port, i in d.interfaces.items():
            if live.interfaces[port].admin_up != i.admin_up:
                changes.append(("interface_down", f"{name}:{port}"))
            if live.interfaces[port].vlan != i.vlan:
                changes.append(("l2_misconfiguration", f"{name}:{port}"))
        for r in d.routes:
            if r not in live.routes:
                changes.append(("routing", f"{name}:route:{r.prefix}"))
        for acl, rules in d.acls.items():
            if live.acls[acl] != rules:
                changes.append(("firewall_block", f"{name}:acl:{acl}"))
        for svc, unit in d.services.items():
            if live.services[svc].running != unit.running:
                changes.append(("service_down", f"{name}:service:{svc}"))
    return sorted(changes)


def example(spec: ScenarioSpec, split: str) -> tuple[dict, list[dict[str, str]]]:
    w = world_at(spec, 0)
    labels = sorted((f.fault_class, f.component) for f in spec.faults)
    if labels != _observed_changes(spec, w):
        raise ValueError("diagnosis disagrees with device state")
    snapshot = _snapshot(w)
    snapshot["intended_routes"] = {
        n: {r.prefix: r.next_hop for r in d.routes} for n, d in spec.topology.devices.items() if d.kind == "edge"
    }
    checks = []
    for f in spec.topology.intended_flows:
        result = w.flow_check(f.src, f.dst, f.proto, f.port, f.by_name)
        checks.append([f.src, f.dst, f.proto, f.port, f.by_name, result.ok])
    if bool(labels) != any(not check[-1] for check in checks):
        raise ValueError("diagnosis disagrees with end-to-end health")
    snapshot["connectivity"] = checks
    content = compact(snapshot)
    target = [{"fault_class": cls, "component": component} for cls, component in labels]
    messages = [{"role": "user", "content": content}]
    if split in ("train", "validation"):
        messages.append({"role": "assistant", "content": compact(target)})
    return {"id": hashlib.sha256(content.encode()).hexdigest(), "messages": messages}, target


def _root(name: str) -> Path:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("use a simple dataset name")
    return var_dir() / "datasets" / name


def _draw(split: str, count: int) -> Iterator[ScenarioSpec]:
    for _ in range(count):
        spec = generate(_config(*secrets.choice(GROUPS[split])))
        if not spec.seed_source.startswith("os-entropy") or set(spec.generation_inputs) != {"entropy"}:
            raise ValueError("fresh OS draws required")
        yield spec


def _private(spec: ScenarioSpec) -> dict:
    return {
        "size": [spec.config.hq_workstations[0], spec.config.branch_workstations[0]],
        "seed": str(spec.seed),
        "entropy": spec.generation_inputs["entropy"],
        "digest": spec.spec_sha256,
    }


def _replay(record: dict, split: str) -> ScenarioSpec:
    size = tuple(record["size"])
    if size not in GROUPS[split]:
        raise ValueError("wrong topology partition")
    spec = generate(_config(*size), int(record["seed"]), {"entropy": record["entropy"]})
    if spec.spec_sha256 != record["digest"]:
        raise ValueError("scenario replay mismatch")
    return spec


def _chunk_name(split: str, i: int) -> str:
    return f"{split}-{i:06d}.enc"


def _check_unique(spec: ScenarioSpec, row: dict, seeds: set[int], prompts: set[str]) -> None:
    if spec.seed in seeds or row["id"] in prompts:
        raise ValueError("repeated seed or duplicate prompt")
    prompts.add(row["id"])
    seeds.add(spec.seed)


def build(name: str, train: int, validation: int, benchmark: int) -> dict:
    counts = dict(zip(SPLITS, (train, validation, benchmark), strict=True))
    if min(counts.values()) < 1:
        raise ValueError("each split needs at least one row")
    dest = _root(name)
    if dest.exists():
        raise FileExistsError(dest)
    dest.parent.mkdir(mode=0o700, exist_ok=True)
    seeds: set[int] = set()
    prompts: set[str] = set()
    manifest = {"name": name, "format": FORMAT, "generator": GENERATOR_VERSION, "splits": {}}
    with tempfile.TemporaryDirectory(dir=dest.parent) as staging:
        root = Path(staging)
        private = root / "private"
        private.mkdir(mode=0o700)
        var = var_dir()
        for split, count in counts.items():
            digest = hashlib.sha256()
            with (root / f"{split}.jsonl").open("xb") as output:
                records = []
                for index, spec in enumerate(_draw(split, count)):
                    row, _ = example(spec, split)
                    _check_unique(spec, row, seeds, prompts)
                    line = (compact(row) + "\n").encode()
                    output.write(line)
                    digest.update(line)
                    records.append(_private(spec))
                    if len(records) == CHUNK or index + 1 == count:
                        seal(var, private / _chunk_name(split, index // CHUNK), compact(records))
                        records.clear()
            manifest["splits"][split] = {"rows": count, "sha256": digest.hexdigest()}
        seal(var, private / "manifest.enc", compact(manifest))
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        root.rename(dest)
    return manifest


def _manifest(root: Path) -> dict:
    manifest = json.loads(unseal(var_dir(), root / "private/manifest.enc"))
    if manifest != json.loads((root / "manifest.json").read_bytes()) or manifest["name"] != root.name:
        raise ValueError("manifest mismatch")
    if manifest["format"] != FORMAT or manifest["generator"] != GENERATOR_VERSION:
        raise ValueError("use the recorded dataset and generator versions")
    return manifest


def _verified_rows(root: Path, split: str, meta: dict) -> Iterator[tuple[ScenarioSpec, dict, list]]:
    """Read exactly the committed number of records. Reconstruct all prompts and labels from private draws."""
    digest = hashlib.sha256()
    var = var_dir()
    with (root / f"{split}.jsonl").open("rb") as source:
        for start in range(0, meta["rows"], CHUNK):
            records = json.loads(unseal(var, root / "private" / _chunk_name(split, start // CHUNK)))
            if len(records) != min(CHUNK, meta["rows"] - start):
                raise ValueError("wrong replay record count")
            for record in records:
                spec = _replay(record, split)
                row, target = example(spec, split)
                line = source.readline()
                if line != (compact(row) + "\n").encode():
                    raise ValueError(f"{split} row differs from replay")
                digest.update(line)
                yield spec, row, target
        if source.read(1) or digest.hexdigest() != meta["sha256"]:
            raise ValueError(f"{split} checksum mismatch")


def verify(name: str) -> dict:
    root = _root(name)
    manifest = _manifest(root)
    prompts: set[str] = set()
    seeds: set[int] = set()
    summaries = {}
    for split in SPLITS:
        counts, classes, groups, pairs = Counter(), Counter(), Counter(), Counter()
        for spec, row, target in _verified_rows(root, split, manifest["splits"][split]):
            _check_unique(spec, row, seeds, prompts)
            counts[len(target)] += 1
            classes.update(item["fault_class"] for item in target)
            if len(target) == 2:
                pairs["+".join(item["fault_class"] for item in target)] += 1
            sites = Counter(d.site for d in spec.topology.devices.values() if d.kind == "workstation")
            shape = tuple(sites[s.code] for s in spec.topology.sites)
            if shape not in GROUPS[split]:
                raise ValueError("actual network size violates topology split")
            groups[str(shape)] += 1
        summaries[split] = {
            "fault_counts": counts,
            "classes": classes,
            "topologies": groups,
            "distinct_fault_pairs": len(pairs),
        }
    return {"verified_rows": len(prompts), "unique_seeds": len(seeds), "splits": summaries}


def _answer(value: Any) -> set[tuple[str, str]] | None:
    if not isinstance(value, list) or len(value) > 2:
        return None
    result = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {"fault_class", "component"}:
            return None
        if not all(isinstance(v, str) and v for v in item.values()):
            return None
        result.add((item["fault_class"], item["component"]))
    return result if len(result) == len(value) else None


def score(name: str, predictions: Path, split: str = "benchmark") -> dict:
    """Exact unordered set match. No per-item feedback, no credit for missing or malformed predictions."""
    if split not in ("validation", "benchmark"):
        raise ValueError("score validation or benchmark only")
    root = _root(name)
    meta = _manifest(root)["splits"][split]
    answers = {}
    with predictions.open() as f:
        for line in f:
            row = json.loads(line)
            if not isinstance(row, dict) or set(row) != {"id", "prediction"} or not isinstance(row["id"], str):
                raise ValueError("expected JSONL records with id and prediction")
            if row["id"] in answers:
                raise ValueError("duplicate prediction id")
            answers[row["id"]] = _answer(row["prediction"])
    totals, hits = Counter(), Counter()
    invalid = missing = 0
    for _, row, target in _verified_rows(root, split, meta):
        totals[len(target)] += 1
        if row["id"] not in answers:
            missing += 1
            continue
        predicted = answers.pop(row["id"])
        if predicted is None:
            invalid += 1
        elif predicted == _answer(target):
            hits[len(target)] += 1
    if answers:
        raise ValueError("unknown prediction id")
    return {
        "split": split,
        "sha256": meta["sha256"],
        "rows": meta["rows"],
        "missing": missing,
        "invalid": invalid,
        "exact_match": hits.total() / totals.total(),
        "by_fault_count": {k: {"rows": n, "exact_match": hits[k] / n} for k, n in sorted(totals.items())},
    }

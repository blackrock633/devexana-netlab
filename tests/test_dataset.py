from __future__ import annotations

import hashlib
import json
import random
import secrets
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.exceptions import InvalidTag

from netlab import dataset
from netlab import orchestrate as orch
from netlab.artifacts import manifest, render_artifacts
from netlab.entropy import EntropyTape
from netlab.generate import GenerationError, coverage_cells, generate
from netlab.history import history
from netlab.schemas import GenerationConfig
from netlab.versions import LEGACY_GENERATOR


def test_draws_are_from_os_and_replay_is_offline(monkeypatch):
    calls = []
    original = secrets.token_bytes

    def spy(n):
        calls.append(n)
        return original(n)

    def forbidden(*args):
        pytest.fail("unexpected randomness source")

    monkeypatch.setattr(random, "Random", forbidden)
    monkeypatch.setattr(secrets, "token_bytes", spy)
    spec = generate()
    assert len(calls) >= 4
    assert "seed" not in orch.public_summary(spec)
    monkeypatch.setattr(secrets, "token_bytes", forbidden)
    monkeypatch.setattr(secrets, "randbits", forbidden)
    replay = generate(spec.config, spec.seed, spec.generation_inputs)
    assert replay.spec_sha256 == spec.spec_sha256
    with pytest.raises(GenerationError):
        generate(generation_inputs=spec.generation_inputs)


def test_entropy_transcript_consumption(monkeypatch):
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes([255, 4]) + bytes(n - 2))
    rng = EntropyTape()
    # randbelow(3) rejects the first two-bit sample (3) instead of taking it modulo 3.
    assert rng.randrange(3) == 0
    assert rng.getrandbits(0) == 0
    transcript = rng.finish()
    replay = EntropyTape(transcript)
    with pytest.raises(ValueError, match="unused"):
        replay.finish()
    assert replay.randrange(3) == 0
    assert replay.finish() == transcript
    with pytest.raises(ValueError, match="exhausted"):
        replay.random()


def test_legacy_replay_is_pinned():
    spec = generate(seed=17, version=LEGACY_GENERATOR)
    assert spec.spec_sha256 == "289e7a8e9d4670aafa4ea5d4ed3b97fa6bca4fddc02a3d0b33f51a9ae9b2c206"
    files = manifest(render_artifacts(spec)[0])
    assert (
        hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
        == "21e891e11d5a4925be284f6ec8c23ced029d03d4bac39211b0c8d8b6b84bd906"
    )
    assert orch.replay_spec(spec)["spec_identical"]


def test_parallel_balanced_and_immutable_storage():
    cfg = GenerationConfig(balanced=True, evidence_completeness=1, fault_count_weights={0: 1, 1: 1})
    assert {d for f, d in coverage_cells(cfg)} == {"none"}
    with ThreadPoolExecutor(4) as pool:
        cases = list(pool.map(orch.shuffle, [cfg] * 14))
    assert set(orch.ledger().values()) == {2} and len(orch.ledger()) == 7
    assert all(not s.evidence.degradations for s in cases)
    assert all(orch.load_spec(s.env_id) == s for s in cases)
    a, b = generate(seed=5), generate(GenerationConfig(difficulty=1), seed=5)
    orch.save_spec(a)
    with pytest.raises(FileExistsError):
        orch.save_spec(b)
    assert orch.load_spec(a.env_id) == a


def test_balanced_none_and_large_topologies():
    for seed in range(20):
        cfg = GenerationConfig(
            max_devices=64,
            hq_workstations=(18, 20),
            branch_workstations=(20, 25),
            evidence_completeness=0,
            balanced=True,
            difficulty=1,
        )
        spec = generate(cfg, seed, {"forced_fault": "healthy", "balanced_cell": "healthy|none"})
        assert not spec.faults and not spec.evidence.degradations
        assert all(e.t < 0 for e in history(spec))
        for d in spec.distractors:
            if d.kind == "unused_port_flap":
                name, port = d.target.split(":")
                assert not spec.topology.devices[name].interfaces[port].peer


def test_build_verify_score_and_privacy(tmp_path, monkeypatch):
    monkeypatch.setattr(dataset, "CHUNK", 3)
    monkeypatch.setattr(random, "Random", lambda *a: pytest.fail("PRNG in dataset generation"))
    m = dataset.build("test", 13, 4, 5)
    root = orch.var_dir() / "datasets/test"
    assert not orch.list_specs()
    assert not orch.ledger()
    verify = dataset.verify("test")
    assert verify["verified_rows"] == verify["unique_seeds"] == 22
    with pytest.raises(FileExistsError):
        dataset.build("test", 1, 1, 1)
    all_ids = set()
    for split in dataset.SPLITS:
        data = (root / f"{split}.jsonl").read_bytes()
        assert hashlib.sha256(data).hexdigest() == m["splits"][split]["sha256"]
        for line in data.splitlines():
            row = json.loads(line)
            msg = row["messages"]
            assert row["id"] not in all_ids
            all_ids.add(row["id"])
            assert set(row) == {"id", "messages"}
            assert set(json.loads(msg[0]["content"])) == {"devices", "dns", "intended_routes", "connectivity"}
            assert [x["role"] for x in msg] == (["user"] if split == "benchmark" else ["user", "assistant"])
            for key in ("entropy", "seed", "fault_class", "symptom_flows", "spec_sha256", "mutations", "password"):
                assert key not in msg[0]["content"]
    pred = tmp_path / "predictions"
    rows = list(dataset._verified_rows(root, "benchmark", m["splits"]["benchmark"]))
    answers = [json.dumps({"id": r["id"], "prediction": target[::-1]}) + "\n" for _, r, target in rows]
    pred.write_text("".join(answers))
    assert dataset.score("test", pred)["exact_match"] == 1
    pred.write_text(answers[0] + json.dumps({"id": rows[1][1]["id"], "prediction": "invalid"}))
    stats = dataset.score("test", pred)
    assert stats["exact_match"] == 0.2 and stats["missing"] == 3 and stats["invalid"] == 1
    pred.write_text(answers[0] * 2)
    with pytest.raises(ValueError, match="duplicate"):
        dataset.score("test", pred)
    pred.write_text('{"id":"wrong","prediction":[]}')
    with pytest.raises(ValueError, match="unknown"):
        dataset.score("test", pred)


def test_integrity_and_tamper_detection():
    dataset.build("audit", 2, 2, 2)
    root = orch.var_dir() / "datasets/audit"
    path = root / "train.jsonl"
    original = path.read_bytes()
    path.write_bytes(original + b"\n")
    with pytest.raises(ValueError, match="checksum"):
        dataset.verify("audit")
    path.write_bytes(original.replace(b'"user"', b'"other"', 1))
    with pytest.raises(ValueError, match="differs"):
        dataset.verify("audit")
    path.write_bytes(original)
    chunk = root / "private/train-000000.enc"
    chunk.write_bytes(chunk.read_bytes()[:-1])
    with pytest.raises(InvalidTag):
        dataset.verify("audit")


def test_generation_rejects_repeated_and_seeded_rows(monkeypatch):
    seeded = generate(seed=8)
    monkeypatch.setattr(dataset, "generate", lambda *a: seeded)
    with pytest.raises(ValueError, match="fresh"):
        dataset.build("bad", 2, 2, 2)
    assert not dataset._root("bad").exists()
    fresh = generate()
    monkeypatch.setattr(dataset, "generate", lambda *a: fresh)
    with pytest.raises(ValueError, match="repeated"):
        dataset.build("bad", 2, 2, 2)
    assert not dataset._root("bad").exists()


def test_compare_matches_mode_budget_and_first_attempt(monkeypatch):
    from types import SimpleNamespace

    from netlab.evaluate import EVALUATOR_VERSION

    runs = {}

    def add(label, when, score, mode="read_only", budget=60):
        name = f"{label}{when}"
        path = orch.var_dir() / "runs" / name
        path.mkdir()
        (path / "result.json.enc").touch()
        runs[name] = SimpleNamespace(
            env_id="env",
            spec_sha256="hash",
            started_at=when,
            run_id=name,
            mode=mode,
            measurements={"benchmark_eligible": True, "budget_seconds": budget, "evaluator_version": EVALUATOR_VERSION},
            agent={"label": label},
            overall=score,
        )

    monkeypatch.setattr(orch, "load_result", runs.get)
    add("a", "02", 1)
    add("a", "01", 0)
    add("b", "01", 1, mode="remediation")
    add("b", "02", 1, budget=120)
    assert orch.compare("a", "b")["paired_scenarios"] == 0
    add("a", "03", None, mode="remediation")
    add("b", "03", 0.5)
    report = orch.compare("a", "b")
    assert report["paired_scenarios"] == report["skipped_repeat_runs"] == report["skipped_unscored_pairs"] == 1
    assert report["mean_a"] == 0 and report["mean_b"] == 0.5


def test_audit_checks_records_and_ledger_without_exposing_truth():
    spec = orch.shuffle()
    report = orch.audit_store()
    assert report["integrity_ok"] and report["replay_inputs"] == {"recorded_draws": 1}
    assert str(spec.seed) not in json.dumps(report)
    ledger = orch.var_dir() / "coverage.json"
    ledger.write_text("{}")
    assert not orch.audit_store()["integrity_ok"]
    path = orch.save_spec(spec)
    path.write_bytes(path.read_bytes()[:-1])
    assert any("InvalidTag" in msg for msg in orch.audit_store()["errors"])


def test_batch_refuses_repeated_scenario_and_run_refuses_modified_spec():
    import asyncio

    with pytest.raises(ValueError, match="duplicate"):
        asyncio.run(orch.run_batch(["same", "same"], "reference", "read_only"))
    spec = generate()
    spec.task_text = "modified"
    with pytest.raises(ValueError, match="digest"):
        asyncio.run(orch.run_scenario(spec))

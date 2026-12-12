# Local snapshot diagnosis

Use this dataset to fine-tune a model to identify network faults from a complete, structured snapshot. Use the
live lab separately to test investigation, evidence gathering, uncertainty and remediation.

## Using the local release

The frozen release lives in `var/datasets/snapshots-v1/` locally. Git tracks gzip copies of the training and validation files in
`datasets/snapshots-v1/`. Decompress those files to get the exact JSONL files listed in the audit below.
The blind benchmark and private replay files stay local. Run these commands
from the project root with Python 3.12 and the locked dependencies.

```sh
uv sync --frozen
uv run --frozen python -m netlab verify-dataset snapshots-v1
uv run --frozen python -m netlab score-dataset snapshots-v1 validation-predictions.jsonl --split validation
uv run --frozen python -m netlab score-dataset snapshots-v1 final-predictions.jsonl
```

To build a different release, use a new name. The command refuses to overwrite an existing dataset.

```sh
uv run --frozen python -m netlab dataset another-release --train 8192 --validation 1024 --benchmark 2048
uv run --frozen python -m netlab verify-dataset another-release
```

1. Give the trainer **only** `train.jsonl`. Apply the local model's chat template to `messages`, mask loss on the
   user turn and train on the assistant response. Keep `id` outside the model context. Check token lengths with
   your tokenizer before setting a cutoff. Truncation can remove the answer or part of the network.
2. Use `validation.jsonl` for checkpoint and prompt selection. Feed only `messages[:1]` at inference. Its second
   message contains the correct answer. Keep validation examples out of optimizer updates and retrieval.
3. Freeze model, decoding settings, prompt and preprocessing. Use `benchmark.jsonl` once for the final comparison.
   It contains only user messages. Retain the SHA-256 from the score and report missing and invalid counts.
   Repeated selection on these scores turns this split into validation data.
4. Keep the `private/` directory and `$NETLAB_VAR/keys/evaluator.key` with the evaluator. Back them up securely.
   Do not give a model, trainer, retrieval index or tool-enabled agent the entire workspace. The same OS user
   with both the key and the sealed records can reconstruct the answers. Use separate accounts or machines
   for untrusted clients. The offline scoring command does not launch or sandbox a model.

## Record format

Each line contains `id`, the SHA-256 of the UTF-8 user content, and `messages` using standard chat roles.
The user content is a JSON object. The assistant content is a serialized JSON array of zero, one or two
objects with string fields `fault_class` and `component`. An empty array means healthy.

| User field | Interpretation |
|---|---|
| `devices` | Map by device name. Edge interfaces hold [CIDR, peer, admin up]. Edges include current static routes, ACLs and inbound bindings. Switch ports hold [peer, VLAN]. Hosts have an IP and service entries hold [port, running]. |
| `dns` | Current A records |
| `intended_routes` | Approved static routes by edge and prefix, for comparison with current routes |
| `connectivity` | Intended probes as [source, destination, protocol, port, DNS name or null, success] |

| Fault class | Canonical component format |
|---|---|
| `interface_down` | `device:interface` |
| `routing` | `device:route:prefix` |
| `firewall_block` | `device:acl:WAN-IN` |
| `service_down` | `device:service:service_name` |
| `dns_misconfiguration` | `dns:fully_qualified_name` |
| `l2_misconfiguration` | `switch:port` |

For scoring, write one JSON object per line with the original `id` and `prediction` containing the **parsed array**.
If decoding fails, use JSON null for that prediction. Exact match compares unordered sets of canonical pairs.
Repeated findings, malformed answers and missing rows earn zero. Duplicate row IDs, unknown IDs and malformed
JSONL abort scoring. The denominator includes all rows. Per-fault-count scores expose performance on healthy,
single-fault and two-fault cases. The live evaluator uses a different rubric.

## How the data is produced

- `dataset.py` calls the generator locally. It reads no historical runs, reports, model output, external data or
  language templates into the dataset. The assistant role contains structured simulator labels. No inference
  engine, API, language model or AI judge produces any row or score.
- Each row gets a site-size pair chosen with `secrets.choice` and a fresh scenario sampled from OS random bytes.
  The generator records consumed bytes in private replay inputs. OS cryptographic randomness does not certify
  physical or quantum randomness. The scenario rules constrain the samples. Exact replay checks integrity and
  consistency, not the past physical origin of bytes.
- The 20 possible pairs of HQ and branch workstation counts are partitioned permanently into 12 training,
  four validation and four benchmark pairs. Within each split the allowed pairs are sampled uniformly with
  replacement. Rebuilds preserve group assignment. Different seeds alone would not enforce this separation.
- Difficulty is 0.5, evidence completeness is 1, balanced mode is off. The expected proportions for zero, one
  and two faults are 20%, 53⅓% and 26⅔% after difficulty weighting. Fault types have equal weights and are
  sampled without replacement within a case. Interaction retries vary the affected resources while keeping
  the selected types. All splits share the same simulation rules and vocabulary. Similar examples and repeated
  targets are expected, especially the empty answer.
- Verification authenticates the manifest and encrypted replay chunks, regenerates each spec, checks the
  network size against the split, compares injected labels to device-state changes and checks flow health.
  It reconstructs the JSONL byte for byte, checks hashes and rejects repeated seeds or exact prompts.
  Keep the generator and serialization code with each release. The scorer verifies the selected split.
- The benchmark measures **complete snapshot diagnosis in one branch-office simulator**. It cannot establish
  generalization to new fault mechanisms, new network families or real incident response. A rule-based
  implementation can solve the task from these fields. Keep source code and reference algorithms out of the
  model context when measuring unaided model ability.

## Frozen release audit

`snapshots-v1` used `netlab-gen-2.0.0` and `netlab-snapshot-1`. All 11,264 rows replayed. The audit found
11,264 unique prompts and seeds. Every split covered all six fault classes and 15 distinct fault pairs.

| File | Rows | Healthy | One fault | Two faults |
|---|---:|---:|---:|---:|
| train.jsonl | 8,192 | 1,598 | 4,365 | 2,229 |
| validation.jsonl | 1,024 | 183 | 552 | 289 |
| benchmark.jsonl | 2,048 | 391 | 1,104 | 553 |

A separate rule check using only visible fields reconstructed every answer, including all 2,048 held-out
cases. This is a label consistency check. No local model was evaluated. Always returning an empty array
would score 391/2,048 (19.09%) on the benchmark.

```text
a24d06d91756cc9fa0401cbbb6f9fb43ac4c9acc5c2338af8b93d228fa6df8cb  train.jsonl
9f47eae9ae1fe28ac4a9818ec6c76790e5328cea581b7330336de334f935213d  validation.jsonl
a5186948742c66fdc2a37e2cf85e3cc5574bf22bfa7870c9d9d7b7680f381d37  benchmark.jsonl
```

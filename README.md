# coldrun

Find the inputs a command used without declaring them.

You run a command once with your normal shell. coldrun copies the workspace as it looked before that run, then runs the same command in a cold workspace with a scrubbed environment. If the two runs disagree, the receipt names the environment variables and network destinations that went missing. If they agree, the receipt says only that no divergence appeared inside the observation boundary.

```
$ coldrun run -- python3 -m pytest -q
coldrun: DIVERGED (COMPLETE) · exit 4
  divergence: stdout - stdout differs after path/timing normalization
  candidate: env_var INTERNAL_REGISTRY_TOKEN
  ledger head: 9b1c...
  reports: /repo/.coldrun
```

Python 3.10 or newer. Standard library only. No install step needed if you run `python3 -m coldrun` from a checkout, or `bin/coldrun` directly. `pip install -e .` adds the `coldrun` command. Metadata lives in `setup.cfg` so older setuptools releases build the wheel correctly.

## The 30-second demo

```bash
mkdir /tmp/demo && cd /tmp/demo
AAA_DEMO_TOKEN=shhh python3 -m coldrun run -- \
  python3 -c "import os; print(os.environ.get('AAA_DEMO_TOKEN','MISSING'))"
cat .coldrun/report.md
```

The observed run prints `shhh`. The cold run prints `MISSING`. The receipt lists `AAA_DEMO_TOKEN` as an ambient dependency candidate and the probe checks whether restoring that one variable closes the gap. The value `shhh` appears in neither the ledger nor any report.

## Six answers before you trust a receipt

**What it observes.** Bounded before/after file hashes inside `--root`, directory modes, symlink targets, child exit status, capped stdout/stderr, sampled `/proc` argv, environment variable names, and HTTP(S) attempts made by clients that honour the injected loopback proxy. The cold run gets a deny-by-default proxy; the observed run gets one only with `--observe-network`.

**What it cannot observe.** Writes outside `--root`, raw sockets, DNS, UDP, Unix sockets, CONNECT tunnels by default, short-lived children between `/proc` samples, files excluded by pattern or size cap, file content semantics, code correctness, and whether a test suite covered anything. `PATH` stays available by default, so globally installed tools still count as declared inputs; use `--strict-path` to narrow it. HOME, TMPDIR and XDG variables point at a disposable directory and are never restored by the probe.

**What produces UNVERIFIABLE.** Missing evidence, never a guess. `no_network` without a mandatory network boundary. `tests_passed` without a provenanced machine-readable test event. Any negative claim that would otherwise reach PASS. `files_changed` when snapshots are missing. Any PASS without a ledger evidence reference. Use `--strict` to make INCOMPLETE or UNVERIFIABLE fail the build with exit code 5.

**Do secrets hit disk.** Values are not written. The ledger stores environment variable names, hash digests, redacted output, proxy host and port, and allow/deny decisions. A recursive redactor runs before every ledger append. A regex heuristic cannot prove the absence of a secret, so `no_secrets` returns INCOMPLETE or UNVERIFIABLE. Review `report.md` before you paste it into an issue.

**Is the chain authenticated.** No. The JSONL ledger links every record to the previous SHA-256 digest. That detects accidental edits. A local writer can replace the whole file. `coldrun ledger-verify --head <hash>` compares against a head you stored somewhere else. There is no signature, timestamp authority or witness.

**How to run the golden counterexamples.** `python3 tools/selfcheck.py` runs ten adversarial rounds. `python3 -m unittest discover -s tests` runs the regression suite. Both include an agent that claims tests passed without running them, a secret-shaped value in stdout, a symlink escape, a hostile filename in HTML, ANSI log forging, a raw socket bypass, oversized output, and a forged test event.

## Install

```bash
git clone <this-repo> && cd coldrun
pip install -e .          # adds the `coldrun` command
# or, with nothing installed:
python3 -m coldrun --help
./bin/coldrun --help
```

## Commands

```bash
# Observe and replay cold. Writes .coldrun/{ledger.jsonl,report.json,report.md,report.html}.
coldrun run --root . --out .coldrun --claims claims.json -- <command> [args...]

# Keep a named environment variable declared in the cold run.
coldrun run --keep-env INTERNAL_REGISTRY_TOKEN -- <command>

# Reconcile claims against an existing ledger without running anything.
coldrun verify --ledger .coldrun/ledger.jsonl --claims claims.json --out verify-out

# Check integrity against a head hash you stored elsewhere.
coldrun ledger-verify --ledger .coldrun/ledger.jsonl --head <sha256>
```

Useful flags: `--overwrite` replaces an existing receipt, `--no-probe` skips single-variable replays, `--observe-network` proxies the observed run (this changes its environment), `--strict-output` keeps duration text in the comparison, `--strict-path` restricts cold `PATH`, `--ignore-output REGEX` strips matching text from both outputs, `--exclude GLOB` adds snapshot exclusions, `--format json|md|html|all`, and caps such as `--max-files`, `--max-file-bytes`, `--max-output-bytes`, `--max-depth`, `--timeout`, `--max-probes`.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No failed claim and no divergence |
| 1 | A claim returned FAIL |
| 2 | Usage or configuration error |
| 3 | Internal error, including a broken ledger chain |
| 4 | The cold run diverged (disable with `--no-fail-on-divergence`) |
| 5 | `--strict` and at least one INCOMPLETE or UNVERIFIABLE result |

FAIL takes priority over divergence. Divergence takes priority over strict mode.

## Claims

`claims.json` accepts either a bare object or `{ "claims": [{ "name": ..., "value": ... }] }`.

```json
{
  "claims": [
    { "name": "exit_code", "value": 0 },
    { "name": "files_changed", "value": ["src/app.py"] },
    { "name": "no_network", "value": true },
    { "name": "tests_passed", "value": true },
    { "name": "no_secrets", "value": true },
    { "name": "commands_allowed", "value": ["python3", "git"] }
  ]
}
```

States are PASS, FAIL, INCOMPLETE and UNVERIFIABLE. `no_network` cannot PASS here because proxy silence does not prove a negative. `tests_passed` needs a `test_event` with a matching run id and provenance; coldrun does not fabricate one. `commands_allowed` reports what sampling saw, not what the OS permitted.

## CI

```yaml
- name: Check for hidden inputs
  run: |
    coldrun run --claims claims.json --out .coldrun -- python3 -m pytest -q
    coldrun ledger-verify --ledger .coldrun/ledger.jsonl --head "${{ vars.RECEIPT_HEAD }}"
```

Upload `.coldrun/` as a build artifact. Store the head outside the runner if truncation matters. Do not use a receipt to approve a production deploy.

## What a receipt does not prove

It does not prove code correctness, security, test coverage, absence of network traffic, absence of secrets, or authenticity of the ledger. A matching cold run will not necessarily match tomorrow. A divergence names leads; it does not name a root cause. The probe screens one variable at a time and labels its result as a lead, not a causal or minimal explanation.

## Layout

```
coldrun/          source, standard library only
tests/            87 regression and adversarial tests
tools/selfcheck.py ten-round adversarial selfcheck
docs/             design, plan, agent workflow, QA rounds, ADRs, architecture review
skills/           vendored GitHub skill collections with sources and licenses
```

## License

MIT. Vendored skill collections keep their upstream licenses. See `skills/SOURCES.md` and `docs/qa/research-notes.md`.

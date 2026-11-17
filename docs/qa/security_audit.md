# coldrun security audit

Source: Security Auditor agent report returned on 2026-11-14. The agent did
not leave this file on disk, so the manager transcribed its returned findings
here. Baseline at audit time: 53 tests passing. No file was edited by the
agent.

## Findings ranked by severity

### 1. HIGH: `--overwrite` removed the ledger but not stale reports
`cli.py` deleted only `ledger.jsonl`. A crash after that point could leave old
`report.json`, `report.md` and `report.html` whose head no longer matched the
file.

**Fix applied:** `_clear_receipt()` removes all four artifacts under an
exclusive `.lock` in the receipt directory. Regression:
`test_overwrite_removes_stale_reports`.

### 2. HIGH: `head_of()` called twice
The second call returned the post-append head while the first was used in a
`receipt_head` event. Dead code with inconsistent semantics.

**Fix applied:** compute the head once after the final append. Regression:
`test_report_head_equals_final_file_head`.

### 3. MEDIUM: `Ledger.append()` was not atomic for long records
`O_APPEND` alone does not serialize writes above `PIPE_BUF`. Snapshot events
with thousands of files exceed that. Two coldrun processes targeting one
`--out` could interleave.

**Fix applied:** `fcntl.flock(LOCK_EX)` per append, with the head refreshed
under the lock from the ledger tail. Regression:
`test_concurrent_appenders_keep_a_valid_chain`, selfcheck R8.

### 4. MEDIUM: hard-coded loopback client check
The accept loop compared `addr[0]` against `"127.0.0.1"` and `"::1"`, so
`127.0.0.2` was rejected even though the proxy binds to loopback.

**Fix applied:** `ipaddress.ip_address(addr[0]).is_loopback`. Coverage note
added that any local process can reach the proxy.

### 5. MEDIUM: "loopback-only is authentication" was overstated
An ephemeral port on loopback can be found by a local port scan. The proxy
records attempts even when it denies them. The docstring claimed a boundary
that does not exist.

**Fix applied:** docstring corrected. The receipt's coverage gaps now say the
loopback proxy is not an authentication boundary. No forwarding occurs
without an explicit allowlist.

### 6. LOW: claim value type mismatch produced FAIL
`exit_code` claimed as the string `"0"` compared unequal to `0` and returned
FAIL rather than a configuration error.

**Fix applied:** `parse_claims()` validates value types at load time and
raises `UsageError` (exit 2). Regression:
`test_exit_code_claim_type_validation`.

### 7. LOW: second `proc.wait()` after SIGKILL could raise
A child in uninterruptible sleep could make the 10-second post-kill wait
raise `TimeoutExpired` and skip cleanup.

**Fix applied:** wrap that wait, set `exit_code = None` and record
`wait_timeout_after_kill`. The `finally` block always runs.

### 8. LOW: report disclosed the absolute ledger path
`report.json` contained `/tmp/.../.coldrun/ledger.jsonl`.

**Fix applied:** the report uses `<receipt-dir>/ledger.jsonl`. Regression
asserts the root path is absent.

## Verified safe at audit time

- Secret values in env, stdout, proxy headers and argv: recursive redaction
  runs before every ledger append. Verified with `ghp_`, `sk-`, JWT, PEM and
  `Authorization: Bearer` shapes.
- Symlink traversal and special files: `lexical_contains`, `O_NOFOLLOW`,
  `S_ISREG` checks, FIFOs skipped, symlinks preserved as symlinks.
- HTTP header logging: only method, host, port and decision are recorded.
- CONNECT host injection and pipelined requests: parsed independently,
  invalid hosts rejected (later strengthened by selfcheck R4).
- argv injection: `subprocess.Popen(argv)` with no shell.
- Hash chain tampering, truncation and forged genesis: sequence, `prev`
  link and per-line hash are checked; external head detects truncation.
- Negative claims: `evaluate_all` downgrades any `no_*` PASS.
- HTML rendering: `html.escape(quote=True)` on every untrusted field, static
  CSS only, no attributes built from user data. Markdown escaping was later
  found missing and fixed in selfcheck R9.
- Config validation rejects booleans passed as integers.

## Auditor conclusion

"No critical vulnerability was found. The highest-severity issues are
correctness and integrity problems that could mislead a user relying on the
receipt, not remote code execution or secret disclosure."

The manager accepted findings 1, 2, 3, 4, 6, 7 and 8, corrected finding 5
as a documentation defect, and required a regression test for each. Later
selfcheck rounds R4 and R9 found two additional report and proxy defects that
this audit had marked safe.

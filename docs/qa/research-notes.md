# Research notes and caveats

Two research reports are included as evidence of the brainstorming and
grilling stage: `research_novelty.md` and `research_grilling.md`. Read them
with these corrections.

## Citation verification

The novelty report cites several packages as direct prior art. A manager-side
check reached the GitHub API and package registries on 2026-11-14:

| Claim | Check | Result |
| --- | --- | --- |
| `fristovic/snitch` | GitHub API | Repository exists, HTTP 200 |
| `efij/AgentDFIR` | GitHub API | Repository exists, HTTP 200 |
| `pypi.org/project/scopeledger` | PyPI JSON | Request failed in this environment |
| `pypi.org/project/yoetz` | PyPI JSON | Request failed in this environment |
| `npmjs.com/package/aclaim` | npm registry | Request failed in this environment |
| `traceseal.io/blog/...` | not rechecked | Unverified |

GitHub repository search for "ScopeLedger" returned 26 repositories, none
confirmed as the cited package. Searches for "Yoetz agent claims", "Snitch
transcript claim checking" and "aclaim CI claim gate" returned no repository
matches. A failed request is not proof that a package does not exist. Treat
those four citations as unverified, not as established prior art. The
conclusion that a claim-versus-reality CLI is a crowded design space still
stands on the verified items and on the general tool categories.

The grilling report cites several low-authority pages for `/proc`, TOCTOU and
GitHub Actions. Its engineering arguments were reproduced against this
codebase by the security and correctness audits, which is why they were
accepted. The citations themselves are not authoritative sources.

## Novelty claim

A follow-up search found no tool that performs this exact loop: copy the
pre-run tree, scrub the environment, rerun the same command, compare
observable behaviour, then greedily probe removed variables. It did find
adjacent tools: reproducible-environment guidance for coding agents, npm
`ghost-deps` (static import/dependency analysis), `geiger-scan` (agent
inventory), AutoEnvForge (environment inference), tracely hermetic replay
(recorded LLM/tool call replay), and rebase workflow replay. These describe
or record environments; they do not run a counterfactual cold replay of an
arbitrary command to surface undeclared inputs. That is an absence of
evidence from public search, not a proof of novelty. The README makes no
"first ever" claim.

## Star target

The user asked for a program that aims above 105k GitHub stars. The novelty
report's analysis says narrow developer CLIs rarely reach that tier, and cites
`strace` at roughly 2.7k stars as a counterpoint. That number comes from a
secondary page and was not rechecked here. No star outcome is promised. The
design optimizes for a real workflow pain, a 30-second demo, honest limits,
and CI gating. Those are the conditions under which adoption can start, not
a forecast.

## What changed because of the research

- Dropped the claim-verifier concept.
- Adopted four verdict states and the negative-claim rule.
- Added redaction before every ledger append.
- Added coverage gaps as first-class receipt fields.
- Built the golden counterexamples into the test suite and selfcheck.
- Replaced all "proves safe" language with bounded observation language.

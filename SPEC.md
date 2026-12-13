# Spec

Goal: check a Terraform plan (`terraform show -json` output) for cloud AI guardrail rules offline, and fail a plan that breaks one, with waivers that need an owner, a reason and an expiry.

Inputs: a plan JSON file, an optional waivers file, the 26 synthetic cases under `cases/`. Standard library only, no network.

Outputs: one finding line per violated rule, an optional SARIF 2.1.0 file, a rule to framework id mapping; for the evaluator, a case table ending `cases: N/N match`; for the mutation pass, `mutants: K/K killed`. Exit codes: 0 pass, 1 findings, 2 bad input.

Invariants: every case gives its expected exit code and rule ids; an incomplete, expired or malformed waiver leaves the original finding as FAIL and adds GR900; each planted fault in `guardrails.py` turns the tests red.

Limits: static checks of plan files, not a live cloud account, and not a legal reading of any framework. See the README Honesty and Limitations sections.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | every case gives its expected exit code and rule ids |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted fault in `guardrails.py` is caught, exit 0 only when all are killed |
| results block | `make check` | the README results line equals what `report.py` prints from the code |

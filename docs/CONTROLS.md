# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=8d96b224 -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | CM-6 | Configuration Settings | Checks Terraform plans for AI services against configuration rules and returns the expected exit code per case. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | AC-6 | Least Privilege | Flags an IAM policy that grants bedrock wildcard actions. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Plants faults in the rule engine and requires the tests to fail. | `make mutants` |
| NIST SSDF (SP 800-218) | PW.8 | Test Executable Code to Identify Vulnerabilities | Runs the evaluator and the pytest suite on the working tree and in a fresh clone. | `make test` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 3 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.

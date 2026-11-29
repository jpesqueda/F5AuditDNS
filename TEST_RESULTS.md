## Windows Netmiko SSH backup validation — v0.6.1 (synthetic)

- 194 automated pytest tests passed locally (previous 181 + 7 Paramiko + 6 Netmiko), using mocked SSH sessions; no live BIG-IP credentials, traffic or configurations.
- Verified default Netmiko connection via `terminal_server` without persistent CLI changes; Bash/TMSH detection, `--ssh-shell` override, secure host keys by default, explicit `--insecure-ssh`, password prompt, connection close and failure handling.
- PyPI publication and real TMOS version compatibility are **not** validated by local mocks.

# F5AuditDNS v0.6.0 validation (synthetic data)

- 164 pytest tests passed locally on Python 3.13 (145 prior + 19 rollback/change-plan regression tests).
- The new engine imported original TMSH blocks with balanced-brace parsing, generated rollback references for pools, members, servers and VSs, and preserved original Excel report sheets.
- Generated an example TXT with approval tickets, prechecks, proposed change, postchecks, restore and blocking reasons.
- Sensitive and missing backups are not exported as full recreate commands; SHA256 manifests detect modified backups.
- TMSH SSH capture tests use mocks only. Actual BIG-IP SSH, TMOS 17.5.1.11 syntax and operational restore validation are **not** covered by local automated tests.
- **No configuration changes, deletion or publication to PyPI occurred during testing.**

- IP-driven cleanup compact plan: 15 synthetic regressions, 50 IP / 15 member fixtures. Manual authorization and pool dependencies remain enforced.

- 181 pytest cases passed locally after additional Topology/dynamic-reference safety gates.

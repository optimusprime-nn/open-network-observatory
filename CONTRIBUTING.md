# Contributing

The source has been imported. Begin by reading [IMPORT.md](docs/IMPORT.md) and [VERIFICATION.md](docs/VERIFICATION.md) for provenance, actual validation and known gaps.

After import, create focused branches and describe the problem, resulting behavior, relevant tradeoffs and exact validation. Preserve the imported baseline and existing attribution. Keep refactoring separate from behavior changes when practical. Do not add dependencies or change the minimum Rust version without explaining the need and platform impact.

Use standard Rust formatting and satisfy the checks in [BUILD_TEST.md](docs/BUILD_TEST.md). Prefer explicit errors, checked parsing and bounded state. Avoid panics on network input. Add tests that establish externally meaningful behavior, especially around malformed datagrams, exporter isolation and storage correctness; avoid tests that merely repeat implementation details.

Use synthetic traffic fixtures. Do not commit credentials, private captures, database files, customer topology or identifying exporter data. Run discovery tests on loopback, and keep CI independent of physical networks or privileged packet capture. Mark performance and appliance tests as opt-in and document their environment.

Every pull request should state:

- What changed and why, including any user-visible behavior.
- Commands executed and results, including failures or checks not run.
- Platforms actually exercised and any remaining limitations.
- Documentation, configuration or migration changes required.

The project is licensed Apache-2.0; preserve the imported attribution and NOTICE. Review dependency licenses and notices before distributing binaries. No contributor license agreement is introduced by this guide.

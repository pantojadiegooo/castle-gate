# Third-Party Notices

Castle Gate is distributed under the terms in `LICENSE`. This file credits third-party work that
informed Castle Gate's sensors. Unless a section says otherwise, **no source code, rule text or data
was copied**: the corresponding Castle Gate modules are independent implementations of publicly
documented ideas.

## CI workflow security probe, repository self-check

Modules: `castle-gate/analyzers/workflow-security-probe.js`, `castle-gate/analyzers/yaml-lite.js`,
`castle-gate/governance/repo-hygiene.js`, `castle-gate/cli/self-check-command.js`.

Rule ideas and terminology (rule names such as "template-injection", "artipacked",
"Dangerous-Workflow", "Token-Permissions", "Pinned-Dependencies", "Binary-Artifacts") come from the
public documentation of:

- **zizmor** — Copyright (c) zizmor contributors — MIT License. https://docs.zizmor.sh/
- **actionlint** — Copyright (c) rhysd — MIT License (untrusted-input context list). https://github.com/rhysd/actionlint
- **OpenSSF Scorecard** and **Allstar** — Copyright The OpenSSF Authors — Apache License 2.0. https://github.com/ossf/scorecard
- **poutine** — Copyright BoostSecurity.io — Apache License 2.0. https://github.com/boostsecurityio/poutine
- GitHub Docs, "Securely using pull_request_target"; GitHub Security Lab research on untrusted input.
- OWASP GitHub Actions Security Cheat Sheet (CC BY-SA 4.0) — ideas only, no text reproduced.

## License compliance probe and SBOM generator

Modules: `castle-gate/analyzers/license-compliance-probe.js`, `castle-gate/reports/sbom-generator.js`.

- **Dependency-Track** — Copyright OWASP Foundation — Apache License 2.0 (policy condition / violation-state concepts).
- **ScanCode Toolkit** (Apache License 2.0) and **licensee** (MIT License) — license normalisation concepts.
- **SPDX License List** and **SPDX license expression syntax** — identifiers are used as data/standards.
- **CycloneDX** specification 1.5 (OWASP, Apache License 2.0) and the **Package URL (purl)** specification.

If code from any of these projects is ever copied into Castle Gate, its full license text and
copyright notice must be added to this file next to the copied component.

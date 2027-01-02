# Third-party notices

Castle Gate includes material from the following third-party projects.

## Gitleaks — default rule catalog

- Project: Gitleaks, https://github.com/gitleaks/gitleaks
- Material: the default rule configuration `config/gitleaks.toml` (upstream commit
  `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`, file SHA-256
  `e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf`), converted from Go RE2 to
  JavaScript by `castle-gate/secrets/tools/convert-gitleaks.js` into
  `castle-gate/secrets/rules/gitleaks-rules.json` (rule ids, descriptions, regular expressions,
  keywords, entropy thresholds and allowlists). No Gitleaks program code is included.
- License: MIT

```
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Not used

- Retire.js (Apache-2.0, https://github.com/RetireJS/retire.js): used only as a cross-check of which
  client-side libraries matter. No Retire.js repository data, regular expression or text was copied;
  `castle-gate/hunter/signatures.js` is a short original list written from vendor release notes and
  public CVE/GHSA records.
- TruffleHog (AGPL-3.0): no code, detector or regular expression was copied. Castle Gate only shares
  the general, unprotectable idea of keyword-gated detection; its own rules
  (`castle-gate/secrets/rules/castle-rules.js`) are original work.
- dnstwist (GPL-3.0) and similar typosquatting tools: no code, permutation table or keyboard map was
  copied. `castle-gate/monitor/lookalikes.js` is an original implementation of the public ideas
  (omission, repetition, transposition, adjacent-key, homoglyph, bitsquatting, TLD swap); IDN
  punycode conversion uses Node's built-in `url.domainToASCII`.
- Tar/zip readers: no third-party archive library is included or copied. The ustar and zip readers
  in `castle-gate/monitor/backup-check.js` are written from the POSIX pax/ustar format description
  and PKWARE's APPNOTE.TXT; decompression uses Node's built-in `zlib`.
- Have I Been Pwned, abuse.ch URLhaus, Google Safe Browsing / Web Risk: only their public API
  interfaces are called (opt-in, with the operator's own key); none of their data ships with Castle Gate.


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

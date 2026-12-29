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

- TruffleHog (AGPL-3.0): no code, detector or regular expression was copied. Castle Gate only shares
  the general, unprotectable idea of keyword-gated detection; its own rules
  (`castle-gate/secrets/rules/castle-rules.js`) are original work.

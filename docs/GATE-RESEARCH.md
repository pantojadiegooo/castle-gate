# Investigación de "gates" para Castle Gate

Fecha: 2026-12-29 · Rama: `wip/sensors2` · Alcance: quality gates, security gates, policy-as-code,
deploy gates y supply-chain gates públicos (GitHub, plantillas n8n, documentación oficial, foros).

## 0. Cómo se hizo y qué no se pudo revisar

- Fuentes: documentación oficial y repos públicos (consultados con búsqueda web y lectura de páginas),
  plantillas públicas de n8n, un estudio académico que compara 9 escáneres de GitHub Actions,
  y discusiones comunitarias.
- **Reddit**: el buscador no devolvió hilos de r/devops, r/netsec, r/devsecops ni r/webdev (el filtro por
  dominio fue rechazado por el proxy y las búsquedas abiertas no indexaron Reddit). Como sustituto se
  leyó el hilo de Hacker News sobre el compromiso de `tj-actions/changed-files` y artículos de
  práctica (Wiz, OWASP, GitHub Docs). **Facebook**: los grupos requieren sesión; no se intentó acceder.
- Licencias: **(v)** = verificada en esta sesión en la página del proyecto/paquete;
  **(c)** = licencia conocida y estable del proyecto, no re-verificada hoy (confirmar antes de copiar código).
- Regla aplicada: MIT / Apache-2.0 / BSD / ISC ⇒ se puede copiar con aviso; GPL / LGPL / MPL / AGPL /
  BUSL / SSPL / SUL / propietaria / desconocida ⇒ **solo la idea**, implementación propia.
  **En esta rama no se copió código ni texto de reglas de ningún proyecto**: todo se escribió desde cero;
  los créditos están en `THIRD_PARTY_NOTICES.md`.

## 1. Catálogo

### 1.1 Seguridad de GitHub Actions (CI/CD)

| Herramienta | Qué gatea | Checks que vale la pena adoptar | Licencia | ¿Copiar? |
|---|---|---|---|---|
| zizmor | Workflows/acciones de GitHub | template-injection, dangerous-triggers, artipacked, unpinned-uses (política: `actions/*` y `github/*` pueden ir por tag), secrets-inherit, excessive-permissions, insecure-commands, github-env, cache-poisoning, impostor-commit, known-vulnerable-actions, bot-conditions, unpinned-images, hardcoded-container-credentials, overprovisioned-secrets, dependabot-cooldown | MIT (v) | Sí (con aviso); se implementó propio |
| actionlint | Sintaxis + seguridad de workflows | Lista de contextos no confiables (issue/PR title/body, head_ref, comment/review body, commit message/author, pages.page_name); exención de `contains/startsWith/endsWith`; comandos obsoletos; permisos | MIT (c) | Sí; idea usada |
| OpenSSF Scorecard | Salud de repos | Dangerous-Workflow (Critical), Token-Permissions (High), Pinned-Dependencies (Medium), Binary-Artifacts (High), Security-Policy (Medium), Dependency-Update-Tool (High), License, Branch-Protection, Code-Review, Signed-Releases | Apache-2.0 (v) | Sí; se implementó propio (`self-check`) |
| Allstar | Políticas por org/repo | Branch Protection, Binary Artifacts, CODEOWNERS, Outside Collaborators, SECURITY.md, Dangerous Workflow, allow/deny de Actions, Scorecard con umbral | Apache-2.0 (c) | Sí; idea usada |
| Legitify | Postura de GitHub/GitLab (org, repo, actions, runners) | Políticas de org/repo/runner_group; usa Rego | Apache-2.0 (v) | Sí; pendiente (necesita API) |
| poutine | Pipelines (GH/GitLab/Azure) | untrusted_checkout_exec, injection, pr_runs_on_self_hosted, unpinnable_action, known_vulnerability (reglas Rego) | Apache-2.0 (v) | Sí; idea usada |
| StepSecurity Harden-Runner | Runtime del runner | Egress allowlist (block/audit), lista global de dominios maliciosos, integridad de archivos | Apache-2.0 (v) | Idea: ingestar su reporte como evidencia |
| GitHub Docs `pull_request_target` | Pwn requests | Refs peligrosos: `pull_request.head.sha`, `refs/pull/N/merge`, `head.repo.full_name`; `allow-unsafe-pr-checkout` | Docs (CC-BY-4.0) | Idea |
| OWASP GitHub Actions Cheat Sheet | Endurecimiento | `permissions: {}` arriba, SHA-pin, `persist-credentials: false`, no `secrets: inherit`, no self-hosted en públicos, no cache en releases, ambientes con aprobación | CC-BY-SA-4.0 (v) | Solo idea (ShareAlike) |
| Wiz "Pwn Request Reckoning" (2026) | Ataques vigentes | `gh pr checkout`/`git clone` manual, `issue_comment`, envenenamiento de artefactos `workflow_run`, runners persistentes, pins viejos de checkout | Artículo | Idea |

### 1.2 Calidad de código y políticas

| Herramienta | Qué gatea | Checks que vale la pena adoptar | Licencia | ¿Copiar? |
|---|---|---|---|---|
| SonarQube "Sonar way" | Código nuevo (clean-as-you-code) | 0 issues nuevos o rating A; 100 % hotspots revisados; cobertura ≥ 80 %; duplicación ≤ 3 %; *fudge factor*: ignora cobertura/duplicación con < 20 líneas nuevas | Community Build LGPL-3.0-only (c); analizadores SSAL (c) | Solo idea |
| OPA / Conftest | Policy-as-code genérico (Rego) | Políticas "deny/warn" sobre JSON/YAML; pruebas de políticas | Apache-2.0 (c) | Sí; recomendación: condiciones declarativas propias |
| Kyverno | Admisión K8s | `verifyImages` (firma cosign + atestaciones), require digest, prohibir `:latest` | Apache-2.0 (c) | Sí; idea para `--image` |
| Checkov / KICS | IaC (Terraform, K8s, Docker, GH Actions) | Reglas de Dockerfile (FROM sin digest, USER root), IaC públicas | Apache-2.0 (c) | Sí; pendiente |
| Lighthouse CI | Rendimiento/accesibilidad | Presets `lighthouse:recommended`, niveles off/warn/error, `minScore`/`maxNumericValue`, agregación median/pessimistic, budgets | Apache-2.0 (c) | Sí; ya se ingiere LHR — añadir presets |
| pa11y-ci | Accesibilidad | `--threshold` (0 por defecto ⇒ exit 2) | LGPL-3.0-only (v) | Solo idea |
| MDN HTTP Observatory | Cabeceras HTTP | Puntaje base 100, penalizaciones/bonos, grados A+…F | MPL-2.0 (v) | Solo idea (lo cubre otro agente: live headers) |

### 1.3 Cadena de suministro, SBOM y licencias

| Herramienta | Qué gatea | Checks que vale la pena adoptar | Licencia | ¿Copiar? |
|---|---|---|---|---|
| Dependency-Track | Políticas sobre SBOM | Condiciones LICENSE / LICENSE_GROUP / SEVERITY / EPSS / AGE / COMPONENT_HASH / PACKAGE_URL / VERSION_DISTANCE; estados INFO/WARN/FAIL; operadores ANY/ALL | Apache-2.0 (c) | Sí; idea usada (política de licencias, estados) |
| OWASP DefectDojo | Gestión de hallazgos | Deduplicación, SLA por severidad, aceptación de riesgo con vencimiento | BSD-3-Clause (c) | Sí; idea (excepciones con caducidad) |
| Trivy | Vuln, misconfig, secretos, licencias | `--exit-code`, `--severity`, `--ignore-unfixed`, escáner de licencias | Apache-2.0 (v) | Sí; vía SARIF |
| Grype / Syft | Vulns sobre SBOM / generación SBOM | `--fail-on <sev>`; SBOM CycloneDX con purl y hashes | Apache-2.0 (c) | Sí; idea usada |
| osv-scanner | Vulns por lockfile | Lockfile → OSV; ecosistema GitHub Actions | Apache-2.0 (c) | Sí (ya existe adaptador OSV) |
| ScanCode / licensee | Detección de licencias | Normalización a SPDX, expresiones | Apache-2.0 / MIT (c) | Sí; idea usada |
| CycloneDX (spec 1.5) | Formato SBOM | `bomFormat`, `specVersion`, `serialNumber`, `metadata.tools.components`, `purl`, `hashes` en hex, `licenses` (id/expression), `dependencies`, `scope` | Spec Apache-2.0 (c) | Sí |
| npm `package-lock.json` | Fuente de verdad | `packages[*].license`, `integrity` (SRI), `resolved`, `dev/optional/devOptional`, `hasInstallScript` | Docs npm | — |
| Sigstore cosign / gitsign | Firmas | Verificación keyless de imágenes y commits | Apache-2.0 (c) | Pendiente |
| slsa-verifier / in-toto / GUAC | Procedencia | builder-id, source-uri, digest; layouts in-toto; grafo de cadena | Apache-2.0 (c) | Castle Gate ya emite in-toto/DSSE; añadir verificación de dependencias |

### 1.4 n8n (plantillas públicas)

| Plantilla | Qué gatea | Idea útil | Licencia |
|---|---|---|---|
| "Gate deployments on WAF scan results with WAFtester" | Despliegue según tasa de detección del WAF (200 = pasa, 422 = bloquea) | Gate como webhook con respuesta HTTP binaria; umbral configurable | MIT según la página (v) |
| "Detect GitHub Actions supply chain risks with Gemini and Slack" | Workflows nuevos/cambiados: acciones sin pin, patrones de ataque | Analizar solo archivos cambiados (hash base); resolver SHA de tags | "All rights reserved" ⇒ solo idea |
| "Guard OrbitPage releases with Gmail approvals and rollback" | Publicación con aprobación humana, verificación en vivo y rollback | Aprobación con vencimiento (24 h), verificación post-deploy, rollback con aprobación | Sin licencia ⇒ solo idea |
| n8n (plataforma) | — | — | Sustainable Use License (SUL-1.0, no OSI) ⇒ solo idea |

### 1.5 Lo que dice la comunidad (HN, artículos, estudio académico)

- Más útiles: SHA-pin de acciones **con** control del bot que actualiza (Renovate/Dependabot actualizaron pins al commit malicioso en tj-actions); egress monitoring (Harden-Runner detectó tj-actions); permisos mínimos y secretos por *environment*; separar CI de CD.
- Bypasses frecuentes que un gate debe detectar: `continue-on-error: true`, `|| true`, `set +e`, `if: false` en el paso del escáner; checks requeridos con nombre spoofeable; tags mutables; aprobar un `/deploy` y luego empujar otro commit (TOCTOU con `refs/pull/N/merge`); "Require approval for external contributors" no cubre `pull_request_target`.
- Estudio arXiv 2601.14455 (9 escáneres): zizmor cubre las 10 categorías; poutine es el más balanceado; Scorecard es el único con "hardening gap"; los conteos de "unpinned" difieren mucho según la política para acciones oficiales.

## 2. Adopciones priorizadas

| # | Adopción | Fuente(s) | Estado |
|---|---|---|---|
| 1 | Sensor de seguridad de workflows (pwn request, inyección, pins, permisos, secretos, runners, artipacked, curl\|sh, comandos inseguros, envenenamiento de artefactos, GITHUB_ENV, bypass de gates) | zizmor, actionlint, Scorecard, poutine, GitHub Docs, Wiz, OWASP | **Implementado** |
| 2 | Cumplimiento de licencias con política del operador (SPDX, deny AGPL/SSPL/BUSL/desconocida en producción, excepciones con caducidad) | Dependency-Track, ScanCode/licensee, DefectDojo | **Implementado** |
| 3 | SBOM CycloneDX 1.5 desde el lockfile (purl `%40scope`, hashes hex, licencias, grafo, scope `excluded` para dev) | CycloneDX, Syft, npm docs | **Implementado** (mejora del generador existente) |
| 4 | `castle-gate self-check` estilo Scorecard offline | Scorecard, Allstar | **Implementado** |
| 5 | Gate de *install scripts*: dependencias de producción con `hasInstallScript` fuera de allowlist (gusanos npm 2025) | npm lockfile, comunidad | Siguiente (datos ya en el inventario) |
| 6 | Edad mínima de versión / cooldown (AGE de Dependency-Track, `dependabot-cooldown` de zizmor) | Dependency-Track, zizmor, OWASP | Siguiente (requiere fecha de publicación: online o snapshot) |
| 7 | Acciones con vulnerabilidades conocidas (OSV, ecosistema GitHub Actions) + impostor-commit | zizmor, poutine, osv-scanner | Siguiente (snapshot offline) |
| 8 | Presets de aserciones Lighthouse CI (`recommended`, agregación pessimistic) sobre los LHR ya ingeridos | Lighthouse CI | Siguiente |
| 9 | Verificación de firmas/atestaciones de dependencias e imagen (`npm audit signatures`, cosign verifyImages) | Sigstore, Kyverno, SLSA | Siguiente |
| 10 | Condiciones declarativas "tighten-only" (ANY/ALL, INFO/WARN/FAIL) para el operador | OPA/Conftest, Dependency-Track | Siguiente |
| 11 | Dockerfile/IaC: FROM con digest, USER no-root | Checkov/KICS | Parcial (FROM en `self-check`) |
| 12 | Ingestar reporte de egress de Harden-Runner como evidencia | StepSecurity | Siguiente |

## 3. Mapeo a CQS (decisión documentada)

| Hallazgo | Control / Gate | Razón |
|---|---|---|
| Pwn request con ejecución (`untrusted-checkout` CRITICAL) y `template-injection` CRITICAL (contexto controlado por atacante en `run:`/github-script, en workflow alcanzable desde fuera o acción compuesta) | **GB-03** "Critical Injection Vulnerability" | Es ejecución remota de código en el pipeline con secretos/token: inyección crítica |
| Acción/workflow reutilizable de terceros sin SHA completo, SHA abreviado, `uses` con expresión, `curl \| sh` | **MNT-02.1** FAIL (solo severidad HIGH) | Las dependencias de CI son parte del árbol de dependencias; una ref mutable es una dependencia sin lock |
| `secrets: inherit` externo, artipacked con subida de `.git`/workspace, credenciales de registry en claro, `toJSON(secrets)` | **SEC-05.1** FAIL (solo HIGH) | Exposición de credenciales del repositorio |
| Licencia denegada (o desconocida con `unknown: deny`) en dependencia de producción | **MNT-02.1** FAIL | Subcriterio MNT-02 "Dependency Hygiene"; no existe control de licencias en CQS v1.1 |
| Todo lo demás (permisos, self-hosted, GITHUB_ENV, bot-conditions, imágenes sin digest, gate-bypass, adhoc installs, licencias "warn") | Evidencia adicional (`gate_evidence.ci_workflow_security`, `gate_evidence.license_compliance`, hallazgos detallados) | No hay control CQS equivalente; no se infla el puntaje |

Los sensores nuevos **solo emiten FAIL** (nunca PASS) para MNT-02.1 / SEC-05.1: la ausencia de hallazgos
no prueba esos controles. Un workflow que el parser seguro no puede leer marca el escaneo como
incompleto (`UNPARSEABLE_CONFIG`, fail-closed) y aun así se reportan inyecciones por texto.

## 4. Fuentes

- zizmor audits: https://docs.zizmor.sh/audits/ · licencia: https://pypi.org/p/zizmor
- actionlint checks: https://www.github.com/rhysd/actionlint/blob/main/docs/checks.md
- OpenSSF Scorecard: https://github.com/ossf/scorecard · Dangerous-Workflow explicado: https://safeguard.sh/resources/blog/scorecard-dangerous-workflow-check-explained
- Allstar: https://raw.githubusercontent.com/ossf/allstar/main/README.md
- Legitify: https://github.com/Legit-Labs/legitify
- poutine: https://github.com/boostsecurityio/poutine
- Harden-Runner: https://github.com/step-security/harden-runner
- GitHub Docs pull_request_target: https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
- OWASP GitHub Actions Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html
- Wiz, Pwn Request Reckoning: https://www.wiz.io/blog/github-actions-security-pwn-request-reckoning
- Estudio de escáneres: https://arxiv.org/html/2601.14455v1
- Hilo HN tj-actions: https://news.ycombinator.com/item?id=43367987
- SonarQube quality gates: https://docs.sonarsource.com/sonarqube-server/quality-standards-administration/managing-quality-gates/introduction-to-quality-gates
- Lighthouse CI config: https://googlechrome.github.io/lighthouse-ci/docs/configuration.html
- pa11y-ci: https://raw.githubusercontent.com/pa11y/pa11y-ci/main/README.md
- MDN Observatory: https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring · licencia: https://awesome.ecosyste.ms/projects/github.com%2Fmdn%2Fmdn-http-observatory
- Dependency-Track políticas: https://dependencytrack.github.io/docs/next/reference/policies/component-policies/
- Trivy: https://github.com/aquasecurity/trivy
- npm package-lock: https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json
- Kyverno verifyImages: https://kyverno.io/docs/policy-types/cluster-policy/verify-images/sigstore/
- SLSA verifying artifacts: https://slsa.dev/spec/v1.2/verifying-artifacts
- n8n WAFtester gate: https://scrapernode.github.io/awesome-n8n-templates/templates/devops/13445-gate-deployments-on-waf-scan-results-with-waftester/
- n8n supply-chain workflow: https://n8n.io/workflows/20291-detect-github-actions-supply-chain-risks-with-gemini-and-slack/
- n8n release guard: https://n8n.io/workflows/21773-guard-orbitpage-releases-with-gmail-approvals-and-rollback-controls/
- n8n licencia: https://docs.n8n.io/n8n-community-license/sustainable-use-license

# Modelo de amenazas de Castle Gate

Castle Gate decide si un commit exacto puede llegar a producción. Este documento dice qué ataques cierra el código, cuáles dependen de la configuración de GitHub y Vercel, y qué riesgo queda. No se afirma seguridad absoluta.

## Activos

1. La decisión (`PASSED` / `BLOCKED` / `EVIDENCE_PENDING`) y su código de salida.
2. La llave de firma de cada ejecución y el certificado que produce.
3. El check `Castle Gate Central / C4` publicado por la GitHub App.
4. La llave privada de la App y la aprobación del propietario por SHA.

## Atacantes

- **A. Autor de un pull request** en el sitio evaluado: controla todo el contenido del repositorio.
- **B. Colaborador con escritura** en el sitio o en castle-gate (sin ser administrador).
- **C. Administrador** de GitHub o Vercel, o un token con sus permisos.
- **D. Cadena de suministro**: dependencias npm, acciones de terceros, imágenes de contenedor.

## Ataques cerrados en el código (con prueba que lo demuestra)

| Ataque | Atacante | Prueba |
|---|---|---|
| `castle-gate.config.js` del repo evaluado se ejecuta dentro del gate y firma un certificado falso con la llave de la ejecución (funcionaba en `main` df6ed92) | A | `attack-simulation` A2, A2b |
| `.castlegaterc.json` del repo ignora `src/`, baja el nivel, apaga probes o cambia la carpeta de salida | A | A3, `adversarial-engine` |
| Configuración malformada para caer en valores por defecto | A | A4 |
| Esconder código por profundidad, tamaño o cantidad de archivos | A | A5, A6 |
| Repositorio vacío o casi vacío con puntaje 100 | A | A8, `adversarial-engine` |
| Certificado, ledger o waiver falsos dentro del repo | A | A7 |
| Certificado de otro commit, o `--commit` distinto de HEAD | A, B | A9, `adversarial-cli` |
| Certificado sin firma, firmado con llave del atacante, con llave incrustada, BLOCKED, vencido o con `key_id` falso | A, B | A10, `adversarial-verify` |
| Waiver sin firma o sin vencimiento que convierte un bloqueo en pase | B | `adversarial-verify` |
| Revocación esquivada con `issued_at` retroactivo | B | `adversarial-verify` |
| Bandera "más estricta" que en realidad reemplaza la política ratificada | B | `adversarial-engine` |
| Error de OSV/npm audit/KEV tragado como pase | D | `adversarial-cli` |
| Paquete de reevaluación forjado | B | `adversarial-cli` |
| La GitHub Action sin argumentos sale 0 | B | `adversarial-cli` |
| Aprobación del propietario reutilizada tras force-push, re-run, otro actor, otra rama o fork | A, B | B1, B2 |
| Reutilizar un check viejo, de otra App, de otro motor o de otro SHA | A, B | B3 |

Regla general: todo lo que no se puede medir, se salta, falla o llega malformado termina en `EVIDENCE_PENDING` (salida 2) o `BLOCKED` (salida 1). Solo `PASSED` sale 0.

## Ataques que dependen de la configuración (no los cierra el código)

1. **Vercel despliega sin esperar a Castle Gate.** Es la causa del incidente en que un BLOCKED se desplegó. Opciones, de más a menos fuerte:
   - Desactivar la asignación automática del dominio de producción y promover solo el SHA con `PASSED`.
   - Activar *Deployment Checks* en Vercel exigiendo `Castle Gate Central / C4` (confirmar en un proyecto de prueba que Vercel acepta el check de la App).
   - Restringir quién puede usar *Force Promote*, deploy hooks y despliegues por CLI.
2. **El check llega tarde.** El puente corre por cron cada 15 minutos y publica el check al final. Durante ese tiempo no hay check en el SHA. Mientras no se publique un check `in_progress` en cuanto llega el push, solo la opción 1 de arriba impide el despliegue.
3. **Rama `main` del sitio sin reglas.** Exigir en un ruleset el check `Castle Gate Central / C4` con origen la App (nunca "Any source"), sin actores con bypass, y fusiones solo por PR.
4. **Administradores** (atacante C) pueden cambiar reglas, workflows, la App o forzar la promoción. Mitigar con dos personas para cambios de política, auditoría y secretos en un environment restringido a `main`.
5. **Workflows de castle-gate**: proteger `main` de castle-gate con revisión obligatoria; cualquiera que pueda cambiar `ci/` puede cambiar el veredicto.

## Riesgo residual conocido

- La llave de firma de cada ejecución vive dentro del job; acredita la ejecución, no un nivel SLSA. Migrar a atestaciones de GitHub/Sigstore (`actions/attest-build-provenance`) para nivel 2–3.
- La GitHub Action no incluye `node_modules`; falla cerrada (salida 3) hasta empaquetarla (p. ej. con ncc).
- Cobertura: en C4 el motor exige 90 % del peso **aplicable** medido (nominal − N/A con evidencia de un sensor registrado o atestación firmada, con tope de 25 % del nominal) y, desde C3, que todos los controles SEC más MNT-02.1/02.2 se ejecuten. Solo con los probes nativos un sitio estático queda en `EVIDENCE_PENDING` (~66 %); el plan de cobertura indica qué sensor falta (`--live`, `--lighthouse`, `--crux`, auditoría de dependencias, `castle-gate attest`). Riesgo residual: en `evaluate` la evidencia la entrega el operador, así que la procedencia de un N/A (`evidence_producer`, `ingested_from`) es tan confiable como ese archivo; solo `scan` y `reevaluate` (paquete firmado) la generan o verifican.

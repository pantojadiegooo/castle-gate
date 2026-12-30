# Integración central de releases (C4)

El motor privado es la autoridad de decisión. El repositorio público conserva su check local de build/pruebas/preflight. Ambos checks deben ser obligatorios en GitHub y Vercel. Este puente nunca descarga el motor privado al repositorio público.

## Arranque

1. Crear una GitHub App privada, sin webhook, instalarla exclusivamente en `pantojadiegooo/servicios-castillo`: Contents read, Pull requests read, Checks read/write; Metadata read automática.
2. En Actions del repositorio privado configurar variable `CASTLE_GATE_APP_ID` y secreto `CASTLE_GATE_APP_PRIVATE_KEY`. No agregar credenciales al repo público.
3. Ejecutar el workflow manualmente desde main. En GitHub, exigir `Castle Gate Central / C4` con origen de la App (no Any source) además de `CQS v1.1 Policy Evaluation`; en Vercel exigir ambos checks de producción.
4. Los resultados ausentes, fallidos, incompletos, fuera de política o para otro commit no autorizan releases. Retener el despliegue previamente publicado mientras se remedia un fallo.

El workflow consulta periódicamente main y PRs, incluida la revisión de merge exacta cuando GitHub la genera; las ejecuciones manuales permiten revalidar. El análisis de código fuente no ejecuta scripts del repositorio objetivo, usa configuración privada explícita, npm audit separado y certificado C4 Ed25519 de uso limitado al run, verificado de forma independiente. La identidad persistente que autoriza el check es la GitHub App; las claves efímeras no constituyen por sí mismas una PKI externa. El private key de la app solo se expone a los jobs de descubrimiento/publicación, no al job que analiza código. La evidencia completa permanece en Actions del repositorio privado.

## Límites

La autoridad administrativa que pueda editar reglas, desinstalar la App o forzar la promoción de Vercel puede modificar la configuración. Restringir administradores, tokens y rutas manuales, revisar auditorías y exigir aprobación independiente para cambios de políticas. No se afirma seguridad absoluta. Los checks existentes no se invalidan retroactivamente al actualizar el motor: volver a ejecutar y exigir resultados vigentes antes de la promoción. El escaneo programado tiene latencia y no reemplaza pruebas dinámicas ni validación independiente de cobertura.

## Verificación y operación del puente

El formato 2 exige el identificador de ejecución y el intento actual, además del commit del motor y del sitio. El publicador vuelve a verificar el certificado y su huella. La clave pública viaja con el certificado, por lo que sigue siendo necesario proteger el workflow y los runners. La descarga fallida bloquea el resultado. Para reintentar, ejecutar todos los jobs desde main. Repetir solo la publicación no reutiliza evidencia anterior.

El descubrimiento usa un token de lectura. La publicación solicita escritura de checks. Se intenta revocar ambos tokens al terminar. Limitar el acceso de escritura al repositorio privado y proteger los secretos con un entorno restringido a main antes de permitir colaboradores sin confianza.

El puente solicita una profundidad de 101 (`FETCH_DEPTH`, verificado por `ci/bridge-evidence.test.cjs`) para que el motor revise al menos los 100 commits de primer padre que exige a C4 cuando el historial es parcial. No cubre todo el historial. Una lectura fallida en un repositorio detectado marca SEC-05.1 como fallido. Revisar las coincidencias por ruta y procedencia en privado. Si una credencial es real, revocarla y rotarla antes de limpiar el historial. No excluir carpetas de pruebas de forma general.

Tras integrar, lanzar el workflow completo. Verificar los dos checks del SHA en servicios-castillo, ya que una ejecución programada sin candidatos puede terminar en verde aunque el sitio siga bloqueado. En un proyecto de ensayo de Vercel confirmar que un resultado ausente o fallido impide la promoción, que el dominio conserva la versión anterior y que solo se promueve el SHA aprobado por ambos controles. Repetir en cada proyecto vinculado antes de confiar en el bloqueo.

## Operación con propietario único

Evaluar primero desde main y descargar el expediente privado del SHA exacto. Revisar el resultado C4 y calcular SHA-256 sobre los bytes de `site-manifest.json`. Para un PR, comprobar si GitHub exige el SHA de la fusión provisional. La decisión técnica del certificado de evaluación es un requisito previo del check central.

Generar el par en la computadora del propietario, nunca en CI: `openssl genpkey -algorithm ed25519 -out approver-private.pem` y `openssl pkey -in approver-private.pem -pubout -out approver-public.pem`. Solo el contenido de `approver-public.pem` va a la variable. Para firmar una aprobación, con los datos del resumen de la validación (SHA del sitio, SHA del motor y digest del manifiesto): `node ci/sign-approval.cjs --key approver-private.pem --site-sha <sha> --core-sha <sha> --manifest <digest>`; el resultado se pega en `approval_proof` y vence en 50 minutos.

Registrar en `CASTLE_APPROVER_PUBLIC_KEY` solo la clave pública Ed25519 en formato SPKI PEM. La clave privada se mantiene bajo custodia del aprobador, fuera de GitHub, CI y el firmante de auditoría. Una aprobación debe firmar los bytes UTF-8 de la lista JSON compacta, en este orden.

```text
["castle-gate/production-approval/v1","pantojadiegooo/servicios-castillo","production","C4",shaSitio,shaMotor,digestManifiesto,expires,nonce]
```

`shaSitio` y `shaMotor` son SHA Git completos en minúscula, `digestManifiesto` es SHA-256 hexadecimal, `expires` es un entero Unix en segundos con vigencia máxima de una hora al verificar y `nonce` son 16 bytes aleatorios codificados en hexadecimal. El propietario introduce el SHA como `approved_sha` y concatena `expires.nonce.digestManifiesto.signature` como `approval_proof`, con firma Ed25519 en base64url sin relleno. La prueba solo puede consumirse con una validación vigente en el primer intento del dispatch. Si la recompilación cambia el manifiesto, se rechaza. Si el recibo consumió el nonce pero el check no se publicó, investigar la ejecución y emitir una nueva aprobación después de revisar la evidencia.

El actor de GitHub identifica al solicitante y la firma autentica la posesión de una clave aparte. Para acreditar presencia humana y que el aprobador vio el despliegue exacto se requiere un mecanismo transaccional con verificación de usuario, por ejemplo, WebAuthn con revisión del commit, digest e ID de Vercel. Un check exitoso puede permanecer visible tras caducar. El consumidor de producción debe verificar vigencia y correspondencia justo antes de promover. El puente solo publica el check.

El escaneo programado vuelve a evaluar al vencer la aprobación exitosa o al cumplir 24 horas una decisión fallida. El monitor también comprueba si el ruleset del sitio exige al menos una revisión y aprobación independiente del último push. La comparación con el primer padre registra cambios de inventario en dependency-delta.json y bloquea integridad ausente o modificada a versión constante.

El monitor privado corre con cada cambio de main y cada seis horas. Su resumen usa el último despliegue exitoso entre los diez recientes de cada entorno de producción registrado en GitHub. Una alerta aparece como ejecución fallida. Consultar el resumen y la configuración directa del proveedor antes de intervenir. No acredita el dominio activo, no promueve ni revierte despliegues. Un administrador con escritura en main puede cambiar este monitor. Para protección preventiva se requieren reglas de rama disponibles en el plan de GitHub y permisos administrativos.

## Evidencia de construcción y recuperación

El trabajo de validación instala las dependencias sin scripts a partir de los manifiestos. Ejecuta Astro en un contenedor Linux aislado sin red, capacidades ni credenciales. Solo monta la copia de trabajo temporal. El motor revisa el código original y el HTML de la compilación en directorios distintos. La lista de rutas de producción es un mínimo. Cada ruta nueva también debe existir. El análisis estático de HTML no sustituye una auditoría manual de accesibilidad.

El expediente contiene un manifiesto SHA-256 de dist y una declaración in-toto con predicado SLSA v1 firmada por ejecución mediante DSSE Ed25519. La publicación vuelve a verificarla y registra su huella en el check. Esto acredita los archivos evaluados en Actions, no demuestra qué bytes publicó Vercel ni certifica un nivel SLSA. El registro del check y los artefactos de Actions pueden ser removidos por administradores.

El monitor propone una versión anterior únicamente si tiene un despliegue exitoso previo en el mismo entorno y controles vigentes para el mismo SHA. Nunca promueve automáticamente una versión no comprobada. Confirmar dominio, revisión activa y compatibilidad de datos antes de autorizar una restauración.

## Recibos externos de autorización

El propietario debe disponer de una clave asimétrica AWS KMS ECC_NIST_P256 SIGN_VERIFY y un bucket privado con Object Lock habilitado y versionado en la misma cuenta y región. Conceder al rol solamente kms:Sign, kms:Verify sobre la clave y s3:PutObject, s3:PutObjectRetention, s3:GetObjectRetention sobre el prefijo castle-gate/. Limitar la confianza OIDC a aud sts.amazonaws.com y sub repo:pantojadiegooo/castle-gate:ref:refs/heads/main. Proteger antes la rama y la configuración de Actions.

Para activar el servicio configurar `CASTLE_VAULT_ROLE` (ARN), `CASTLE_VAULT_KEY` (ARN de clave), `CASTLE_VAULT_BUCKET` y `CASTLE_VAULT_MODE=required`. Validar costos, políticas y plazo de conservación antes de activar. El modo COMPLIANCE protege la versión durante 90 días. El recibo incluye identificadores, decisión técnica, firma de aprobación, huella de la clave pública, digest del manifiesto y huella DSSE. La ruta `castle-gate/approvals/<nonce>.json` reserva un nonce mediante escritura condicional. Exigir escrituras con esa precondición y denegar marcadores de borrado al rol. Conservar el identificador de versión para auditoría. La falta de configuración, una escritura rechazada, un error de firma o una retención sin confirmar bloquean cualquier check exitoso. Las evaluaciones técnicas pueden seguir ejecutándose.

Antes de habilitar la promoción, verificar en un entorno aislado el rol OIDC y su sujeto real, la retención por versión, un intento duplicado y el fallo por indisponibilidad. Cruzar los recibos con CloudTrail y Vercel para detectar eventos omitidos.

## Evidencia completa para C4 (job `observe`)

Desde esta versión el workflow tiene cuatro jobs: `discover` → `observe` → `validate` → `publish`. El objetivo es que un candidato legítimo pueda llegar a C4 PASS (≥ 90 % de cobertura aplicable y los 20 controles de seguridad/datos ejecutados) y que cualquier falla al reunir evidencia siga bloqueando (EVIDENCE_PENDING, nunca PASS).

### Qué hace cada job

- **observe** (por SHA candidato, sin compilar ni descargar el código del sitio). Pasos, cada secreto solo en su paso:
  1. `observe.cjs deployment` (`VERCEL_TOKEN`): `GET https://api.vercel.com/v7/deployments?projectId&teamId&sha&state=READY`. Acepta solo despliegues con `meta.githubCommitSha` igual al SHA exacto, `meta.githubOrg`/`meta.githubRepo` = `pantojadiegooo/servicios-castillo`, sin fork (`githubCommitOrg/Repo` iguales si existen), del proyecto configurado, `READY` y con URL `https://<etiqueta>.vercel.app`. Prefiere el build de producción en staging; si no, el preview más reciente. Ninguno ⇒ `PENDING` (sin live ni Lighthouse ⇒ el motor da EVIDENCE_PENDING). Un error de API se registra como `ERROR` y también queda pendiente.
  2. `observe.cjs crux` (`CRUX_API_KEY`, opcional): `records:queryRecord` para el **origen de producción** `https://grupocastillo.lat`, formFactor PHONE, con la clave en el encabezado `X-Goog-Api-Key` (nunca en la URL). Sin secreto ⇒ PER-01.2/PER-02.2/PER-03.2 UNEXECUTED y el plan de cobertura lo indica. `NOT_FOUND` ⇒ N/A respaldado por evidencia.
  3. `observe.cjs install-lighthouse` (sin secretos): `npm install --no-save --ignore-scripts lighthouse@13.9.1` en un prefijo temporal. Se verifica la versión y que la integridad registrada en `node_modules/.package-lock.json` sea exactamente `sha512-cEGMFiVF…F1s0A==` (la `dist.integrity` del registro npm, publicada el 2026-12-19). Para actualizar: consultar `https://registry.npmjs.org/lighthouse`, cambiar `LIGHTHOUSE_VERSION` y `LIGHTHOUSE_INTEGRITY` en `ci/observe.cjs` en un PR revisado.
  4. `observe.cjs bypass-cookie` (`VERCEL_AUTOMATION_BYPASS_SECRET`): una sola petición HTTPS al host exacto del despliegue con `x-vercel-protection-bypass` y `x-vercel-set-bypass-cookie: true`; se guarda solo el par de cookie devuelto (`0600`, en `RUNNER_TEMP`).
  5. `observe.cjs lighthouse` (sin secretos): 3 corridas móviles de navegación con el Chrome del runner, `--output=json` y `--extra-headers` desde un archivo temporal `0600` que se borra al terminar. El archivo contiene la **cookie del despliegue**, no el secreto del proyecto: Lighthouse aplica `extraHeaders` a todas las peticiones de la página, incluidas las de terceros, y así el secreto de bypass del proyecto nunca sale hacia un tercero. Los valores de la cookie se eliminan de cada LHR (`configSettings.extraHeaders` incluido) antes de subirlo. Una corrida fallida, con `runtimeError` o que termina fuera del origen del despliegue se descarta; sin reportes ⇒ controles de Lighthouse UNEXECUTED. Ningún paso con secretos corre después de que Chrome ejecuta el código del candidato.
  6. Sube `observe-<sha>-<intento>` (deployment.json, lighthouse.json + LHR, crux.json + registro).
- **validate**: descarga el artefacto de observe (si falta, todo lo que depende del sitio queda UNEXECUTED). Paso `prepare` **sin secretos**: fetch exacto (`--depth=101`), npm audit propio del puente, inventario de dependencias y build de Astro en el contenedor aislado (`ci/render.cjs`). Paso `validate` (solo `CASTLE_LIVE_BYPASS_HEADER_VALUE`): ejecuta el motor con `--site-url <URL del despliegue> --live --live-bypass-header x-vercel-protection-bypass`, `--lighthouse <dir>`, `--crux <registro> --crux-origin https://grupocastillo.lat`, `--trust-ring`/`--attestations` si existen, y la auditoría OSV del motor en línea (los errores de red siguen INCONCLUSIVE). El motor recibe un entorno mínimo (sin tokens de GitHub, Vercel ni CrUX). Si el valor del bypass apareciera en cualquier archivo de evidencia, el resultado falla.
- **publish**: igual que antes. Si el resultado fue EVIDENCE_PENDING, el resumen del check incluye `Evidence pending: re-evaluated on the next scheduled run.` y `discover` lo vuelve a evaluar a los 20 minutos (no a las 24 h). Un `workflow_dispatch` siempre reevalúa.

El sensor live envía el encabezado extra solo por HTTPS al host exacto de `--site-url` (también en saltos de redirección del mismo host; nunca por HTTP plano, nunca a otro host, porque las redirecciones fuera del host no se siguen). El valor se lee solo de `CASTLE_LIVE_BYPASS_HEADER_VALUE`, nunca de argv, y se reemplaza por `<redacted>` en la observación, los detalles de controles y el log.

`result.json` ahora incluye `observation` (URL e id del despliegue, versión y SHA-256 de los LHR, resultado de CrUX), `operator` (SHA-256 del anillo y de las atestaciones), `gate` (estado del motor y números de `evidence_completeness`: cobertura aplicable, mínimo, pesos, controles sin medir, seguridad/datos faltantes) y `evidencePending`. El resumen del job muestra el % de cobertura aplicable.

### Candidatos `merge_commit_sha`

GitHub genera un commit de fusión provisional por PR; Vercel no despliega ese commit, así que su evaluación queda **pendiente siempre** (esperado). El check obligatorio que importa es el del **SHA de la cabeza del PR** y el de `main`. Mientras el PR esté abierto, el commit de fusión se reevalúa cada ~20 min; si el costo molesta, cerrar o actualizar el PR.

### TLS y DNS del dominio de producción

La observación live es del despliegue del commit (`*.vercel.app`), no de `grupocastillo.lat`. El certificado, DNS, HSTS y encabezados del dominio de producción los vigila `castle-gate monitor` (nivel host, no commit; ver docs/MONITOR.md).

### Variables y secretos que debe crear el propietario (repo privado `castle-gate`, Settings → Secrets and variables → Actions)

| Tipo | Nombre | Valor |
|---|---|---|
| Variable | `CASTLE_VERCEL_PROJECT_ID` | ID del proyecto `servicios-castillo` (`prj_…`, Vercel → Project → Settings → General). |
| Variable | `CASTLE_VERCEL_TEAM_ID` | ID del equipo (`team_…`). Vacío si el proyecto es de cuenta personal. |
| Secreto | `VERCEL_TOKEN` | Token de Vercel con alcance solo al equipo del proyecto y vigencia corta; solo se usa para listar despliegues. |
| Secreto | `VERCEL_AUTOMATION_BYPASS_SECRET` | Un secreto de *Protection Bypass for Automation* creado solo para Castle Gate (Project → Settings → Deployment Protection). Rotarlo invalida el anterior. |
| Secreto (opcional) | `CRUX_API_KEY` | Clave de Google Cloud restringida a Chrome UX Report API. Sin ella los controles de campo quedan UNEXECUTED. |

Archivos de operador (en este repositorio, en `main` protegido; plantillas en `docs/examples/operator/`): `ci/operator/trust-ring.json` (solo claves públicas Ed25519; generar con `ApproverTrustRing` y `saveToFile` para que la huella sea correcta) y `ci/operator/attestations/servicios-castillo.json` (atestaciones firmadas con `castle-gate attest --commit <sha>`). El puente solo los pasa si existen, son archivos regulares dentro de `ci/operator/` (sin enlaces simbólicos) y no están dentro del código escaneado; las atestaciones sin anillo se ignoran. Con Lighthouse 13 ya no existen las auditorías `font-size` ni `tap-targets`, así que UX-01.2 y UX-02.1 solo se cierran con atestación firmada (además de ACC-02.2 y ACC-03.2, que siempre son manuales).

### Promover después de C4 PASS

La asignación automática del dominio de producción está desactivada: cada build de producción queda en staging. Cuando el check `Castle Gate Central / C4` del SHA es verde (y el check local también):

1. En el resumen del run, confirmar que la URL observada es el despliegue de ese SHA y que la aprobación firmada sigue vigente.
2. Promover ese despliegue exacto: Vercel → Deployments → el despliegue → **Promote**, o `vercel promote <url-del-despliegue> --scope <equipo>`.
3. Verificar en el dominio que la versión activa es la promovida.

### Revertir

`vercel rollback` (o Deployments → despliegue anterior → **Promote**/**Instant Rollback**) al último despliegue que tuvo C4 PASS. No promover nunca un despliegue sin check vigente; ante dudas, dejar la versión anterior activa y reevaluar con `workflow_dispatch`.

### Brechas conocidas

- Lighthouse 13 sustituyó `uses-text-compression`, `uses-http2` y `viewport` por auditorías *insight*; el ingestor del motor aún no las mapea. PER-04.3 y PER-04.4 vienen del sensor live; UX-01.2 y UX-02.1 requieren atestación.
- La sesión de Chrome corre el JavaScript del candidato con el sandbox de Chrome activo; si el sandbox no arranca en el runner, Lighthouse falla y la evaluación queda pendiente (no agregar `--no-sandbox` sin aislar el job).
- CrUX describe el origen de producción, no el commit; las cifras de campo son contexto del sitio vivo.

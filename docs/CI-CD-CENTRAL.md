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

El puente solicita una profundidad de 101 para revisar hasta 100 commits con contexto del padre. No cubre todo el historial. Una lectura fallida en un repositorio detectado marca SEC-05.1 como fallido. Revisar las coincidencias por ruta y procedencia en privado. Si una credencial es real, revocarla y rotarla antes de limpiar el historial. No excluir carpetas de pruebas de forma general.

Tras integrar, lanzar el workflow completo. Verificar los dos checks del SHA en servicios-castillo, ya que una ejecución programada sin candidatos puede terminar en verde aunque el sitio siga bloqueado. En un proyecto de ensayo de Vercel confirmar que un resultado ausente o fallido impide la promoción, que el dominio conserva la versión anterior y que solo se promueve el SHA aprobado por ambos controles. Repetir en cada proyecto vinculado antes de confiar en el bloqueo.

## Operación con propietario único

Evaluar primero desde main y descargar el expediente privado del SHA exacto. Revisar el resultado C4 y calcular SHA-256 sobre los bytes de `site-manifest.json`. Para un PR, comprobar si GitHub exige el SHA de la fusión provisional. La decisión técnica del certificado de evaluación es un requisito previo del check central.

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

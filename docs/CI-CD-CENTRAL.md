# Integración central de releases (C4)

El motor privado es la autoridad de decisión. El repositorio público conserva su check local de build/pruebas/preflight. Ambos checks deben ser obligatorios en GitHub y Vercel. Este puente nunca descarga el motor privado al repositorio público.

## Arranque

1. Crear una GitHub App privada, sin webhook, instalarla exclusivamente en `pantojadiegooo/servicios-castillo`: Contents read, Pull requests read, Checks read/write; Metadata read automática.
2. En Actions del repositorio privado configurar variable `CASTLE_GATE_APP_ID` y secreto `CASTLE_GATE_APP_PRIVATE_KEY`. No agregar credenciales al repo público.
3. Ejecutar el workflow manualmente desde main. En GitHub, exigir `Castle Gate Central / C4` con origen de la App (no Any source) además de `CQS v1.1 Policy Evaluation`; en Vercel exigir ambos checks de producción.
4. Los resultados ausentes, fallidos, incompletos, fuera de política o para otro commit no autorizan releases. Retener el despliegue previamente publicado mientras se remedia un fallo.

El workflow consulta periódicamente main y PRs, incluida la revisión de merge exacta cuando GitHub la genera; las ejecuciones manuales permiten revalidar. El análisis no ejecuta scripts del repositorio objetivo, usa configuración privada explícita, npm audit separado y certificado C4 Ed25519 de uso limitado al run, verificado de forma independiente. La identidad persistente que autoriza el check es la GitHub App; las claves efímeras no constituyen por sí mismas una PKI externa. El private key de la app solo se expone a los jobs de descubrimiento/publicación, no al job que analiza código. La evidencia completa permanece en Actions del repositorio privado.

## Límites

La autoridad administrativa que pueda editar reglas, desinstalar la App o forzar la promoción de Vercel puede modificar la configuración. Restringir administradores, tokens y rutas manuales, revisar auditorías y exigir aprobación independiente para cambios de políticas. No se afirma seguridad absoluta. Los checks existentes no se invalidan retroactivamente al actualizar el motor: volver a ejecutar y exigir resultados vigentes antes de la promoción. El escaneo programado tiene latencia y no reemplaza pruebas dinámicas ni validación independiente de cobertura.

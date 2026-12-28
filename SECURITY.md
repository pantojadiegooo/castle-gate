# Política de seguridad

## Reportar una vulnerabilidad

No abras un issue público. Usa el reporte privado de GitHub: pestaña **Security → Report a vulnerability** de este repositorio. Incluye versión o commit, pasos para reproducir y el impacto esperado.

Nos comprometemos a confirmar la recepción, evaluar la severidad, y publicar un aviso (GitHub Security Advisory) con la corrección y el crédito que quieras.

## Alcance

Entran en alcance cualquier forma de:

- obtener `PASSED`, código de salida 0 o un certificado que `castle-verify` acepte para código que la política debería rechazar;
- ejecutar código del repositorio evaluado dentro del proceso de Castle Gate;
- forjar, reutilizar o alterar certificados, sobres DSSE, waivers, manifiestos de revocación o el check publicado;
- saltarse la aprobación por SHA del puente central.

La configuración de plataformas que Castle Gate no controla (reglas de rama, Vercel, permisos de administradores) está descrita en `docs/THREAT-MODEL.md`; los hallazgos ahí son bienvenidos como mejoras de documentación.

## Versiones con soporte

Solo la rama `main` y la última versión publicada reciben correcciones de seguridad.

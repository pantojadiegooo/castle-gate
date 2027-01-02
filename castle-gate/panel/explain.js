/**
 * Castle Gate panel — alert types in plain Spanish for a non-technical client:
 *   plain: what happened, in everyday words;
 *   doing: what Castle Gate is doing about it. Always truthful: Castle Gate never deploys, rolls
 *          back, renews or changes anything by itself (auto_action "none"); it watches, records the
 *          evidence with a signature, warns the team and prepares fixes for the owner to approve.
 */

'use strict';

const WATCH = 'Queda registrado con evidencia firmada y se vuelve a revisar en cada ronda de vigilancia hasta que se resuelva.';
const NO_AUTO = 'Nada se publica ni se cambia sin tu aprobación.';

const EXPLAIN = Object.freeze({
  'tls-expiry': ['El certificado de seguridad (el candado HTTPS) está por vencer.', 'Vigilamos la renovación automática y avisamos al equipo para renovarlo antes de la fecha.'],
  'tls-invalid': ['El candado HTTPS de tu sitio no es válido: los navegadores muestran una advertencia.', 'Es prioridad máxima: el equipo revisa el certificado y posibles intercepciones.'],
  'tls-weak-crypto': ['El certificado usa cifrado débil.', 'Preparamos el cambio a un certificado moderno.'],
  'tls-cert-changed': ['El certificado de seguridad cambió desde la última revisión aprobada.', 'Confirmamos que el cambio fue una renovación legítima.'],
  'tls-hostname-mismatch': ['Uno de tus dominios (por ejemplo www o un subdominio) muestra un candado HTTPS que no le corresponde: los navegadores advierten.', 'Preparamos incluir ese nombre en el certificado.'],
  'tls-edge-mismatch': ['Uno de los servidores que atienden tu sitio entrega un certificado distinto (vencido o no confiable): algunos visitantes ven una advertencia.', 'Revisamos y actualizamos ese servidor o lo quitamos del DNS.'],
  'site-unreachable': ['Tu sitio no respondió en la última revisión.', 'Revisamos el hospedaje y el DNS; volvemos a comprobar en la siguiente ronda.'],
  'https-redirect-regression': ['El sitio dejó de mandar siempre a la versión segura (HTTPS).', 'Preparamos la corrección de la redirección.'],
  'header-weakened': ['Se debilitó una protección del navegador de tu sitio.', 'Comparamos con la versión aprobada y preparamos restaurarla.'],
  'header-changed': ['Cambió una protección del navegador de tu sitio.', 'Confirmamos si fue un cambio autorizado.'],
  'page-changed': ['El contenido de una página cambió sin una publicación registrada.', 'Comparamos contra la versión aprobada para confirmar que fue un cambio tuyo.'],
  'possible-defacement': ['Una página cambió tanto que podría estar alterada por alguien ajeno.', 'Es prioridad: revisamos la página y el acceso al hospedaje.'],
  'defacement-marker': ['Apareció un mensaje típico de un hackeo en tu sitio.', 'Prioridad máxima: el equipo investiga el acceso y prepara restaurar la versión aprobada.'],
  'page-blanked': ['Una página quedó vacía o muestra una página de error en lugar de tu contenido.', 'Es prioridad: revisamos el hospedaje y la última publicación.'],
  'identity-changed': ['El título y el encabezado principal de una página cambiaron por completo.', 'Confirmamos si fue un cambio tuyo; si no, lo tratamos como alteración.'],
  'foreign-redirect': ['Una página de tu sitio ahora manda a los visitantes a otro dominio.', 'Prioridad máxima: suele ser una inyección maliciosa; el equipo la revisa de inmediato.'],
  'favicon-changed': ['Cambió el ícono de tu sitio (el que se ve en la pestaña del navegador).', 'Confirmamos que fue un cambio tuyo.'],
  'security-txt-missing': ['Tu sitio no publica el archivo security.txt para que te reporten fallas de seguridad.', 'Recomendamos publicarlo con un contacto y fecha de vigencia.'],
  'security-txt-expired': ['El archivo security.txt de tu sitio ya venció.', 'Preparamos actualizar la fecha y revisar el contacto.'],
  'security-txt-expiring': ['El archivo security.txt de tu sitio está por vencer.', 'Preparamos renovar su fecha.'],
  'security-txt-changed': ['Cambió el contacto de seguridad publicado en tu sitio.', 'Confirmamos contigo que el nuevo contacto es tuyo.'],
  'exposed-file': ['Un archivo interno (configuración, respaldo o código) se puede descargar desde tu sitio.', 'Prioridad máxima: preparamos retirarlo y cambiar cualquier clave que contenga.'],
  'cookie-insecure': ['Una cookie de tu sitio no tiene todas sus protecciones activadas.', 'Preparamos la configuración correcta.'],
  'new-third-party-script': ['Apareció un programa (script) de otro sitio que no estaba aprobado.', 'Verificamos si está autorizado; si no, preparamos quitarlo e investigamos cómo llegó.'],
  'new-first-party-script': ['Hay un script nuevo en tu sitio.', 'Confirmamos que viene de una publicación autorizada.'],
  'new-script-url': ['Cambió la dirección de un script.', 'Confirmamos que sea el archivo correcto.'],
  'new-inline-script': ['Apareció código nuevo dentro de una página.', 'Confirmamos que viene de una publicación autorizada.'],
  'new-inline-handler': ['Apareció código nuevo pegado a un botón o enlace.', 'Revisamos que no sea una inyección de código.'],
  'new-iframe-origin': ['La página ahora muestra contenido incrustado de otro sitio.', 'Confirmamos que esté autorizado.'],
  'new-form-action-origin': ['Un formulario ahora envía los datos a otro sitio.', 'Prioridad: puede ser robo de datos; el equipo lo revisa de inmediato.'],
  'new-stylesheet-origin': ['La página carga estilos desde un sitio nuevo.', 'Confirmamos que esté autorizado.'],
  'base-href-changed': ['Cambió una configuración que decide de dónde se cargan los archivos.', 'Revisamos que no redirija a sitios ajenos.'],
  'new-meta-refresh': ['La página ahora redirige sola a otra dirección.', 'Revisamos que no sea una redirección maliciosa.'],
  'sri-removed': ['Se quitó un sello de integridad que protegía un archivo.', 'Preparamos restaurarlo e investigamos quién lo cambió.'],
  'sri-mismatch': ['Un archivo no coincide con su huella aprobada: pudo ser alterado.', 'Prioridad: comparamos con el original del proveedor y tu publicación.'],
  'sri-invalid': ['Un sello de integridad está mal escrito.', 'Preparamos la corrección.'],
  'sri-cors': ['Un archivo protegido no se puede cargar por una configuración del servidor.', 'Preparamos la corrección.'],
  'resource-content-changed': ['Cambió el contenido de un archivo que usa tu sitio.', 'Revisamos el cambio y recomendamos fijarlo con un sello de integridad.'],
  'mixed-content': ['Un archivo se carga sin cifrado (HTTP).', 'Preparamos pasarlo a HTTPS.'],
  'hidden-spam-link': ['Aparecieron enlaces ocultos de spam en tu sitio.', 'Prioridad: buscamos cómo se inyectaron y preparamos limpiarlos.'],
  'hidden-external-link': ['Apareció un enlace oculto hacia otro sitio.', 'Revisamos si es legítimo.'],
  'spam-content': ['Aparecieron palabras de spam (casinos, farmacias) en tu sitio.', 'Prioridad: revisamos la inyección y preparamos limpiarla.'],
  'new-outbound-domains': ['Tu sitio enlaza a sitios nuevos.', 'Confirmamos que sean enlaces tuyos.'],
  'cqs-control-regression': ['Una revisión de calidad que antes pasaba ahora falla.', 'Preparamos la corrección.'],
  'dns-drift': ['Cambió la configuración de DNS de tu dominio.', 'Confirmamos con quien administra el dominio que el cambio fue autorizado.'],
  'dangling-cname': ['Un subdominio apunta a un servicio que ya no existe: alguien podría apropiárselo.', 'Prioridad: preparamos borrar o reclamar ese registro.'],
  'subdomain-takeover': ['Un subdominio puede ser tomado por otra persona.', 'Prioridad máxima: el equipo lo corrige de inmediato.'],
  'ct-unauthorized-issuance': ['Alguien obtuvo un certificado para tu dominio con una entidad no autorizada.', 'Prioridad máxima: revocación e investigación.'],
  'ct-unexpected-issuer': ['Se emitió un certificado para tu dominio con una entidad nueva.', 'Confirmamos si lo pidió tu proveedor; si no, se revoca.'],
  'ct-new-certificate': ['Se emitió un certificado nuevo para tu dominio.', 'Lo registramos en el historial.'],
  'blocklisted': ['Google u otro servicio marcó tu sitio como peligroso.', 'Prioridad máxima: limpieza y solicitud de revisión.'],
  'monitoring-gap': ['Una revisión no se pudo completar esta vez.', 'Se repite en la siguiente ronda; nunca la damos por buena sin revisarla.'],
  'new-vulnerability': ['Una librería que usa tu sitio tiene una falla de seguridad conocida.', 'Preparamos la actualización en una rama aparte; espera tu aprobación para publicarse.'],
  'domain-expiry': ['Tu dominio está por vencer.', 'Avisamos para renovarlo a tiempo y activar la renovación automática.'],
  'domain-registrar-changed': ['Tu dominio cambió de registrador (la empresa donde está registrado).', 'Prioridad máxima: si no lo pediste, es un intento de robo del dominio; el equipo contacta a los registradores.'],
  'domain-transfer-lock-removed': ['Se quitó el candado que impide transferir tu dominio a otra empresa.', 'Prioridad máxima: confirmamos contigo y pedimos reactivar el candado.'],
  'domain-transfer-lock-absent': ['Tu dominio no tiene activado el candado contra transferencias.', 'Recomendamos activarlo en el registrador.'],
  'domain-lock-removed': ['Se quitó una protección de tu dominio.', 'Confirmamos con el registrador.'],
  'domain-nameservers-changed': ['Cambiaron los servidores que dicen a dónde apunta tu dominio.', 'Prioridad máxima: si no fue una migración tuya, alguien controla tu dominio; el equipo actúa de inmediato.'],
  'domain-dnssec-disabled': ['Se apagó la firma de seguridad del DNS (DNSSEC) de tu dominio.', 'Confirmamos el cambio con el administrador del dominio.'],
  'domain-dnssec-ds-changed': ['Cambiaron las llaves de DNSSEC de tu dominio.', 'Confirmamos que fue una rotación programada.'],
  'domain-status-danger': ['El registro de tu dominio muestra un estado de riesgo (transferencia, suspensión o borrado).', 'Prioridad máxima: el equipo contacta al registrador.'],
  'domain-contact-changed': ['Cambiaron los datos de contacto del dueño del dominio.', 'Confirmamos contigo que fue un cambio autorizado.'],
  'domain-renewed': ['Tu dominio se renovó.', 'Registrado en el historial.'],
  'mx-changed': ['Cambiaron los servidores que reciben el correo de tu dominio.', 'Confirmamos con quien administra el correo; podría desviarse tu correo.'],
  'email-security-drift': ['Cambió una protección del correo de tu dominio (SPF, DMARC, DKIM o MTA-STS).', 'Confirmamos el cambio; sin estas protecciones otros pueden enviar correos haciéndose pasar por ti.'],
  'email-auth-weakened': ['Se debilitó la protección de tu correo: ahora es más fácil que alguien mande correos falsos a nombre de tu dominio.', 'Prioridad: confirmamos con quien administra el correo y preparamos regresar la configuración más segura.'],
  'email-spf-weak': ['La lista de servidores autorizados para mandar correo con tu dominio (SPF) falta, está mal escrita o deja pasar a cualquiera.', 'Preparamos la corrección del registro SPF para que solo tus servicios de correo puedan enviar a tu nombre.'],
  'email-dmarc-weak': ['La regla que le dice a Gmail, Outlook y otros qué hacer con correos falsos de tu dominio (DMARC) falta o no está completa.', 'Preparamos activar DMARC paso a paso, revisando los reportes para no bloquear tus correos legítimos.'],
  'email-dkim-missing': ['No encontramos la firma digital de tus correos (DKIM) en la configuración revisada.', 'Revisamos con tu proveedor de correo y preparamos publicar la firma.'],
  'email-transport-posture': ['Los correos que recibes podrían viajar sin cifrado, o no recibirías avisos si falla el cifrado.', 'Recomendamos activar MTA-STS y los reportes TLS; es una mejora, no una emergencia.'],
  'email-null-mail-recommended': ['Tu dominio no usa correo, pero no está cerrado: alguien podría mandar correos falsos con él.', 'Recomendamos publicar dos registros sencillos que avisan que este dominio nunca envía correo.'],
  'lookalike-domain': ['Alguien registró un dominio que se parece mucho al tuyo y ya está activo: podría usarse para engañar a tus clientes.', 'Revisamos quién lo registró y, si imita tu marca, preparamos el reporte al registrador y un aviso para tu equipo y clientes.'],
  'blocklist-cleared': ['Tu sitio ya no aparece en la lista de sitios peligrosos donde estaba.', 'Seguimos revisándolo a diario para que no vuelva a aparecer.'],
  'third-party-script-changed': ['Cambió el contenido de un programa de otra empresa que se carga en tu sitio (por ejemplo un chat, analítica o pagos).', 'Comparamos la versión nueva con la del proveedor; si no se explica, preparamos quitarlo e investigamos.'],
  'breach-exposure-new': ['Cuentas de correo de tu empresa aparecen en una filtración de datos nueva (solo sabemos cuántas, nunca cuáles).', 'Recomendamos que esas personas cambien su contraseña y activen la verificación en dos pasos; tú ves el detalle en tu panel de HIBP.'],
  'backup-missing': ['No encontramos uno de tus respaldos.', 'Prioridad máxima: revisamos la tarea de respaldo; sin respaldo no se puede recuperar el sitio.'],
  'backup-stale': ['Uno de tus respaldos es viejo: la copia más reciente no se hizo a tiempo.', 'Revisamos por qué no corrió la tarea programada.'],
  'backup-corrupt': ['Uno de tus respaldos está dañado o no coincide con su huella registrada.', 'Prioridad máxima: preparamos un respaldo nuevo e investigamos qué lo dañó.'],
  'backup-restore-failed': ['Probamos restaurar uno de tus respaldos y no funcionó.', 'Prioridad máxima: un respaldo que no se puede restaurar no sirve; preparamos uno nuevo y repetimos la prueba.']
});

const GENERIC = {
  CRITICAL: ['Detectamos un problema crítico en tu sitio.', 'Prioridad máxima para el equipo.'],
  HIGH: ['Detectamos un problema importante en tu sitio.', 'El equipo lo está revisando.'],
  MEDIUM: ['Detectamos un cambio que conviene revisar.', 'Lo estamos revisando.'],
  LOW: ['Detectamos un detalle menor.', 'Lo registramos y revisamos.'],
  INFO: ['Aviso informativo.', 'Registrado en el historial.']
};

/** @returns {{plain: string, doing: string}} */
function explainAlert(type, severity) {
  const e = EXPLAIN[type] || GENERIC[severity] || GENERIC.MEDIUM;
  return { plain: e[0], doing: `${e[1]} ${type === 'new-vulnerability' ? '' : WATCH} ${NO_AUTO}`.replace(/\s+/g, ' ').trim() };
}

module.exports = { explainAlert, EXPLAIN };

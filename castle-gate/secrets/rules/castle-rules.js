/**
 * Castle Gate — native secret rules (own work, Grupo Castillo).
 *
 * These complement the ported Gitleaks catalog (gitleaks-rules.json) with providers and leak
 * shapes it does not cover, LATAM payment providers, AI providers, credential files, decoding-aware
 * validators and the patterns of the original Castle security probe (subsumed here).
 *
 * Every regex is written for a backtracking engine: bounded quantifiers, no nested unbounded
 * repetition. Rules are keyword-gated (lower-case literals that must appear in the content).
 * No regex or idea here is taken from TruffleHog (AGPL-3.0).
 *
 * Fields: id, description, regex, keywords, secret_group (0 = first non-empty group),
 *         entropy (minimum Shannon bits/char of the secret), path (RegExp on the repo-relative
 *         path; restricts the rule), priority (higher wins when findings overlap),
 *         validate(secret, ctx) -> false | true | { id } (rename).
 */

'use strict';

const ASSIGN = String.raw`['"\x60]?\s{0,3}(?:=|:=|:|=>|,|\?=)\s{0,3}['"\x60]?`;

function kv(prefix, value) {
  // keyword-gated "name ... = value" shape; prefix and value are regex source fragments.
  return new RegExp(prefix + String.raw`[\w.-]{0,30}?` + ASSIGN + '(' + value + ')' + String.raw`(?![A-Za-z0-9_\-+/])`, 'i');
}

function decodeBase64Url(seg) {
  try { return Buffer.from(seg.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'); } catch (e) { return ''; }
}

/** A JWT counts as a credential only when it has a parseable header, an alg other than none and a real signature. */
function validateJwt(secret) {
  const parts = secret.split('.');
  if (parts.length !== 3 || parts[2].length < 16) return false;
  let header, payload;
  try { header = JSON.parse(decodeBase64Url(parts[0])); payload = JSON.parse(decodeBase64Url(parts[1])); } catch (e) { return false; }
  if (!header || typeof header !== 'object' || typeof header.alg !== 'string' || header.alg.toLowerCase() === 'none') return false;
  if (payload && typeof payload === 'object' && payload.role === 'service_role') return { id: 'castle-supabase-service-role-jwt' };
  return true;
}

const DUMMY_PASSWORD = /^(?:pass(?:word|wd)?|pwd|pw|secret|test(?:ing)?|token|user(?:name)?|foo|bar|baz|qux|admin|root|guest|demo|sample|example|dummy|changeme|changeit|letmein|hunter2|x{3,}|\*{3,}|\.{3,}|p(?:@|a)ss(?:w(?:o|0)rd)?\d{0,4}|[a-z]{1,3}\d{0,3}|\$[A-Za-z_]\w*|\$\{[^}]+\}|%[A-Za-z_]\w*%)$/i;

function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

const PUBLIC_ENV_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|GATSBY_|NUXT_PUBLIC_|VUE_APP_)/i;
const STRONG_ENV_NAME = /SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD/i;
const NON_SECRET_ENV_SUFFIX = /(?:_ID|_URL|_URI|_HOST|_PORT|_PATH|_FILE|_NAME|_REGION|_USER|_USERNAME|_EMAIL|_ENDPOINT|_DOMAIN|_EXPIRES?(?:_IN)?|_TTL|_LENGTH|_TYPE|_MODE|_ALGORITHM|_ENABLED|_HEADER)$/i;

const RULES = [
  // ---------------------------------------------------------------- cloud / infra
  { id: 'castle-aws-secret-access-key', description: 'AWS secret access key assigned next to an AWS secret name.',
    regex: /aws[\w.-]{0,20}?(?:secret|private)[\w.-]{0,20}['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/i,
    keywords: ['aws'], entropy: 4.0, priority: 70 },
  { id: 'castle-gcp-service-account-key', description: 'Google Cloud / Firebase service-account JSON key (private_key_id).',
    regex: /"private_key_id"\s{0,3}:\s{0,3}"([a-f0-9]{40})"/, keywords: ['private_key_id'], priority: 70 },
  { id: 'castle-google-oauth-client-secret', description: 'Google OAuth client secret (GOCSPX-).',
    regex: /\b(GOCSPX-[A-Za-z0-9_-]{28})(?![A-Za-z0-9_-])/, keywords: ['gocspx-'], priority: 70 },
  { id: 'castle-google-oauth-access-token', description: 'Google OAuth access token (ya29.).',
    regex: /\b(ya29\.[0-9A-Za-z_-]{30,400})/, keywords: ['ya29.'], entropy: 3.5, priority: 70 },
  { id: 'castle-google-oauth-refresh-token', description: 'Google OAuth refresh token (1//0).',
    regex: /(?:^|[^\w/])(1\/\/0[A-Za-z0-9_-]{40,300})/, keywords: ['1//0'], entropy: 3.5, priority: 70 },
  { id: 'castle-firebase-fcm-server-key', description: 'Firebase Cloud Messaging legacy server key.',
    regex: /\b(AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{120,160})/, keywords: ['apa91b'], priority: 70 },
  { id: 'castle-azure-storage-account-key', description: 'Azure Storage connection string AccountKey.',
    regex: /AccountKey=([A-Za-z0-9+/]{86}==)/, keywords: ['accountkey='], priority: 70 },
  { id: 'castle-azure-sas-token', description: 'Azure Shared Access Signature (sig=) in a SAS URL or token.',
    regex: /[?&;]sig=([A-Za-z0-9%+/]{40,120}={0,2})/, keywords: ['sig='], priority: 60,
    validate: (s, ctx) => /[?&;]sv=\d{4}-\d{2}-\d{2}/.test(ctx.line) },
  { id: 'castle-docker-hub-pat', description: 'Docker Hub personal access token.',
    regex: /\b(dckr_pat_[A-Za-z0-9_-]{27,64})/, keywords: ['dckr_pat_'], priority: 70 },
  { id: 'castle-docker-config-auth', description: 'Docker config.json registry credential (base64 user:password).',
    regex: /"auth"\s{0,3}:\s{0,3}"([A-Za-z0-9+/]{12,512}={0,2})"/, keywords: ['"auth"'], priority: 65,
    validate: (s) => { const d = Buffer.from(s, 'base64').toString('utf8'); return /^[^:\s]{1,256}:[^\s]{3,}$/.test(d); } },
  { id: 'castle-docker-config-identitytoken', description: 'Docker config.json identity token.',
    regex: /"identitytoken"\s{0,3}:\s{0,3}"([^"\s]{16,2048})"/i, keywords: ['identitytoken'], priority: 65 },
  { id: 'castle-kubeconfig-client-key', description: 'Kubeconfig embedded client private key (client-key-data).',
    regex: /client-key-data:\s{0,3}['"]?([A-Za-z0-9+/=]{40,})/, keywords: ['client-key-data'], priority: 70 },
  { id: 'castle-vercel-token', description: 'Vercel access token assigned next to a Vercel name.',
    regex: kv('vercel', String.raw`[A-Za-z0-9]{24}`), keywords: ['vercel'], entropy: 3.5, priority: 60 },
  { id: 'castle-vercel-prefixed-token', description: 'Vercel prefixed token (vcp_/vci_/vca_/vcr_/vck_).',
    regex: /\b(vc[piark]_[A-Za-z0-9]{24,64})(?![A-Za-z0-9])/, keywords: ['vcp_', 'vci_', 'vca_', 'vcr_', 'vck_'], entropy: 3.5, priority: 65 },
  { id: 'castle-supabase-secret-key', description: 'Supabase secret API key (sb_secret_).',
    regex: /\b(sb_secret_[A-Za-z0-9_-]{20,128})/, keywords: ['sb_secret_'], priority: 75 },
  { id: 'castle-jwt-signed', description: 'Signed JSON Web Token (parseable header, alg other than none, real signature).',
    regex: /\b(eyJ[A-Za-z0-9_-]{10,2048}\.eyJ[A-Za-z0-9_-]{10,8192}\.[A-Za-z0-9_-]{16,1024})/, keywords: ['eyj'], priority: 55,
    validate: validateJwt },
  { id: 'castle-render-api-key', description: 'Render API key.',
    regex: /\b(rnd_[A-Za-z0-9]{32})(?![A-Za-z0-9])/, keywords: ['rnd_'], entropy: 3.5, priority: 65 },
  { id: 'castle-linode-token', description: 'Linode / Akamai personal access token.',
    regex: kv('linode', String.raw`[a-f0-9]{64}`), keywords: ['linode'], priority: 60 },
  { id: 'castle-circleci-pat', description: 'CircleCI personal API token.',
    regex: /\b(CCIPAT_[A-Za-z0-9]{20,40}_[a-f0-9]{40})/, keywords: ['ccipat_'], priority: 70 },

  // ---------------------------------------------------------------- payments (incl. LATAM)
  { id: 'castle-mercadopago-access-token', description: 'Mercado Pago access token (APP_USR- / TEST-).',
    regex: /\b((?:APP_USR|TEST)-\d{13,19}-\d{6}-[a-f0-9]{32}-\d{6,12})\b/, keywords: ['app_usr-', 'test-'], priority: 75 },
  { id: 'castle-mercadopago-client-secret', description: 'Mercado Pago client secret.',
    regex: /(?:mercado[_-]?pago|\bmp)[\w.-]{0,20}?secret['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([A-Za-z0-9]{32})(?![A-Za-z0-9])/i,
    keywords: ['mercado', 'mp_'], entropy: 3.5, priority: 65 },
  { id: 'castle-conekta-private-key', description: 'Conekta private API key (key_...).',
    regex: kv('conekta', String.raw`key_[A-Za-z0-9]{16,40}`), keywords: ['conekta'], priority: 70 },
  { id: 'castle-openpay-private-key', description: 'Openpay private key (sk_ + 32 hex).',
    regex: kv('openpay', String.raw`sk_[a-f0-9]{32}`), keywords: ['openpay'], priority: 70 },
  { id: 'castle-clip-api-credential', description: 'Clip (payclip) API key or secret.',
    regex: /(?:payclip|\bclip)[_-]?(?:api[_-]?)?(?:key|secret|token)['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([A-Za-z0-9-]{20,64})(?![A-Za-z0-9-])/i,
    keywords: ['clip'], entropy: 3.2, priority: 65 },
  { id: 'castle-stripe-webhook-secret', description: 'Stripe webhook signing secret (whsec_).',
    regex: /\b(whsec_[A-Za-z0-9+/=]{24,128})/, keywords: ['whsec_'], entropy: 3.0, priority: 70 },
  { id: 'castle-braintree-access-token', description: 'PayPal Braintree production access token.',
    regex: /\b(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})/, keywords: ['access_token$production$'], priority: 75 },
  { id: 'castle-paypal-client-secret', description: 'PayPal REST client secret.',
    regex: /paypal[\w.-]{0,25}?secret['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([A-Za-z0-9_-]{60,90})(?![A-Za-z0-9_-])/i,
    keywords: ['paypal'], entropy: 3.5, priority: 65 },
  { id: 'castle-woocommerce-api-key', description: 'WooCommerce REST consumer key / secret.',
    regex: /\b(c[ks]_[a-f0-9]{40})\b/, keywords: ['ck_', 'cs_'], entropy: 3.0, priority: 65 },

  // ---------------------------------------------------------------- messaging / webhooks
  { id: 'castle-twilio-auth-token', description: 'Twilio auth token assigned next to a Twilio name.',
    regex: /twilio[\w.-]{0,25}?(?:auth[_.-]?)?token['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([a-f0-9]{32})\b/i, keywords: ['twilio'], priority: 65 },
  { id: 'castle-discord-webhook', description: 'Discord webhook URL with token.',
    regex: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,22}\/([A-Za-z0-9_-]{60,72})/, keywords: ['discord'], priority: 70 },
  { id: 'castle-google-chat-webhook', description: 'Google Chat incoming webhook URL with token.',
    regex: /https:\/\/chat\.googleapis\.com\/v1\/spaces\/[A-Za-z0-9_-]{4,40}\/messages\?key=[A-Za-z0-9_-]{20,60}&token=([A-Za-z0-9_%=-]{20,120})/,
    keywords: ['chat.googleapis.com'], priority: 70 },
  { id: 'castle-zapier-webhook', description: 'Zapier catch hook URL.',
    regex: /https:\/\/hooks\.zapier\.com\/hooks\/catch\/\d{3,12}\/([A-Za-z0-9]{5,20})/, keywords: ['hooks.zapier.com'], priority: 60 },
  { id: 'castle-postmark-server-token', description: 'Postmark server API token.',
    regex: kv('postmark', String.raw`[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`), keywords: ['postmark'], priority: 60 },
  { id: 'castle-resend-api-key', description: 'Resend API key.',
    regex: /\b(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})(?![A-Za-z0-9])/, keywords: ['re_'], entropy: 3.5, priority: 65 },

  // ---------------------------------------------------------------- AI providers
  { id: 'castle-groq-api-key', description: 'Groq API key.', regex: /\b(gsk_[A-Za-z0-9]{52})(?![A-Za-z0-9])/, keywords: ['gsk_'], entropy: 3.5, priority: 70 },
  { id: 'castle-xai-api-key', description: 'xAI (Grok) API key.', regex: /\b(xai-[A-Za-z0-9]{70,90})(?![A-Za-z0-9])/, keywords: ['xai-'], entropy: 3.5, priority: 70 },
  { id: 'castle-replicate-api-token', description: 'Replicate API token.', regex: /\b(r8_[A-Za-z0-9]{37})(?![A-Za-z0-9])/, keywords: ['r8_'], entropy: 3.5, priority: 70 },
  { id: 'castle-openrouter-api-key', description: 'OpenRouter API key.', regex: /\b(sk-or-v1-[a-f0-9]{64})(?![a-f0-9])/, keywords: ['sk-or-v1-'], priority: 75 },
  { id: 'castle-deepseek-api-key', description: 'DeepSeek API key.', regex: kv('deepseek', String.raw`sk-[a-f0-9]{32}`), keywords: ['deepseek'], priority: 65 },
  { id: 'castle-mistral-api-key', description: 'Mistral AI API key.', regex: kv('mistral', String.raw`[A-Za-z0-9]{32}`), keywords: ['mistral'], entropy: 3.5, priority: 60 },
  { id: 'castle-elevenlabs-api-key', description: 'ElevenLabs API key.', regex: /\b(sk_[a-f0-9]{48})(?![a-f0-9])/, keywords: ['sk_'], entropy: 3.3, priority: 65 },
  { id: 'castle-pinecone-api-key', description: 'Pinecone API key.', regex: /\b(pcsk_[A-Za-z0-9_]{40,100})/, keywords: ['pcsk_'], entropy: 3.5, priority: 70 },
  { id: 'castle-langsmith-api-key', description: 'LangSmith API key.', regex: /\b(lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10})\b/, keywords: ['lsv2_'], priority: 70 },
  { id: 'castle-tavily-api-key', description: 'Tavily API key.', regex: /\b(tvly-(?:dev-|prod-)?[A-Za-z0-9]{32})(?![A-Za-z0-9])/, keywords: ['tvly-'], priority: 70 },
  { id: 'castle-figma-pat', description: 'Figma personal access token.', regex: /\b(figd_[A-Za-z0-9_-]{40,})/, keywords: ['figd_'], priority: 70 },
  { id: 'castle-github-legacy-token', description: 'Legacy 40-hex GitHub token assigned next to a GitHub token name.',
    regex: /github[\w.-]{0,25}?(?:token|secret|pat|key)['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([a-f0-9]{40})\b/i, keywords: ['github'], entropy: 3.0, priority: 60 },
  { id: 'castle-auth0-client-secret', description: 'Auth0 client secret.',
    regex: /auth0[\w.-]{0,25}?secret['"]?\s{0,3}(?:=|:|=>)\s{0,3}['"]?([A-Za-z0-9_-]{48,80})(?![A-Za-z0-9_-])/i, keywords: ['auth0'], entropy: 3.5, priority: 65 },

  // ---------------------------------------------------------------- package managers / CLIs
  { id: 'castle-npmrc-auth', description: 'npm / Yarn registry credential (_authToken, _auth, _password, npmAuthToken).',
    regex: /(?:^|[\s;])(?:\/\/[^\s=]{1,256}:)?(?:_authToken|_auth|_password|npmAuthToken)\s{0,3}[=:]\s{0,3}['"]?([^\s'"#;]{8,512})/, keywords: ['_authtoken', '_auth', '_password', 'npmauthtoken'],
    priority: 70, validate: (s) => !/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(s) },
  { id: 'castle-curl-auth-header', description: 'curl command line with an Authorization header credential.',
    regex: /\bcurl\b[^\n]{0,2000}?(?:-H|--header)[ =]{0,5}['"]Authorization:[ \t]{0,5}(?:Bearer|Basic|Token)[ \t]{1,5}([A-Za-z0-9._~+/=-]{8,1024})/i, keywords: ['curl'], entropy: 2.5, priority: 60 },
  { id: 'castle-curl-auth-user', description: 'curl command line with -u user:password.',
    regex: /\bcurl\b[^\n]{0,2000}?\s(?:-u|--user)[ =]{1,5}['"]?([^\s'":$]{2,64}:[^\s'"$]{3,128})/, keywords: ['curl'], priority: 60,
    validate: (s) => { const pw = s.slice(s.indexOf(':') + 1).replace(/[.,;)]+$/, ''); return pw.length >= 4 && !DUMMY_PASSWORD.test(pw); } },
  { id: 'castle-sshpass-password', description: 'Password passed to sshpass -p.',
    regex: /\bsshpass\s{1,5}-p\s{0,5}['"]?([^\s'"$]{4,128})/, keywords: ['sshpass'], priority: 60 },
  { id: 'castle-mysql-cli-password', description: 'Password attached to a mysql / mysqldump -p option.',
    regex: /\bmysql(?:dump|admin)?\b[^\n]{0,200}?\s-p['"]?([^\s'"$-][^\s'"$]{3,128})/, keywords: ['mysql'], priority: 55 },

  // ---------------------------------------------------------------- generic shapes
  { id: 'castle-basic-auth-url', description: 'Credentials embedded in a URL (scheme://user:password@host), incl. database connection strings.',
    regex: /:\/\/([^\s:@/'"\x60<>{}()[\]\\]{1,128}):([^\s:@/'"\x60<>{}()[\]\\]{2,256})@([A-Za-z0-9._-]{1,253})/, keywords: ['://'], secret_group: 2, priority: 45,
    validate: (s, ctx) => {
      const user = ctx.groups[1] || '', host = (ctx.groups[3] || '').toLowerCase();
      if (s.length < 4 || s === user) return false;
      if (DUMMY_PASSWORD.test(s) || DUMMY_PASSWORD.test(decodeURIComponentSafe(s))) return false;
      if (/(?:^|\.)(?:example\.(?:com|org|net)|example|invalid|test)$/.test(host)) return false; // RFC 2606 documentation hosts
      return true;
    } },
  { id: 'castle-connection-string-password', description: 'Password in an ADO.NET / JDBC style connection string.',
    regex: /(?:^|[;"'\s])(?:password|pwd)\s{0,3}=\s{0,3}([^;'"\s]{4,128})\s{0,3};/i, keywords: ['password=', 'pwd=', 'password =', 'pwd ='], priority: 45,
    validate: (s, ctx) => /(?:server|data source|host|user id|uid|database|initial catalog)\s*=/i.test(ctx.line) },
  { id: 'castle-authorization-header', description: 'Hardcoded Authorization header credential (Bearer / Basic / Token).',
    regex: /['"]?authorization['"]?\s{0,3}[:=,]\s{0,3}['"\x60](?:Bearer|Basic|Token)\s{1,3}([A-Za-z0-9._~+/-]{16,2048}=*)['"\x60]/i, keywords: ['authorization'], entropy: 3.0, priority: 50 },
  { id: 'castle-php-define-secret', description: 'PHP define() of a password, key or salt (wp-config.php style).',
    regex: /define\(\s{0,3}['"]((?:DB_PASSWORD|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT|[A-Z0-9_]{0,40}(?:SECRET|PASSWORD|TOKEN|API_KEY)[A-Z0-9_]{0,40}))['"]\s{0,3},\s{0,3}['"]([^'"]{6,256})['"]/,
    keywords: ['define'], secret_group: 2, priority: 50 },
  { id: 'castle-hardcoded-password', description: 'Hardcoded password literal (password / passwd / pwd / contraseña / clave).',
    regex: /(?:\b|_)(?:password|passwd|pwd|contrase(?:ñ|n)a|clave)['"]?\s{0,3}(?:=|:|=>|:=)\s{0,3}(['"\x60])([^'"\x60\s]{8,64})\1/i,
    keywords: ['password', 'passwd', 'pwd', 'contrase', 'clave'], secret_group: 2, entropy: 3.0, priority: 15,
    validate: (s) => [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(s)).length >= 2 },
  { id: 'castle-env-secret-assignment', description: 'Secret-named assignment in a dotenv file (SECRET / TOKEN / KEY / PASSWORD ...).',
    regex: /^[ \t]{0,20}(?:export[ \t]{1,5})?([A-Za-z0-9_.]{0,80}(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|PWD|PASS|CREDENTIAL|PRIVATE|AUTH|DSN|SALT|SIGNING)[A-Za-z0-9_.]{0,80})[ \t]{0,5}=[ \t]{0,5}['"]?([^\s'"#]{6,4096})/im,
    keywords: ['secret', 'token', 'key', 'password', 'passwd', 'pwd', 'pass', 'credential', 'private', 'auth', 'dsn', 'salt', 'signing'],
    secret_group: 2, priority: 30, path: /(?:^|\/)(?:\.env(?:\.[\w.-]+)?|[\w.-]+\.env|\.envrc|\.flaskenv)$/i,
    validate: (s, ctx) => {
      const name = ctx.groups[1] || '';
      if (PUBLIC_ENV_PREFIX.test(name) && !STRONG_ENV_NAME.test(name)) return false;
      if (NON_SECRET_ENV_SUFFIX.test(name) || /PUBLISHABLE|PUBLIC_KEY|_KEY_ID$/i.test(name)) return false;
      if (/^(?:true|false|null|none|yes|no|on|off|\d{1,6})$/i.test(s)) return false;
      return true;
    } },

  // ---------------------------------------------------------------- keys and key files
  { id: 'castle-private-key-header', description: 'Private key block header (truncated or unterminated keys included).',
    regex: /-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,200}/, keywords: ['-----begin'], priority: 40 },
  { id: 'castle-putty-private-key', description: 'PuTTY private key file content.',
    regex: /PuTTY-User-Key-File-\d: [^\n]{1,80}\n[\s\S]{0,300}/, keywords: ['putty-user-key-file'], priority: 70 }
];

/**
 * Credential files by name. A match is a finding by itself, even when the content is not
 * recognisable, because these files exist to hold credentials. `content_check` can clear
 * files whose content proves they are harmless (a PEM with only certificates, a Keynote .key).
 */
const PEM_PUBLIC_ONLY = /^(?:\s*-----BEGIN (?:CERTIFICATE|TRUSTED CERTIFICATE|X509 CRL|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST|DH PARAMETERS|EC PARAMETERS)-----[\s\S]*?-----END [A-Z0-9 ]+-----\s*)+$/;

const CREDENTIAL_FILES = [
  { id: 'castle-credential-file-dotenv', description: 'Committed dotenv file (.env / .env.<stage>).',
    path: /(?:^|\/)\.env(?:\.(?!(?:example|sample|template|dist|defaults|schema|test\.example)$)[\w.-]+)?$/i },
  { id: 'castle-credential-file-git-credentials', description: 'Git credential store (.git-credentials).', path: /(?:^|\/)\.git-credentials$/ },
  { id: 'castle-credential-file-netrc', description: 'netrc / pgpass credential file.', path: /(?:^|\/)(?:[._]netrc|\.pgpass|\.my\.cnf|\.s3cfg|\.htpasswd)$/i },
  { id: 'castle-credential-file-ssh-key', description: 'SSH private key file (id_rsa, id_ed25519 ...).', path: /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:_[\w-]+)?$/ },
  { id: 'castle-credential-file-pem', description: 'PEM file that is not certificates / public keys only.', path: /\.pem$/i,
    content_check: (text) => !PEM_PUBLIC_ONLY.test(text) },
  { id: 'castle-credential-file-key', description: 'Private key file (*.key, e.g. TLS key, Rails master.key, SAT e.firma/CSD).', path: /\.key$/i,
    content_check: (text, buf) => !(buf && buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) },
  { id: 'castle-credential-file-keystore', description: 'Key store (PKCS#12 / PFX / JKS / keystore / p8 / ppk / kdbx).',
    path: /\.(?:p12|pfx|jks|keystore|bks|p8|ppk|kdbx|ovpn)$/i },
  { id: 'castle-credential-file-kubeconfig', description: 'Kubernetes kubeconfig.', path: /(?:^|\/)(?:kubeconfig|[\w.-]+\.kubeconfig|\.kube\/config)$/i },
  { id: 'castle-credential-file-terraform', description: 'Terraform variables or state (often holds secrets).',
    path: /(?:^|\/)(?:terraform\.tfvars(?:\.json)?|[\w.-]+\.auto\.tfvars(?:\.json)?|[\w.-]*\.tfstate(?:\.backup)?)$/i },
  { id: 'castle-credential-file-docker-config', description: 'Docker client config with registry auths.', path: /(?:^|\/)\.docker\/config\.json$/i },
  { id: 'castle-credential-file-cloud', description: 'Cloud credential file (.aws/credentials, service-account / client_secret JSON).',
    path: /(?:^|\/)(?:\.aws\/credentials|client_secret[\w.-]*\.json|serviceAccountKey\.json|[\w.-]*firebase-adminsdk[\w.-]*\.json|[\w.-]*service[-_]account[\w.-]*\.json|gcloud[\w.-]*credentials[\w.-]*\.json)$/i }
];

module.exports = { RULES, CREDENTIAL_FILES, validateJwt };

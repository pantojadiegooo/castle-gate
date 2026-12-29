/**
 * Castle Gate Monitor — providers where a DNS name that still points (CNAME) at a de-provisioned
 * resource can be claimed by a third party ("dangling CNAME" / subdomain takeover).
 *
 * Written for Castle Gate from public provider documentation and community research. The
 * EdOverflow "can-i-take-over-xyz" project (CC BY 4.0, https://github.com/EdOverflow/can-i-take-over-xyz)
 * was used as a cross-reference for which services are takeover-prone; no text or data file was
 * copied from it. Provider behaviour changes over time: every match is reported as a lead with
 * its evidence (CNAME target, NXDOMAIN, body marker), never as proof of a takeover.
 *
 * Fields: cname (regex over the CNAME target), body (marker strings seen when the resource is
 * unclaimed), nxdomain (true when an NXDOMAIN target is itself the takeover signal).
 */

'use strict';

const PROVIDERS = Object.freeze([
  { provider: 'GitHub Pages', cname: /\.github\.io\.?$/i, body: ["There isn't a GitHub Pages site here"], nxdomain: false },
  { provider: 'Heroku', cname: /\.(herokuapp|herokudns|herokussl)\.com\.?$/i, body: ['No such app', "herokucdn.com/error-pages/no-such-app.html"], nxdomain: true },
  { provider: 'AWS S3 website/bucket', cname: /\.s3[.-]([a-z0-9-]+\.)?amazonaws\.com\.?$|\.s3-website[.-][a-z0-9-]+\.amazonaws\.com\.?$/i, body: ['NoSuchBucket', 'The specified bucket does not exist'], nxdomain: false },
  { provider: 'AWS Elastic Beanstalk', cname: /\.elasticbeanstalk\.com\.?$/i, body: [], nxdomain: true },
  { provider: 'AWS CloudFront', cname: /\.cloudfront\.net\.?$/i, body: ['Bad request. We can\'t connect to the server for this app or website at this time', 'The request could not be satisfied'], nxdomain: false },
  { provider: 'Microsoft Azure App Service', cname: /\.azurewebsites\.net\.?$/i, body: [], nxdomain: true },
  { provider: 'Microsoft Azure Cloud Service / VM', cname: /\.(cloudapp\.net|cloudapp\.azure\.com)\.?$/i, body: [], nxdomain: true },
  { provider: 'Microsoft Azure Traffic Manager', cname: /\.trafficmanager\.net\.?$/i, body: [], nxdomain: true },
  { provider: 'Microsoft Azure Storage / CDN / Front Door', cname: /\.(blob\.core\.windows\.net|azureedge\.net|azurefd\.net|azure-api\.net|azurecontainer\.io|azurestaticapps\.net)\.?$/i, body: ['The specified resource does not exist', 'Our services aren\'t available right now'], nxdomain: true },
  { provider: 'Google Cloud Storage', cname: /^c\.storage\.googleapis\.com\.?$|\.storage\.googleapis\.com\.?$/i, body: ['NoSuchBucket', 'The specified bucket does not exist'], nxdomain: false },
  { provider: 'Firebase Hosting', cname: /\.(firebaseapp\.com|web\.app)\.?$/i, body: ['Site Not Found'], nxdomain: false },
  { provider: 'Netlify', cname: /\.(netlify\.app|netlify\.com)\.?$/i, body: ['Not Found - Request ID'], nxdomain: false },
  { provider: 'Vercel', cname: /(\.vercel\.app|vercel-dns\.com|\.now\.sh)\.?$/i, body: ['The deployment could not be found on Vercel', 'DEPLOYMENT_NOT_FOUND'], nxdomain: false },
  { provider: 'Surge.sh', cname: /\.surge\.sh\.?$/i, body: ['project not found'], nxdomain: false },
  { provider: 'Shopify', cname: /(^|\.)myshopify\.com\.?$/i, body: ['Sorry, this shop is currently unavailable', 'Only one step left!'], nxdomain: false },
  { provider: 'Pantheon', cname: /\.pantheonsite\.io\.?$/i, body: ['The gods are wise, but do not know of the site which you seek'], nxdomain: false },
  { provider: 'Fastly', cname: /\.fastly\.net\.?$/i, body: ['Fastly error: unknown domain'], nxdomain: false },
  { provider: 'Tumblr', cname: /^domains\.tumblr\.com\.?$/i, body: ["Whatever you were looking for doesn't currently exist at this address"], nxdomain: false },
  { provider: 'Bitbucket Cloud', cname: /\.bitbucket\.io\.?$/i, body: ['Repository not found'], nxdomain: false },
  { provider: 'Ghost(Pro)', cname: /\.ghost\.io\.?$/i, body: ['Site unavailable', 'Failed to resolve DNS path for this host'], nxdomain: false },
  { provider: 'Help Scout Docs', cname: /\.helpscoutdocs\.com\.?$/i, body: ['No settings were found for this company'], nxdomain: false },
  { provider: 'Zendesk Help Center', cname: /\.zendesk\.com\.?$/i, body: ['Help Center Closed'], nxdomain: false },
  { provider: 'ReadMe', cname: /\.readme\.io\.?$/i, body: ['Project doesnt exist... yet!'], nxdomain: false },
  { provider: 'Webflow', cname: /proxy(-ssl)?\.webflow\.com\.?$/i, body: ["The page you are looking for doesn't exist or has been moved"], nxdomain: false },
  { provider: 'Canny', cname: /\.canny\.io\.?$/i, body: ['Company Not Found', 'There is no such company'], nxdomain: false },
  { provider: 'Render', cname: /\.onrender\.com\.?$/i, body: [], nxdomain: true },
  { provider: 'Fly.io', cname: /\.fly\.dev\.?$/i, body: [], nxdomain: true },
  { provider: 'Strikingly', cname: /\.s\.strikinglydns\.com\.?$/i, body: ['page not found'], nxdomain: false },
  { provider: 'UserVoice', cname: /\.uservoice\.com\.?$/i, body: ['This UserVoice subdomain is currently available'], nxdomain: false },
  { provider: 'Agile CRM', cname: /\.agilecrm\.com\.?$/i, body: ['Sorry, this page is no longer available'], nxdomain: false }
]);

function providerFor(cnameTarget) {
  if (typeof cnameTarget !== 'string') return null;
  return PROVIDERS.find(p => p.cname.test(cnameTarget)) || null;
}

function bodyMarker(provider, body) {
  if (!provider || !body) return null;
  return provider.body.find(m => body.includes(m)) || null;
}

module.exports = { PROVIDERS, providerFor, bodyMarker };

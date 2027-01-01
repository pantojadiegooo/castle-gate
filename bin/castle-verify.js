#!/usr/bin/env node

/**
 * Castle Gate — Independent Cryptographic Verifier CLI (`castle-verify`)
 * 
 * Standalone, offline CLI tool for third-party cryptographic verification
 * of Castle Gate evidence, release certificates, and DSSE attestations.
 * 
 * Exit Codes:
 *   0 = VALID (Cryptographically verified & authentic)
 *   1 = INVALID (Tampered, forged, expired, or mismatch)
 *   3 = CLI_ERROR (Missing arguments, unreadable file)
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { verifyAssuranceArtifact, normalizeArtifactType, ARTIFACT_TYPES } = require('../castle-gate/verifier/castle-verify');

function printUsage() {
  console.log(`
Castle Gate Independent Verifier (castle-verify v2.0.0)
Cryptographic Offline Software Assurance Verification Tool | Grupo Castillo

USAGE:
  castle-verify --cert <file> --key <public.pem> [options]
  castle-verify <file> --key <public.pem> [options]

A certificate is VALID only if it is Ed25519-signed over its RFC 8785 canonical payload,
the signature verifies against a key YOU supply (--key or --trust-anchor; keys embedded in
the certificate are never trusted), authorization_status is AUTHORIZED_FOR_RELEASE, it is not
expired, and every requested binding (--commit, --policy-hash) is present and matches.
Unsigned / digest-only artifacts are always INVALID.

OPTIONS:
  --artifact, --cert, -a <file> Path to release-certificate.json (or evidence/snapshot/DSSE with --type).
  --type <kind>                 release-certificate (default) | evidence | runtime-snapshot | attestation.
                                Only release-certificate can ever mean "authorized for release".
  --key, -k <file>              Operator-supplied Ed25519 public key (.pem) that must verify the signature.
  --trust-anchor, --anchor <f>  Independent trust-anchors.json store (also used as key source if no --key).
  --require-trust-anchor        Fail closed unless the verifying key is anchored in the trust store.
  --revocations, --rev-manifest <f> Signed key revocation manifest JSON (implies a strict revocation check).
  --revocation-key <file>       Revocation authority Ed25519 public key that must have signed the manifest.
  --require-revocation-check    Fail closed unless a signed revocation manifest proves the key is not revoked.
  --commit <sha>                Expected Git commit SHA; the certificate must contain exactly this commit.
  --policy-hash <hash>          Expected canonical policy SHA-256; the certificate must record exactly this hash.
  --max-validity-days <n>       Validity for legacy certificates without expires_at (default 30).
  --html, --report <file>       compliance-report.html to verify against the signed digest.
  --sarif <file>                sarif.json to verify against the signed digest.
  --sbom <file>                 sbom.json to verify against the signed digest.
  --subject, -s <file>          Physical artifact that must match a signed in-toto subject digest.
  --transparency <file>         Transparency log receipt to verify.
  --json                        Output verification verdict and diagnostics in JSON format.
  --help, -h                    Displays this help screen.

EXIT CODES:
  0 = VALID
  1 = INVALID
  3 = CLI_ERROR
`);
}

function parseArgs(argv) {
  const parsed = {
    artifactPath: null,
    publicKeyPath: null,
    trustAnchorPath: null,
    requireTrustAnchor: false,
    revocationManifestPath: null,
    requireRevocationCheck: false,
    expectedCommit: null,
    expectedPolicyHash: null,
    reportHtmlPath: null,
    sarifPath: null,
    sbomPath: null,
    subjectPath: null,
    transparencyReceiptPath: null,
    revocationAuthorityKeyPath: null,
    artifactType: null,
    maxValidityDays: null,
    jsonOutput: false,
    help: false,
    cliError: null
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      parsed.help = true;
    } else if (arg === '--json') {
      parsed.jsonOutput = true;
    } else if (arg === '--require-trust-anchor') {
      parsed.requireTrustAnchor = true;
    } else if (arg === '--require-revocation-check') {
      parsed.requireRevocationCheck = true;
    } else if (arg === '--artifact' || arg === '-a' || arg === '--cert' || arg === '--evidence') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.artifactPath = argv[++i];
      }
    } else if (arg === '--key' || arg === '-k') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.publicKeyPath = argv[++i];
      }
    } else if (arg === '--trust-anchor' || arg === '--anchor') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.trustAnchorPath = argv[++i];
      }
    } else if (arg === '--revocations' || arg === '--revocation-manifest' || arg === '--rev-manifest') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.revocationManifestPath = argv[++i];
      }
    } else if (arg === '--commit') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.expectedCommit = argv[++i];
      }
    } else if (arg === '--policy-hash' || arg === '--policy') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.expectedPolicyHash = argv[++i];
      }
    } else if (arg === '--html' || arg === '--report') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.reportHtmlPath = argv[++i];
      }
    } else if (arg === '--sarif') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.sarifPath = argv[++i];
      }
    } else if (arg === '--sbom') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.sbomPath = argv[++i];
      }
    } else if (arg === '--subject' || arg === '-s') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.subjectPath = argv[++i];
      }
    } else if (arg === '--transparency' || arg === '--transparency-receipt' || arg === '--rekor-receipt') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.transparencyReceiptPath = argv[++i];
      }
    } else if (arg === '--revocation-key' || arg === '--revocation-authority-key') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        parsed.revocationAuthorityKeyPath = argv[++i];
      }
    } else if (arg === '--type' || arg === '--artifact-type') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        const value = argv[++i];
        if (!normalizeArtifactType(value)) {
          parsed.cliError = `Invalid value for ${arg}: "${value}" (expected ${Object.values(ARTIFACT_TYPES).join(', ')})`;
        } else {
          parsed.artifactType = normalizeArtifactType(value);
        }
      }
    } else if (arg === '--max-validity-days') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        parsed.cliError = `Missing required value for ${arg}`;
      } else {
        const value = argv[++i];
        const n = Number(value);
        if (!/^\d+$/.test(value) || !Number.isInteger(n) || n < 1 || n > 365) {
          parsed.cliError = `Invalid value for ${arg}: "${value}" (expected an integer between 1 and 365)`;
        } else {
          parsed.maxValidityDays = n;
        }
      }
    } else if (!arg.startsWith('-') && !parsed.artifactPath) {
      parsed.artifactPath = arg;
    } else if (arg.startsWith('-')) {
      parsed.cliError = `Unknown option: ${arg}`;
    } else {
      parsed.cliError = `Unexpected extra argument: ${arg}`;
    }
  }

  return parsed;
}

function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.help || (!args.artifactPath && process.argv.length <= 2)) {
    printUsage();
    process.exit(args.help ? 0 : 3);
  }

  if (args.cliError) {
    console.error(`[CLI ERROR] ${args.cliError}`);
    process.exit(3);
  }

  if (!args.artifactPath) {
    console.error('[CLI ERROR] Missing required argument: --artifact <file>');
    process.exit(3);
  }

  const result = verifyAssuranceArtifact({
    artifactPath: args.artifactPath,
    publicKeyPath: args.publicKeyPath,
    trustAnchorPath: args.trustAnchorPath,
    requireTrustAnchor: args.requireTrustAnchor,
    revocationManifestPath: args.revocationManifestPath,
    requireRevocationCheck: args.requireRevocationCheck,
    expectedCommit: args.expectedCommit,
    expectedPolicyHash: args.expectedPolicyHash,
    reportHtmlPath: args.reportHtmlPath,
    sarifPath: args.sarifPath,
    sbomPath: args.sbomPath,
    subjectPath: args.subjectPath,
    transparencyReceiptPath: args.transparencyReceiptPath,
    revocationAuthorityKeyPath: args.revocationAuthorityKeyPath,
    artifactType: args.artifactType || ARTIFACT_TYPES.RELEASE_CERTIFICATE,
    maxCertificateValidityDays: args.maxValidityDays || undefined
  });

  if (args.jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log('================================================================');
    console.log('Castle Gate — Independent Cryptographic Assurance Verification');
    console.log('================================================================');
    console.log(`Target Artifact:        ${args.artifactPath}`);
    console.log(`Artifact Type:          ${(result.metadata && result.metadata.artifact_type) || args.artifactType || ARTIFACT_TYPES.RELEASE_CERTIFICATE}`);
    if (args.publicKeyPath) console.log(`Public Key:             ${args.publicKeyPath}`);
    if (args.revocationAuthorityKeyPath) console.log(`Revocation Authority:   ${args.revocationAuthorityKeyPath}`);
    if (args.trustAnchorPath) console.log(`Trust Anchor Store:     ${args.trustAnchorPath}`);
    if (args.revocationManifestPath) console.log(`Revocation Manifest:    ${args.revocationManifestPath}`);
    if (args.requireTrustAnchor) console.log(`Trust Anchor Enforced:  YES`);
    if (args.requireRevocationCheck) console.log(`Revocation Enforced:    YES`);
    if (result.metadata) {
      console.log(`Evaluation ID:          ${result.metadata.evaluation_id || 'N/A'}`);
      console.log(`Target System:          ${result.metadata.target_project} (${result.metadata.environment})`);
      console.log(`Commit SHA:             ${result.metadata.commit_sha || 'N/A'}`);
      console.log(`Gate Level:             ${result.metadata.gate_level || 'N/A'}`);
      console.log(`Gate Decision:          ${result.metadata.gate_decision || 'N/A'}`);
      console.log(`CQS Score:              ${result.metadata.cqs_score !== null && result.metadata.cqs_score !== undefined ? result.metadata.cqs_score : 'N/A'}`);
      if (result.metadata.expires_at) console.log(`Expires At:             ${result.metadata.expires_at}`);
      if (result.metadata.trust_chain && result.metadata.trust_chain.signing_key_id) {
        console.log(`Verified Signing Key:   ${result.metadata.trust_chain.signing_key_id}`);
      }
    }
    console.log('----------------------------------------------------------------');
    console.log('DIAGNOSTIC LOG:');
    result.details.forEach((d, idx) => console.log(`  [${idx + 1}] ${d}`));
    console.log('----------------------------------------------------------------');
    if (result.status === 'VALID' && result.metadata && result.metadata.release_authorized) {
      console.log(`VERDICT: [VALID] (Signed release authorization verified against operator key)`);
    } else if (result.status === 'VALID') {
      console.log(`VERDICT: [VALID] (Authentic ${result.metadata ? result.metadata.artifact_type : 'artifact'} — NOT a release authorization)`);
    } else {
      console.log(`VERDICT: [INVALID] (Verification failed)`);
    }
    console.log('================================================================\n');
  }

  process.exit(result.status === 'VALID' ? 0 : 1);
}

if (require.main === module) {
  main();
}

module.exports = {
  parseArgs,
  main
};


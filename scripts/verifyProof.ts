/**
 * Offline, independent verifier for SentinelDAG portable proof files.
 * Usage: npm run verify-proof -- sentineldag-proof-<runId>.json
 * Exit code 0 = VALID, 1 = INVALID, 2 = usage / read error.
 */
import fs from 'node:fs';
import { verifyPortableProof } from '../src/core/proofVerifier';

async function main(): Promise<number> {
  const file = process.argv[2];
  if (!file) {
    console.error('Usage: npm run verify-proof -- <sentineldag-proof-file.json>');
    return 2;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    console.error(`Could not read proof file "${file}": ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const report = await verifyPortableProof(parsed);
  console.log(`SentinelDAG independent proof verification — ${file}`);
  for (const c of report.checks) {
    console.log(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.label}: ${c.detail}`);
  }
  console.log(`Verdict: ${report.valid ? 'VALID' : 'INVALID'} (${report.durationMs} ms measured)`);
  return report.valid ? 0 : 1;
}

main().then((code) => process.exit(code));

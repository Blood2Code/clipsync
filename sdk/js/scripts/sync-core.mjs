// The crypto modules are the ones the web page ships (web/src): one source of truth, so the SDK can never drift from
// the page, the agent or the phones. CI fails if the copies differ (see .github/workflows/sdk.yml).
import { copyFileSync, mkdirSync } from 'node:fs';
const from = new URL('../../../web/src/', import.meta.url);
const to = new URL('../src/core/', import.meta.url);
mkdirSync(to, { recursive: true });
for (const f of ['crypto.ts', 'account.ts', 'blob.ts', 'pairing.ts']) copyFileSync(new URL(f, from), new URL(f, to));
console.log('core synced from web/src');

import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

import {
    installFailureBoundary,
    requireHead,
    requireRoot,
} from './protocol.mjs';

installFailureBoundary('wblock-webkit');

const root = requireRoot('ADBLOCK_AST_WBLOCK_ROOT');
requireHead(root, 'f00169f643a6b550c411697a0708e7f1cb0370b8');

const { compileRuleList, simulate } = await import(
    pathToFileURL(resolve(
        root,
        'Packages/wblock-engine/harness/sim/webkit.ts'
    )).href
);
const chunks = [];
for await ( const chunk of process.stdin ) {
    chunks.push(chunk);
}
const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
if ( request.rules.length === 0 ) {
    process.stdout.write(
        `${JSON.stringify({ matches: request.requests.map(() => false) })}\n`
    );
    process.exit(0);
}
const compiled = compileRuleList(request.rules);
const matches = request.requests.map(value => (
    simulate(compiled, value).blocked
));
process.stdout.write(`${JSON.stringify({ matches })}\n`);

import { createRequire } from 'node:module';
import { resolve } from 'node:path';

import {
    accepted,
    installFailureBoundary,
    rejected,
    requireHead,
    requireRoot,
    runAdapter,
} from './protocol.mjs';

installFailureBoundary('abp2dnr');

const EXPECTED_NODE = 'v24.24.0';
if ( process.version !== EXPECTED_NODE ) {
    throw new Error('Node.js runtime version does not match its pin');
}
const root = requireRoot('ADBLOCK_AST_ABP2DNR_ROOT');
requireHead(root, 'fc7f9306c505f9147e355d3d997642e74967c8c1');

const packageRequire = createRequire(resolve(root, 'package.json'));
const { isRegexSupported } = packageRequire(
    resolve(root, 'build/Release/isRegexSupported.node')
);

await runAdapter('abp2dnr', async request => {
    if ( request.stage !== 'compile' ) {
        throw new Error('abp2dnr exposes RE2 compilation only');
    }
    const result = isRegexSupported({
        regex: request.input,
        isCaseSensitive: request.options.is_case_sensitive ?? true,
        requireCapturing: request.options.require_capturing ?? false,
    });
    if ( result.isSupported ) {
        return accepted();
    }
    if ( result.reason === 'memoryLimitExceeded' ) {
        return rejected('memory-limit');
    }
    return rejected('syntax-error');
});

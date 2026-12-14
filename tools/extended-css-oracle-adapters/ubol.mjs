#!/usr/bin/env node

import { runUboOracle } from './ubo_shared.mjs';

await runUboOracle({
    rootEnvironment: 'ADBLOCK_AST_EXTCSS_UBOL_ROOT',
    parserPath: 'uBlock/src/js/static-filtering-parser.js',
    runtimePath: 'chromium/js/scripting/css-procedural-api.js',
    nativeCssHas: true,
});

#!/usr/bin/env node

import { runUboOracle } from './ubo_shared.mjs';

await runUboOracle({
    rootEnvironment: 'ADBLOCK_AST_EXTCSS_UBO_ROOT',
    parserPath: 'src/js/static-filtering-parser.js',
    runtimePath: 'src/js/contentscript-extra.js',
    nativeCssHas: false,
});

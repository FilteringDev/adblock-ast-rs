#!/usr/bin/env node

import { runUboOracle } from './ubo_shared.mjs';

const EXPECTED_COMMIT = '092e026a64b2e35afddd4c44bb02c65800e242b7';
const EXPECTED_NODE = 'v26.14.0';
await runUboOracle({
    rootEnvironment: 'ADBLOCK_AST_EXTCSS_UBO_ROOT',
    parserPath: 'src/js/static-filtering-parser.js',
    runtimePath: 'src/js/contentscript-extra.js',
    nativeCssHas: false,
    expectedCommit: EXPECTED_COMMIT,
    expectedNode: EXPECTED_NODE,
});

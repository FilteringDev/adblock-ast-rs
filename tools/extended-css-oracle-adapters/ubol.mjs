#!/usr/bin/env node

import { runUboOracle } from './ubo_shared.mjs';

const EXPECTED_COMMIT = '9b20b6a99057b446036fdeecdf060464dfbaef95';
const EXPECTED_UBLOCK_COMMIT = '092e026a64b2e35afddd4c44bb02c65800e242b7';
const EXPECTED_NODE = 'v26.14.0';
await runUboOracle({
    rootEnvironment: 'ADBLOCK_AST_EXTCSS_UBOL_ROOT',
    parserPath: 'uBlock/src/js/static-filtering-parser.js',
    runtimePath: 'chromium/js/scripting/css-procedural-api.js',
    nativeCssHas: true,
    expectedCommit: EXPECTED_COMMIT,
    expectedNode: EXPECTED_NODE,
    expectedParserCommit: EXPECTED_UBLOCK_COMMIT,
});

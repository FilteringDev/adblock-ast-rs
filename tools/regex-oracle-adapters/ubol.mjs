import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

import {
    accepted,
    installFailureBoundary,
    rejected,
    requireHead,
    requireRoot,
    runAdapter,
} from './protocol.mjs';

installFailureBoundary('ubol');

const EXPECTED_NODE = 'v26.14.0';
if ( process.version !== EXPECTED_NODE ) {
    throw new Error('Node.js runtime version does not match its pin');
}
const root = requireRoot('ADBLOCK_AST_UBOL_ROOT');
requireHead(root, '9b20b6a99057b446036fdeecdf060464dfbaef95');
requireHead(
    resolve(root, 'uBlock'),
    '092e026a64b2e35afddd4c44bb02c65800e242b7'
);

const load = path => import(pathToFileURL(resolve(root, path)).href);
const sfp = await load('chromium/js/static-filtering-parser.js');
const converter = await load('chromium/js/ubo-parser.js');
const stockDnr = await load('uBlock/src/js/static-dnr-filtering.js');

const parser = new sfp.AstFilterParser({ trustedSource: true });

function parserError(request) {
    parser.parse(request.input);
    if ( parser.isNetworkFilter() === false ) {
        return rejected('not-network-filter');
    }
    if ( parser.hasError() ) {
        return rejected('syntax-error');
    }
    if ( request.context === 'network-pattern' && parser.isRegexPattern() === false ) {
        return rejected('not-regex-pattern');
    }
}

function customCompile(request) {
    const failure = parserError(request);
    if ( failure ) {
        return failure;
    }
    const rules = [];
    converter.parseNetworkFilter(parser, {}, rules);
    const minimized = converter.validateRules(
        converter.minimizeRules(converter.minimizeRuleset(rules))
    );
    const hasRegexRule = minimized.some(rule => (
        typeof rule.condition?.regexFilter === 'string'
    ));
    if ( hasRegexRule === false ) {
        return rejected('not-represented');
    }
    if ( minimized.length === 0 ) {
        return rejected('not-represented');
    }
    return accepted();
}

async function stockTranslate(request) {
    const failure = parserError(request);
    if ( failure ) {
        return failure;
    }
    const result = await stockDnr.dnrRulesetFromRawLists(
        [{
            name: 'regex-oracle',
            text: request.input,
            trustedSource: true,
        }],
        { trustedSource: true }
    );
    const rules = result.network.ruleset;
    if ( rules.some(rule => Array.isArray(rule._error)) ) {
        return rejected('dnr-unsupported');
    }
    const hasRegexRule = rules.some(rule => (
        typeof rule.condition?.regexFilter === 'string'
    ));
    if ( hasRegexRule === false ) {
        return rejected('not-represented');
    }
    return accepted();
}

function compile(request) {
    const failure = parserError(request);
    if ( failure ) {
        return failure;
    }
    try {
        new RegExp(parser.getNetPattern());
    } catch {
        return rejected('js-compile-rejected');
    }
    return accepted();
}

await runAdapter('ubol', async request => {
    if ( request.stage === 'recognize' ) {
        return parserError(request) || accepted();
    }
    if ( request.stage === 'compile' ) {
        return compile(request);
    }
    if ( request.stage === 'translate' ) {
        if ( request.options.pipeline === 'stock' ) {
            return stockTranslate(request);
        }
        return customCompile(request);
    }
    if ( request.stage === 'match' ) {
        throw new Error('browser DNR application is unavailable in this adapter');
    }
    throw new Error(`unsupported stage: ${request.stage}`);
});

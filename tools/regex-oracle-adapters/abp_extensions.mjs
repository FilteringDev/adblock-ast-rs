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

installFailureBoundary('abp-extensions');

const EXPECTED_NODE = 'v24.24.0';
if ( process.version !== EXPECTED_NODE ) {
    throw new Error('Node.js runtime version does not match its pin');
}
const extensionsRoot = requireRoot('ADBLOCK_AST_ABP_EXTENSIONS_ROOT');
const nativeRoot = requireRoot('ADBLOCK_AST_ABP2DNR_ROOT');
requireHead(extensionsRoot, 'afe25905e6d38622e86eb649f464b54593ccc9de');
requireHead(nativeRoot, 'fc7f9306c505f9147e355d3d997642e74967c8c1');

const packageRequire = createRequire(
    resolve(extensionsRoot, 'core/sdk/adblockpluscore/package.json')
);
const source = path => (
    packageRequire(resolve(
        extensionsRoot,
        'core/sdk/adblockpluscore/lib',
        path
    ))
);
const { parse, FilterParsingError } = source('filters/index.js');
const { Pattern } = source('patterns.js');
const { Filter } = source('filterClasses.js');
const { URLRequest } = source('url.js');
const { contentTypes } = source('contentTypes.js');
const { createConverter } = source('dnr/index.js');
const nativeRequire = createRequire(
    resolve(nativeRoot, 'package.json')
);
const { isRegexSupported } = nativeRequire(
    resolve(nativeRoot, 'build/Release/isRegexSupported.node')
);
let nativeRegexRejection = null;
const convert = createConverter({
    isRegexSupported: options => {
        const result = isRegexSupported(options);
        if ( result.isSupported === false ) {
            nativeRegexRejection = result.reason;
        }
        return result.isSupported;
    },
});

function parseRule(request) {
    const parsed = parse(request.input);
    if ( parsed instanceof FilterParsingError ) {
        return { failure: rejected('parse-rejected') };
    }
    return { parsed };
}

function compile(request) {
    const { parsed, failure } = parseRule(request);
    if ( failure ) {
        return failure;
    }
    try {
        new Pattern(parsed.regexpSource, parsed.matchCase);
    } catch {
        return rejected('js-compile-rejected');
    }
    return accepted();
}

function match(request) {
    const filter = Filter.fromText(request.input);
    if ( filter.type === 'invalid' ) {
        return { matches: request.subjects.map(() => false) };
    }
    const type = contentTypes[request.options.request_type || 'SCRIPT']
        || contentTypes.OTHER;
    const sourceHostname = request.options.source_hostname || 'publisher.example';
    return {
        matches: request.subjects.map(subject => (
            filter.matches(URLRequest.from(subject, sourceHostname), type, null)
        )),
    };
}

async function translate(request) {
    nativeRegexRejection = null;
    const result = await convert(request.input);
    if ( result instanceof FilterParsingError ) {
        if ( result.message === 'filter_invalid_regexp' ) {
            if ( nativeRegexRejection === 'memoryLimitExceeded' ) {
                return rejected('memory-limit');
            }
            return rejected('re2-unsupported');
        }
        return rejected('abp-conversion-rejected');
    }
    if ( result.length === 0 ) {
        return rejected('not-represented');
    }
    const hasRegexRule = result.some(rule => (
        typeof rule.condition?.regexFilter === 'string'
    ));
    if ( request.context === 'network-pattern' && hasRegexRule === false ) {
        return rejected('not-represented');
    }
    return accepted();
}

await runAdapter('abp-extensions', async request => {
    if ( request.stage === 'recognize' ) {
        const { failure } = parseRule(request);
        return failure || accepted();
    }
    if ( request.stage === 'compile' ) {
        return compile(request);
    }
    if ( request.stage === 'translate' ) {
        return translate(request);
    }
    if ( request.stage === 'match' ) {
        return match(request);
    }
    throw new Error(`unsupported stage: ${request.stage}`);
});

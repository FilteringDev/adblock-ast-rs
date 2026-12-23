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

installFailureBoundary('ubo');

const EXPECTED_NODE = 'v26.14.0';
if ( process.version !== EXPECTED_NODE ) {
    throw new Error('Node.js runtime version does not match its pin');
}
const root = requireRoot('ADBLOCK_AST_UBO_ROOT');
requireHead(root, '092e026a64b2e35afddd4c44bb02c65800e242b7');

const load = path => import(pathToFileURL(resolve(root, path)).href);
const sfp = await load('src/js/static-filtering-parser.js');
const io = await load('src/js/static-filtering-io.js');
const net = await load('src/js/static-net-filtering.js');
const dnr = await load('src/js/static-dnr-filtering.js');
const { FilteringContext } = await load('src/js/filtering-context.js');

const parser = new sfp.AstFilterParser({
    canFilterResponseBody: true,
    trustedSource: true,
    maxTokenLength: net.MAX_TOKEN_LENGTH,
});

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

function compile(parserInput) {
    const failure = parserError(parserInput);
    if ( failure ) {
        return { failure };
    }
    const writer = new io.CompiledListWriter();
    writer.properties.set('name', 'regex-oracle');
    const compiler = new net.FilterCompiler();
    compiler.start(writer);
    const compiled = compiler.compile(parser, writer);
    compiler.finish(writer);
    if ( compiled === false ) {
        return { failure: rejected('compile-rejected') };
    }
    return { writer };
}

function filterSubject(subject) {
    const colon = subject.indexOf(':');
    if ( colon === -1 ) {
        throw new Error('header subject must use name:value');
    }
    return {
        name: subject.slice(0, colon).trim(),
        value: subject.slice(colon + 1).trim(),
    };
}

function filteringContext(subject, request) {
    const { options } = request;
    const context = request.context;
    const originURL = context === 'domain-regex'
        ? subject
        : options.origin_url || 'https://publisher.example/';
    const url = context === 'network-pattern' || context === 'network-plain'
        ? subject
        : options.request_url || 'https://cdn.example/item';
    return new FilteringContext().fromDetails({
        originURL,
        url,
        type: options.request_type || 'xmlhttprequest',
    });
}

async function translate(request) {
    const failure = parserError(request);
    if ( failure ) {
        return failure;
    }
    const result = await dnr.dnrRulesetFromRawLists(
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
        const hasUrlFilter = request.context === 'network-plain'
            && rules.some(rule => (
                typeof rule.condition?.urlFilter === 'string'
                && rule.condition.urlFilter === request.input
            ));
        if ( hasUrlFilter === false ) {
            return rejected('not-represented');
        }
    }
    return accepted();
}

function replacementMatches(engine, directiveContext, subject) {
    const directives = engine.matchAndFetchModifiers(directiveContext, 'replace');
    if ( !directives ) {
        return false;
    }
    for ( const directive of directives ) {
        if ( directive.result !== 1 ) {
            continue;
        }
        const details = sfp.parseReplaceValue(directive.value);
        if ( details?.type !== 'text' ) {
            continue;
        }
        details.re.lastIndex = 0;
        if ( details.re.test(subject) ) {
            return true;
        }
    }
    return false;
}

function match(request) {
    const { failure, writer } = compile(request);
    if ( failure ) {
        return { matches: request.subjects.map(() => false) };
    }
    const engine = new net.StaticNetFilteringEngine();
    engine.fromCompiled(new io.CompiledListReader(writer.toString()));
    engine.freeze();
    const matches = request.subjects.map(subject => {
        const filterContext = filteringContext(subject, request);
        if ( request.context === 'header-regex' ) {
            return engine.matchHeaders(
                filterContext,
                filterSubject(subject)
            ) === 1;
        }
        if ( request.context === 'replacement-regex' ) {
            return replacementMatches(engine, filterContext, subject);
        }
        return engine.matchRequest(filterContext) === 1;
    });
    return { matches };
}

await runAdapter('ubo', async request => {
    if ( request.stage === 'recognize' ) {
        return parserError(request) || accepted();
    }
    if ( request.stage === 'compile' ) {
        const { failure } = compile(request);
        return failure || accepted();
    }
    if ( request.stage === 'translate' ) {
        return translate(request);
    }
    if ( request.stage === 'match' ) {
        return match(request);
    }
    throw new Error(`unsupported stage: ${request.stage}`);
});

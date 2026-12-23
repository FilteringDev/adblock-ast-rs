import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { createRequire } from 'node:module';

import {
    accepted,
    installFailureBoundary,
    rejected,
    requireHead,
    requireRoot,
    runAdapter,
} from './protocol.mjs';

installFailureBoundary('tsurlfilter');

const EXPECTED_NODE = 'v26.14.0';
if ( process.version !== EXPECTED_NODE ) {
    throw new Error('Node.js runtime version does not match its pin');
}
const root = requireRoot('ADBLOCK_AST_TSURLFILTER_ORACLE_ROOT');
requireHead(root, '134eedbb862557f34bdf1055ad8fd1d2a5262a41');

const load = path => import(pathToFileURL(resolve(root, path)).href);
const tsurlfilter = await load('packages/tsurlfilter/dist/es/index.js');
const dnr = await load('packages/dnr-converter/dist/index.js');
const { re2Validator } = await load(
    'packages/dnr-converter/dist/re2-regexp/re2-validator.js'
);
const packageRequire = createRequire(
    resolve(root, 'packages/dnr-converter/package.json')
);
const { RE2 } = packageRequire('@adguard/re2-wasm');
const RE2_MAX_MEMORY_BYTES = 1979;
re2Validator.setValidator(async regexFilter => {
    const regex = new RE2(regexFilter, 'u', RE2_MAX_MEMORY_BYTES);
    regex.delete();
    return true;
});

function parseRule(request) {
    try {
        return {
            rule: new tsurlfilter.NetworkRule(request.input, 1, 0),
        };
    } catch {
        return { failure: rejected('parse-rejected') };
    }
}

function compile(request) {
    const parsed = parseRule(request);
    if ( parsed.failure ) {
        return parsed.failure;
    }
    const probe = new tsurlfilter.Request(
        'https://oracle.example/ads',
        'https://publisher.example/',
        tsurlfilter.RequestType.Other
    );
    parsed.rule.match(probe, false);
    if ( parsed.rule.pattern.regexInvalid === true ) {
        return rejected('js-compile-rejected');
    }
    return accepted();
}

function requestFrom(subject, request) {
    const options = request.options;
    const requestType = tsurlfilter.RequestType[options.request_type || 'Other'];
    if ( requestType === undefined ) {
        throw new Error('unknown tsurlfilter request type');
    }
    const originURL = request.context === 'domain-regex'
        ? subject
        : options.source_url || 'https://publisher.example/';
    const url = request.context === 'network-pattern'
        ? subject
        : options.request_url || 'https://cdn.example/item.js';
    return new tsurlfilter.Request(url, originURL, requestType);
}

function headerSubject(subject) {
    const colon = subject.indexOf(':');
    if ( colon === -1 ) {
        throw new Error('header subject must use name:value');
    }
    return {
        name: subject.slice(0, colon).trim().toLowerCase(),
        value: subject.slice(colon + 1).trim(),
    };
}

function match(request) {
    const parsed = parseRule(request);
    if ( parsed.failure ) {
        return { matches: request.subjects.map(() => false) };
    }
    const matches = request.subjects.map(subject => {
        const filterRequest = requestFrom(subject, request);
        if ( parsed.rule.match(filterRequest, false) === false ) {
            return false;
        }
        if ( request.context === 'header-regex' ) {
            return parsed.rule.matchResponseHeaders([headerSubject(subject)]);
        }
        if ( request.context === 'replacement-regex' ) {
            const modifier = parsed.rule.getAdvancedModifier();
            if ( modifier === null || typeof modifier.getApplyFunc !== 'function' ) {
                return false;
            }
            return modifier.getApplyFunc()(subject) !== subject;
        }
        return true;
    });
    return { matches };
}

function dnrFailure(error) {
    if ( error.constructor.name === 'UnsupportedRegexpError' ) {
        return rejected('re2-unsupported');
    }
    if ( error.constructor.name === 'EmptyDomainsError' ) {
        return rejected('domain-regex-unsupported');
    }
    if ( error.constructor.name === 'UnsupportedModifierError' ) {
        return rejected('modifier-unsupported');
    }
    return rejected('dnr-conversion-rejected');
}

async function translate(request) {
    const result = await new dnr.FilterConverter().convert([
        new dnr.Filter(1, request.input),
    ]);
    if ( result.length !== 1 ) {
        return rejected('dnr-conversion-rejected');
    }
    const converted = result[0];
    if ( converted.errors.length !== 0 ) {
        return dnrFailure(converted.errors[0]);
    }
    const rules = converted.ruleset.getDeclarativeRules();
    if ( request.context === 'header-regex' ) {
        const represented = rules.some(rule => (
            Array.isArray(rule.condition?.responseHeaders)
            && rule.condition.responseHeaders.some(header => (
                Array.isArray(header.values)
                && header.values.some(value => (
                    typeof value === 'string'
                    && value.startsWith('/') === false
                ))
            ))
        ));
        if ( represented === false ) {
            return rejected('header-regex-not-represented');
        }
    }
    const hasRegexRule = rules.some(rule => (
        typeof rule.condition?.regexFilter === 'string'
    ));
    if (
        request.context === 'network-pattern'
        && hasRegexRule === false
    ) {
        return rejected('not-represented');
    }
    if ( rules.length === 0 ) {
        return rejected('not-represented');
    }
    return accepted();
}

await runAdapter('tsurlfilter', async request => {
    if ( request.stage === 'recognize' ) {
        const parsed = parseRule(request);
        return parsed.failure || accepted();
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

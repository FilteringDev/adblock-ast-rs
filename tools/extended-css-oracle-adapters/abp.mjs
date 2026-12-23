#!/usr/bin/env node

import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';

const root = process.env.ADBLOCK_AST_EXTCSS_ABP_ROOT;
if (!root) {
    throw new Error('ADBLOCK_AST_EXTCSS_ABP_ROOT is required');
}
const EXPECTED_COMMIT = 'afe25905e6d38622e86eb649f464b54593ccc9de';
const EXPECTED_NODE = 'v24.24.0';
const head = execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
}).trim();
if ( head !== EXPECTED_COMMIT || process.version !== EXPECTED_NODE ) {
    throw new Error('ABP root or runtime does not match its exact pins');
}

const sourceRequire = createRequire(
    path.join(root, 'core/sdk/adblockpluscore/package.json'),
);
const { Filter } = sourceRequire(
    path.join(root, 'core/sdk/adblockpluscore/lib/filterClasses.js'),
);
const { ElemHideEmulation } = sourceRequire(
    path.join(root, 'core/sdk/adblockpluscore/lib/content/elemHideEmulation.js'),
);
const emulationParser = Object.create(ElemHideEmulation.prototype);

function operatorName(selector) {
    const names = {
        PlainSelector: null,
        HasSelector: 'has',
        ContainsSelector: 'has-text',
        PropsSelector: '-abp-properties',
        XPathSelector: 'xpath',
        NotSelector: 'not',
    };
    return Object.hasOwn(names, selector.constructor.name)
        ? names[selector.constructor.name]
        : selector.constructor.name;
}

function admit(input) {
    const filter = Filter.fromText(input);
    if (filter.type === 'invalid') {
        return {
            accepted: false,
            reason: filter.reason ?? 'invalid ABP filter',
        };
    }
    if (filter.type !== 'elemhideemulation') {
        return {
            accepted: false,
            reason: `filter type ${filter.type} is not elemhide-emulation`,
        };
    }
    return {
        accepted: true,
        filter,
    };
}

function parse(input) {
    const admission = admit(input);
    if (!admission.accepted) {
        return admission;
    }
    const { filter } = admission;
    const selectors = emulationParser.parseSelector(filter.selector);
    if (selectors === null) {
        return {
            accepted: false,
            reason: 'ABP runtime selector parser rejected the selector',
        };
    }
    const operators = selectors
        .map(operatorName)
        .filter((name) => name !== null);
    const actions = [];
    if (filter.remove === true) {
        actions.push('remove');
    } else if (filter.css !== null) {
        actions.push('style');
    }
    return {
        accepted: true,
        selector: filter.selector,
        operators,
        actions,
    };
}

function observe(request) {
    if (request.stage === 'recognize') {
        const admission = admit(request.input);
        return admission.accepted
            ? { accepted: true }
            : admission;
    }
    const result = parse(request.input);
    if (!result.accepted) {
        return {
            accepted: false,
            reason: result.reason.slice(0, 1024),
            ...(request.stage === 'analyze' ? { issues: ['runtime-invalid'] } : {}),
        };
    }
    const observation = { accepted: true };
    if (request.stage === 'parse') {
        observation.operators = result.operators;
        if (result.actions.length > 0) {
            observation.actions = result.actions;
        }
    } else if (request.stage === 'normalize') {
        observation.operators = result.operators;
        if (result.actions.length > 0) {
            observation.actions = result.actions;
        }
    } else if (request.stage === 'analyze') {
        observation.issues = [];
    }
    return observation;
}

const reader = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
});
for await (const line of reader) {
    const request = JSON.parse(line);
    process.stdout.write(`${JSON.stringify({
        v: 1,
        id: request.id,
        observation: observe(request),
    })}\n`);
}

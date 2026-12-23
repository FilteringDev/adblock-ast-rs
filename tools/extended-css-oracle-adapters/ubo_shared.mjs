#!/usr/bin/env node

import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import readline from 'node:readline';

const MAX_COMPILED_NODES = 4096;
const MAX_COMPILED_DEPTH = 128;

function compactResult(compiled) {
    if (typeof compiled === 'string' && compiled.startsWith('{')) {
        try {
            const parsed = JSON.parse(compiled);
            if (parsed && typeof parsed === 'object') {
                return {
                    object: parsed,
                    normalized: JSON.stringify(parsed, (key, value) => (
                        key === 'raw' ? undefined : value
                    )),
                };
            }
        } catch {
            return { object: null, normalized: compiled };
        }
    }
    return { object: null, normalized: compiled };
}

function runtimeOperators(source) {
    const marker = source.indexOf('operatorToTaskMap = new Map([');
    if (marker < 0) {
        throw new Error('uBlock runtime operator map not found');
    }
    const end = source.indexOf(']);', marker);
    if (end < 0) {
        throw new Error('uBlock runtime operator map is unterminated');
    }
    return new Set(
        [...source.slice(marker, end).matchAll(/\[\s*'([^']+)'\s*,/g)]
            .map((match) => match[1]),
    );
}

function compiledIdentifiers(compiled) {
    const operators = [];
    const actions = [];
    const state = { visited: 0 };

    function visit(value, depth) {
        state.visited += 1;
        if (state.visited > MAX_COMPILED_NODES) {
            throw new Error('compiled selector exceeds the node bound');
        }
        if (depth > MAX_COMPILED_DEPTH) {
            throw new Error('compiled selector exceeds the depth bound');
        }
        if (Array.isArray(value)) {
            for (const child of value) {
                visit(child, depth + 1);
            }
            return;
        }
        if (value === null || typeof value !== 'object') {
            return;
        }
        if (Array.isArray(value.tasks)) {
            for (const task of value.tasks) {
                state.visited += 1;
                if (state.visited > MAX_COMPILED_NODES) {
                    throw new Error('compiled selector exceeds the node bound');
                }
                if (Array.isArray(task) && typeof task[0] === 'string') {
                    if (task[0] !== 'spath') {
                        operators.push(task[0]);
                    }
                    for (const child of task.slice(1)) {
                        visit(child, depth + 1);
                    }
                }
            }
        }
        if (
            Array.isArray(value.action)
            && typeof value.action[0] === 'string'
            && value.action[0] !== ''
        ) {
            actions.push(value.action[0]);
        }
    }

    visit(compiled, 0);
    return { operators, actions };
}

export async function runUboOracle({
    rootEnvironment,
    runtimePath,
    parserPath,
    nativeCssHas,
    expectedCommit,
    expectedNode,
    expectedParserCommit = expectedCommit,
}) {
    const root = process.env[rootEnvironment];
    if (!root) {
        throw new Error(`${rootEnvironment} is required`);
    }
    const head = execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
        encoding: 'utf8',
    }).trim();
    if (head !== expectedCommit || process.version !== expectedNode) {
        throw new Error(`${rootEnvironment} does not match its exact pins`);
    }
    if (rootEnvironment === 'ADBLOCK_AST_EXTCSS_UBOL_ROOT') {
        const parserHead = execFileSync(
            'git',
            ['-C', path.join(root, 'uBlock'), 'rev-parse', 'HEAD'],
            { encoding: 'utf8' },
        ).trim();
        if ( parserHead !== expectedParserCommit ) {
            throw new Error('uBOL parser Gitlink does not match its exact pin');
        }
    }
    const parserUrl = pathToFileURL(path.join(root, parserPath)).href;
    const parserModule = await import(parserUrl);
    const runtimeSource = fs.readFileSync(
        path.join(root, runtimePath),
        'utf8',
    );
    const availableAtRuntime = runtimeOperators(runtimeSource);

    function parse(input) {
        const parser = new parserModule.AstFilterParser({ nativeCssHas });
        parser.parse(input);
        const compiled = parser.result.compiled;
        if (
            parser.hasError()
            || parser.isUnsupported()
            || parser.isCosmeticFilter() !== true
            || compiled === undefined
        ) {
            return {
                accepted: false,
                reason: (
                    parser.selectorCompiler.error
                    || (parser.isUnsupported() ? 'unsupported cosmetic syntax' : 'invalid cosmetic syntax')
                ).slice(0, 1024),
            };
        }
        const { object, normalized } = compactResult(compiled);
        const { operators, actions } = compiledIdentifiers(object);
        return {
            accepted: true,
            normalized,
            operators,
            actions,
        };
    }

    function observe(request) {
        const result = parse(request.input);
        if (!result.accepted) {
            return {
                accepted: false,
                reason: result.reason,
                ...(request.stage === 'analyze' ? { issues: ['invalid'] } : {}),
            };
        }
        const observation = { accepted: true };
        if (request.stage === 'parse') {
            observation.operators = result.operators;
            if (result.actions.length > 0) {
                observation.actions = result.actions;
            }
        } else if (request.stage === 'normalize') {
            observation.normalized = result.normalized;
            observation.operators = result.operators;
            if (result.actions.length > 0) {
                observation.actions = result.actions;
            }
        } else if (request.stage === 'analyze') {
            const unavailable = result.operators.find(
                (operator) => !availableAtRuntime.has(operator),
            );
            if (unavailable !== undefined) {
                return {
                    accepted: false,
                    reason: `runtime operator ${unavailable} is unavailable`,
                    issues: ['runtime-unsupported'],
                };
            }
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
}

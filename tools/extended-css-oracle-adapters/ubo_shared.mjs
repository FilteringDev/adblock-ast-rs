#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import readline from 'node:readline';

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

export async function runUboOracle({
    rootEnvironment,
    runtimePath,
    parserPath,
    nativeCssHas,
}) {
    const root = process.env[rootEnvironment];
    if (!root) {
        throw new Error(`${rootEnvironment} is required`);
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
        const tasks = Array.isArray(object?.tasks) ? object.tasks : [];
        const operators = tasks
            .map((task) => Array.isArray(task) ? task[0] : '')
            .filter((name) => name !== '' && name !== 'spath');
        const actions = Array.isArray(object?.action)
            ? [object.action[0]].filter(Boolean)
            : [];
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

#!/usr/bin/env node

import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';

const root = process.env.ADBLOCK_AST_EXTCSS_ADGUARD_ROOT;
if (!root) {
    throw new Error('ADBLOCK_AST_EXTCSS_ADGUARD_ROOT is required');
}
const EXPECTED_COMMIT = '02e7e5db5888560ba46265777f517a025bba2f2d';
const EXPECTED_NODE = 'v26.14.0';
const head = execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
}).trim();
if ( head !== EXPECTED_COMMIT || process.version !== EXPECTED_NODE ) {
    throw new Error('AdGuard ExtendedCss root or runtime does not match its exact pins');
}

process.env.TS_NODE_PROJECT = path.join(root, 'tsconfig.json');
const rootRequire = createRequire(path.join(root, 'package.json'));
rootRequire('ts-node/register/transpile-only');
const { JSDOM } = rootRequire('jsdom');
const dom = new JSDOM('<!doctype html><html><body></body></html>');
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.Node = dom.window.Node;
globalThis.HTMLElement = dom.window.HTMLElement;
globalThis.MutationObserver = dom.window.MutationObserver;

const { parse } = rootRequire(path.join(root, 'src/selector/parser.ts'));
const { ExtCssDocument } = rootRequire(path.join(root, 'src/selector/query.ts'));
const { parseRule } = rootRequire(path.join(root, 'src/css-rule/parser.ts'));

const ACTION_MARKERS = new Set([
    'remove',
    'remove-attr',
    'remove-class',
    'style',
]);

function classifyRule(raw, context) {
    if (context === 'css-rule') {
        return parseRule(raw, new ExtCssDocument());
    }
    if (context === 'selector') {
        return { selector: raw, ast: parse(raw), rawStyles: [] };
    }
    throw new Error(`unsupported AdGuard extended-CSS context: ${context}`);
}

function collect(node, operators, chunks) {
    if (node.type === 'SelectorList') {
        const children = [];
        for (const child of node.children ?? []) {
            const childChunks = [];
            collect(child, operators, childChunks);
            children.push(childChunks.join(''));
        }
        chunks.push(children.join(', '));
        return;
    }
    if (node.type === 'Selector') {
        for (const child of node.children ?? []) {
            collect(child, operators, chunks);
        }
        return;
    }
    if (node.type === 'RegularSelector') {
        chunks.push(node.value ?? '');
        return;
    }
    if (node.type === 'AbsolutePseudoClass') {
        operators.push(node.name);
        chunks.push(`:${node.name}`);
        if (node.value !== undefined) {
            chunks.push(`(${node.value})`);
        }
        return;
    }
    if (node.type === 'RelativePseudoClass') {
        operators.push(node.name);
        chunks.push(`:${node.name}(`);
        for (const child of node.children ?? []) {
            collect(child, operators, chunks);
        }
        chunks.push(')');
        return;
    }
    if (node.type === 'ExtendedSelector') {
        for (const child of node.children ?? []) {
            collect(child, operators, chunks);
        }
        return;
    }
    throw new Error(`unsupported AdGuard selector AST node: ${node.type}`);
}

function actionsFor(rule) {
    return (rule.rawStyles ?? [])
        .map((style) => style.property.replace(/^:/, ''))
        .filter((name) => ACTION_MARKERS.has(name));
}

function observation(request) {
    try {
        const rule = classifyRule(request.input, request.context);
        const operators = [];
        const chunks = [];
        collect(rule.ast, operators, chunks);
        const actions = actionsFor(rule);
        const normalized = chunks.join('');
        const result = { accepted: true };
        if (request.stage === 'parse') {
            result.operators = operators;
            if (actions.length > 0) {
                result.actions = actions;
            }
        } else if (request.stage === 'normalize') {
            result.normalized = normalized;
            result.operators = operators;
            if (actions.length > 0) {
                result.actions = actions;
            }
        } else if (request.stage === 'analyze') {
            result.issues = [];
        }
        return result;
    } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        return {
            accepted: false,
            reason: reason.slice(0, 1024),
            ...(request.stage === 'analyze' ? { issues: ['invalid'] } : {}),
        };
    }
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
        observation: observation(request),
    })}\n`);
}

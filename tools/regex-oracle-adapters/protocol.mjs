import { execFileSync } from 'node:child_process';
import { createInterface } from 'node:readline';

export function installFailureBoundary(adapter) {
    const fail = () => {
        process.stderr.write(`${adapter} adapter unavailable\n`);
        process.exit(1);
    };
    process.on('uncaughtException', fail);
    process.on('unhandledRejection', fail);
}

export function requireRoot(environment) {
    const value = process.env[environment];
    if ( !value ) {
        throw new Error(`${environment} is not set`);
    }
    return value;
}

export function requireHead(root, expected) {
    const actual = execFileSync(
        'git',
        [ '-C', root, 'rev-parse', 'HEAD' ],
        { encoding: 'utf8' }
    ).trim();
    if ( actual !== expected ) {
        throw new Error('oracle checkout HEAD does not match its pin');
    }
}

export async function runAdapter(adapter, observe) {
    const input = createInterface({
        input: process.stdin,
        crlfDelay: Infinity,
    });
    for await ( const line of input ) {
        if ( line.length === 0 ) {
            throw new Error('blank adapter request');
        }
        const request = JSON.parse(line);
        if (
            request.v !== 1 ||
            typeof request.id !== 'string' ||
            request.adapter !== adapter
        ) {
            throw new Error('invalid adapter request envelope');
        }
        const observation = await observe(request);
        const response = {
            v: 1,
            id: request.id,
            observation,
        };
        process.stdout.write(`${JSON.stringify(response)}\n`);
    }
}

export const accepted = () => ({ accepted: true });

export const rejected = reason => ({ accepted: false, reason });

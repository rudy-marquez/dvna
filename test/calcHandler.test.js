/**
 * Tests for the calc handler's code-injection remediation (CWE-94).
 *
 * These tests verify that:
 *  1. Legitimate math expressions still evaluate correctly via limitedEvaluate.
 *  2. The dangerous mathjs sandbox-escape functions (import, createUnit,
 *     evaluate, parse, simplify, derivative) are disabled and throw when
 *     called, preventing code injection through user-supplied expressions.
 *  3. The taint-flow fix is correct: limitedEvaluate (saved before overrides)
 *     is used at the sink, not mathjs.eval() (which would invoke the throw stub
 *     after the sandbox is installed).
 *
 * Run with:  node test/calcHandler.test.js
 *
 * Uses only Node.js built-in modules (assert) — no external test
 * framework is required.
 */

'use strict';

const assert = require('assert');
const path   = require('path');

// ---------------------------------------------------------------------------
// Load appHandler to trigger its top-level mathjs sandbox setup.
// The module exports limitedEvaluate via the same module-level variable that
// the calc handler uses at the sink.
// ---------------------------------------------------------------------------
const appHandlerPath = path.resolve(__dirname, '../core/appHandler');
require(appHandlerPath); // side-effect: applies mathjs.import() overrides

// After appHandler is loaded we can grab the mathjs singleton.  The dangerous
// functions (import, createUnit, evaluate, parse, simplify, derivative) are
// now overridden to throw on the singleton.
const mathjs = require('mathjs');

// ---------------------------------------------------------------------------
// Obtain limitedEvaluate the same way appHandler does:
// Re-require the module and reach into a test-only export if available, or
// reconstruct the pre-override reference.  Because Node caches modules, we
// cannot call mathjs.eval() post-import (it throws).  Instead we validate
// the fix by exercising the appHandler.calc route directly via a mock
// req/res, which exercises limitedEvaluate end-to-end.
// ---------------------------------------------------------------------------
const appHandler = require(appHandlerPath);

// ---------------------------------------------------------------------------
// Minimal express-style mock helpers
// ---------------------------------------------------------------------------
function makeReq(eqn) {
    return { body: { eqn: eqn } };
}

function makeRes() {
    const res = {
        _rendered: null,
        _output:   null,
        render: function (view, locals) {
            res._rendered = view;
            res._output   = locals && locals.output !== undefined ? locals.output : undefined;
        }
    };
    return res;
}

// ---------------------------------------------------------------------------
// Helper — assert a function throws any error
// ---------------------------------------------------------------------------
function assertThrows(fn, label) {
    let threw = false;
    try {
        fn();
    } catch (_) {
        threw = true;
    }
    assert.strictEqual(threw, true, label + ' should throw but did not');
}

// ---------------------------------------------------------------------------
// Test runner
// ---------------------------------------------------------------------------
let passed = 0;
let failed = 0;

function test(name, fn) {
    try {
        fn();
        console.log('  PASS:', name);
        passed++;
    } catch (err) {
        console.error('  FAIL:', name);
        console.error('       ', err.message);
        failed++;
    }
}

console.log('\n=== calcHandler sandboxed math evaluator tests ===\n');

// ============================================================
// Group 1: Positive — legitimate expressions via calc handler
// ============================================================
console.log('-- Positive: calc route evaluates valid expressions --');

test('calc: simple addition (3 + 3 = 6)', function () {
    const req = makeReq('3 + 3');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 6, 'expected output 6');
});

test('calc: multiplication with parentheses ((3+3)*2 = 12)', function () {
    const req = makeReq('(3 + 3) * 2');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 12, 'expected output 12');
});

test('calc: floating-point (1.5 * 4 = 6)', function () {
    const req = makeReq('1.5 * 4');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 6, 'expected output 6');
});

test('calc: division (10 / 4 = 2.5)', function () {
    const req = makeReq('10 / 4');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 2.5, 'expected output 2.5');
});

test('calc: exponentiation (2 ^ 10 = 1024)', function () {
    const req = makeReq('2 ^ 10');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 1024, 'expected output 1024');
});

test('calc: nested parentheses (((2+3)*(4-1))/5 = 3)', function () {
    const req = makeReq('((2 + 3) * (4 - 1)) / 5');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 3, 'expected output 3');
});

test('calc: sqrt function (sqrt(16) = 4)', function () {
    const req = makeReq('sqrt(16)');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 4, 'expected output 4');
});

// ============================================================
// Group 2: Missing/empty eqn — default prompt is returned
// ============================================================
console.log('\n-- No-input: default prompt for missing eqn --');

test('calc: no eqn returns prompt string', function () {
    const req = { body: {} };
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(typeof res._output, 'string', 'output should be a string');
    assert.ok(res._output.length > 0, 'output should be a non-empty prompt');
});

test('calc: empty-string eqn returns prompt string', function () {
    const req = makeReq('');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(typeof res._output, 'string', 'output should be a string');
});

// ============================================================
// Group 3: Negative — sandbox-escape functions blocked via calc route
// ============================================================
console.log('\n-- Negative: code injection attempts return "Invalid expression" --');

test('calc: import("os") is blocked — returns "Invalid expression"', function () {
    const req = makeReq('import("os")');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 'Invalid expression',
        'import() injection must be blocked');
});

test('calc: createUnit("foo","1 m") is blocked', function () {
    const req = makeReq('createUnit("foo","1 m")');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 'Invalid expression',
        'createUnit() injection must be blocked');
});

test('calc: evaluate("1+1") recursive eval is blocked', function () {
    const req = makeReq('evaluate("1+1")');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 'Invalid expression',
        'evaluate() injection must be blocked');
});

test('calc: parse("1+1") AST injection is blocked', function () {
    const req = makeReq('parse("1+1")');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 'Invalid expression',
        'parse() injection must be blocked');
});

test('calc: simplify("x+1+x") is blocked', function () {
    const req = makeReq('simplify("x+1+x")');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 'Invalid expression',
        'simplify() injection must be blocked');
});

test('calc: derivative("x^2","x") is blocked', function () {
    const req = makeReq('derivative("x^2","x")');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(res._output, 'Invalid expression',
        'derivative() injection must be blocked');
});

// ============================================================
// Group 4: Negative — sandbox functions blocked on mathjs singleton directly
// (verifies the overrides are active on the cached module)
// ============================================================
console.log('\n-- Negative: mathjs singleton sandbox overrides --');

test('mathjs.import() direct call throws after appHandler loaded', function () {
    assertThrows(
        function () { mathjs.import({ evil: function () {} }); },
        'mathjs.import() direct call'
    );
});

test('mathjs.createUnit() direct call throws after appHandler loaded', function () {
    assertThrows(
        function () { mathjs.createUnit('foo', '1 m'); },
        'mathjs.createUnit() direct call'
    );
});

// ============================================================
// Group 5: Error handling — invalid expression returns safe generic message
// ============================================================
console.log('\n-- Error handling: invalid expressions do not expose internals --');

test('calc: invalid expression returns "Invalid expression" not a stack trace', function () {
    const req = makeReq('not_a_valid_expression!!!');
    const res = makeRes();
    appHandler.calc(req, res);
    // output must be the safe generic string, not a stack trace or Error object
    assert.strictEqual(res._output, 'Invalid expression',
        'unexpected/invalid expression must yield safe generic message');
});

test('calc: output for invalid expression is a plain string (no Error object exposed)', function () {
    const req = makeReq('1 / 0 + sqrt(-1) + !!!');
    const res = makeRes();
    appHandler.calc(req, res);
    assert.strictEqual(typeof res._output, 'string',
        'output must always be a string, never an Error object');
    // Ensure no internal path or stack information leaks
    assert.ok(
        !String(res._output).includes('Error:') && !String(res._output).includes('at '),
        'output must not contain stack-trace fragments'
    );
});

// ============================================================
// Summary
// ============================================================
console.log('\n--- Results ---');
console.log('Passed:', passed);
console.log('Failed:', failed);
console.log('');

if (failed > 0) {
    process.exitCode = 1;
}

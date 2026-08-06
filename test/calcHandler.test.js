/**
 * Tests for the calc handler's code-injection remediation (CWE-94).
 *
 * These tests verify that:
 *  1. Legitimate math expressions still evaluate correctly.
 *  2. The dangerous mathjs sandbox-escape functions (import, createUnit,
 *     evaluate, parse, simplify, derivative) are disabled and throw when
 *     called, preventing code injection through user-supplied expressions.
 *
 * Run with:  node test/calcHandler.test.js
 *
 * Uses only Node.js built-in modules (assert, http) — no external test
 * framework is required.
 */

'use strict';

const assert = require('assert');

// ---------------------------------------------------------------------------
// Load mathjs via the same require path used by appHandler.js so that the
// sandbox override applied at module load time is active for these tests.
// ---------------------------------------------------------------------------
// We require appHandler to trigger its top-level mathjs.import() override.
// After that we grab the same mathjs singleton to assert on it directly.
const path = require('path');

// Resolve appHandler relative to this test file's location.
const appHandlerPath = path.resolve(__dirname, '../core/appHandler');
require(appHandlerPath); // side-effect: applies the mathjs sandbox override

const mathjs = require('mathjs');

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
// Test suite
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

// ---- Positive: legitimate math expressions should still work ----

test('evaluates simple addition', function () {
    const result = mathjs.eval('3 + 3');
    assert.strictEqual(result, 6);
});

test('evaluates multiplication', function () {
    const result = mathjs.eval('(3 + 3) * 2');
    assert.strictEqual(result, 12);
});

test('evaluates floating-point expression', function () {
    const result = mathjs.eval('1.5 * 4');
    assert.strictEqual(result, 6);
});

test('evaluates division', function () {
    const result = mathjs.eval('10 / 4');
    assert.strictEqual(result, 2.5);
});

test('evaluates exponentiation', function () {
    const result = mathjs.eval('2 ^ 10');
    assert.strictEqual(result, 1024);
});

test('evaluates nested parentheses', function () {
    const result = mathjs.eval('((2 + 3) * (4 - 1)) / 5');
    assert.strictEqual(result, 3);
});

test('evaluates sqrt', function () {
    const result = mathjs.eval('sqrt(16)');
    assert.strictEqual(result, 4);
});

// ---- Negative: sandbox escape functions must be blocked ----

test('import() is disabled (code injection vector)', function () {
    assertThrows(
        function () { mathjs.eval('import("os")'); },
        'mathjs import via eval'
    );
});

test('createUnit() is disabled', function () {
    assertThrows(
        function () { mathjs.eval('createUnit("foo", "1 m")'); },
        'mathjs createUnit via eval'
    );
});

test('evaluate() is disabled (recursive eval vector)', function () {
    assertThrows(
        function () { mathjs.eval('evaluate("1+1")'); },
        'mathjs evaluate via eval'
    );
});

test('parse() is disabled (AST injection vector)', function () {
    assertThrows(
        function () { mathjs.eval('parse("1+1")'); },
        'mathjs parse via eval'
    );
});

test('simplify() is disabled', function () {
    assertThrows(
        function () { mathjs.eval('simplify("x + 1 + x")'); },
        'mathjs simplify via eval'
    );
});

test('derivative() is disabled', function () {
    assertThrows(
        function () { mathjs.eval('derivative("x^2","x")'); },
        'mathjs derivative via eval'
    );
});

// ---- Negative: expressions that previously enabled code injection must fail ----

test('expression accessing process object is blocked', function () {
    // In unpatched mathjs 3.x this kind of chain could reach Node internals.
    assertThrows(
        function () { mathjs.eval('import({process: process})'); },
        'process access via import'
    );
});

// ---- Negative: directly calling the overridden functions on the instance ----

test('mathjs.import() direct call is disabled', function () {
    assertThrows(
        function () { mathjs.import({ evil: function () {} }); },
        'mathjs.import() direct call'
    );
});

test('mathjs.createUnit() direct call is disabled', function () {
    assertThrows(
        function () { mathjs.createUnit('foo', '1 m'); },
        'mathjs.createUnit() direct call'
    );
});

// ---- Summary ----
console.log('\n--- Results ---');
console.log('Passed:', passed);
console.log('Failed:', failed);
console.log('');

if (failed > 0) {
    process.exitCode = 1;
}

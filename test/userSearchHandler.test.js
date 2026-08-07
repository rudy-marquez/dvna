/**
 * Tests for the userSearch handler's SQL injection remediation (CWE-89).
 *
 * These tests verify that:
 *  1. The handler builds a parameterized query using Sequelize's `replacements`
 *     option — the user-supplied `login` value is NEVER concatenated into the
 *     SQL string at the JavaScript level.
 *  2. Classic SQL injection payloads (tautology, comment, UNION, stacked
 *     statements) are passed as bound parameter values, not spliced into the
 *     query string, so they cannot alter the query structure.
 *  3. Legitimate login values still produce the correct query call signature.
 *  4. The handler forwards the db result correctly to the view (positive path).
 *  5. The handler handles "user not found" and database errors safely.
 *
 * Run with:  node test/userSearchHandler.test.js
 *
 * Uses only Node.js built-in modules (assert) and manual stubs — no external
 * test framework or database is required.
 */

'use strict';

const assert = require('assert');

// ---------------------------------------------------------------------------
// Stub the database module before appHandler is loaded so no real DB
// connection is attempted.  We record every call to sequelize.query() so we
// can assert on the exact arguments passed.
// ---------------------------------------------------------------------------
const capturedCalls = [];

function makeQueryStub(resolveWith) {
    return function (sql, opts) {
        capturedCalls.push({ sql: sql, opts: opts });
        return Promise.resolve(resolveWith || []);
    };
}

// Build a minimal db stub — reset capturedCalls and queryStub per test via
// the helper below.
const dbStub = {
    sequelize: {
        query: makeQueryStub([])
    },
    User: { /* Sequelize model placeholder */ },
    Sequelize: {
        Op: {}
    }
};

// Inject the stub into the module cache so that `require('../models')` inside
// appHandler resolves to our stub instead of trying to connect to MySQL.
const path   = require('path');
const Module = require('module');

const modelsKey = path.resolve(__dirname, '../models/index.js');
require.cache[modelsKey] = {
    id:       modelsKey,
    filename: modelsKey,
    loaded:   true,
    exports:  dbStub
};

// Also stub mathjs and libxmljs to avoid their side-effects at load time.
// These stubs only need to satisfy the property accesses in appHandler's
// top-level code, not actual math functionality.
const mathjsKey = require.resolve('mathjs');
if (!require.cache[mathjsKey]) {
    // Pre-populate a minimal mathjs stub so the sandbox setup in appHandler
    // doesn't fail.  We register the same property names that appHandler uses.
    const mathjsStub = {
        eval: function (expr) { return eval(expr); }, // eslint-disable-line no-eval
        import: function () {},
    };
    require.cache[mathjsKey] = {
        id:       mathjsKey,
        filename: mathjsKey,
        loaded:   true,
        exports:  mathjsStub
    };
}

// Load the handler under test AFTER stubs are installed.
const appHandlerPath = path.resolve(__dirname, '../core/appHandler');
// Remove any prior cached version so our db stub is always picked up.
delete require.cache[appHandlerPath];
const appHandler = require(appHandlerPath);

// ---------------------------------------------------------------------------
// Minimal express-style mock helpers
// ---------------------------------------------------------------------------
function makeReq(login) {
    return { body: { login: login } };
}

function makeRes() {
    const res = {
        _rendered:  null,
        _locals:    null,
        _flashes:   [],
        render: function (view, locals) {
            res._rendered = view;
            res._locals   = locals || {};
        },
        flash: function (type, msg) {
            res._flashes.push({ type: type, msg: msg });
        }
    };
    // req.flash is stored on req, not res — provide a dummy on req side.
    return res;
}

function makeReqWithFlash(login) {
    const req = makeReq(login);
    req.flash = function (type, msg) {};
    return req;
}

// ---------------------------------------------------------------------------
// Per-test stub reset helper
// ---------------------------------------------------------------------------
function resetStub(resolveWith) {
    capturedCalls.length = 0;
    dbStub.sequelize.query = makeQueryStub(resolveWith);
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

// Async test variant — collects promise rejections.
const asyncTests = [];
function testAsync(name, fn) {
    asyncTests.push({ name: name, fn: fn });
}

console.log('\n=== userSearch handler SQL injection remediation tests ===\n');

// ============================================================
// Group 1: Query structure — parameterized, never concatenated
// ============================================================
console.log('-- Query structure: parameterized replacements, no concatenation --');

testAsync('userSearch: query string contains :login placeholder (not raw value)', async function () {
    resetStub([]);
    const req = makeReqWithFlash("alice");
    const res = makeRes();
    await new Promise(resolve => {
        dbStub.sequelize.query = function (sql, opts) {
            capturedCalls.push({ sql: sql, opts: opts });
            resolve();
            return Promise.resolve([]);
        };
        appHandler.userSearch(req, res);
    });

    assert.ok(capturedCalls.length >= 1, 'sequelize.query must be called');
    const call = capturedCalls[0];

    // The SQL string must contain the named placeholder, not the literal value.
    assert.ok(
        call.sql.includes(':login'),
        'SQL must use :login placeholder, got: ' + call.sql
    );
    // The raw user-supplied value must NOT appear in the SQL string.
    assert.ok(
        !call.sql.includes('alice'),
        'SQL string must not contain the literal login value — got: ' + call.sql
    );
});

testAsync('userSearch: login value is passed via replacements object', async function () {
    resetStub([]);
    const loginValue = "testuser";
    const req = makeReqWithFlash(loginValue);
    const res = makeRes();

    await new Promise(resolve => {
        dbStub.sequelize.query = function (sql, opts) {
            capturedCalls.push({ sql: sql, opts: opts });
            resolve();
            return Promise.resolve([]);
        };
        appHandler.userSearch(req, res);
    });

    assert.ok(capturedCalls.length >= 1, 'sequelize.query must be called');
    const opts = capturedCalls[0].opts;

    assert.ok(
        opts && opts.replacements && typeof opts.replacements === 'object',
        'opts.replacements must be an object'
    );
    assert.strictEqual(
        opts.replacements.login,
        loginValue,
        'replacements.login must equal the supplied login value'
    );
});

testAsync('userSearch: model is passed to query options', async function () {
    resetStub([]);
    const req = makeReqWithFlash("anyuser");
    const res = makeRes();

    await new Promise(resolve => {
        dbStub.sequelize.query = function (sql, opts) {
            capturedCalls.push({ sql: sql, opts: opts });
            resolve();
            return Promise.resolve([]);
        };
        appHandler.userSearch(req, res);
    });

    const opts = capturedCalls[0].opts;
    assert.ok(opts && opts.model, 'opts.model must be set');
});

// ============================================================
// Group 2: SQL injection payloads must not escape the parameter slot
// ============================================================
console.log('\n-- SQL injection payloads stay in replacements, never in query string --');

const injectionPayloads = [
    { label: "tautology (OR 1=1)",       value: "' OR '1'='1" },
    { label: "comment terminator (--)",   value: "admin'--" },
    { label: "comment block (/* */)",     value: "admin'/*" },
    { label: "UNION SELECT payload",      value: "' UNION SELECT password,1 FROM Users--" },
    { label: "stacked statement (;DROP)", value: "'; DROP TABLE Users;--" },
    { label: "boolean AND false",         value: "' AND '1'='2" },
    { label: "null-byte injection",       value: "admin\x00' OR '1'='1" },
    { label: "nested quotes",             value: "''; SELECT * FROM Users--" },
];

injectionPayloads.forEach(function (payload) {
    testAsync('SQL injection payload passed as replacement, not concatenated: ' + payload.label, async function () {
        resetStub([]);
        const req = makeReqWithFlash(payload.value);
        const res = makeRes();

        await new Promise(resolve => {
            dbStub.sequelize.query = function (sql, opts) {
                capturedCalls.push({ sql: sql, opts: opts });
                resolve();
                return Promise.resolve([]);
            };
            appHandler.userSearch(req, res);
        });

        assert.ok(capturedCalls.length >= 1, 'sequelize.query must be called');
        const call = capturedCalls[0];

        // The SQL template must still be the safe parameterized form.
        assert.ok(
            call.sql.includes(':login'),
            'SQL must still use :login placeholder after injection attempt'
        );

        // Critical: the injected payload must NOT appear verbatim in the SQL string.
        assert.ok(
            !call.sql.includes("'"),
            'SQL string must not contain any single quotes (injection character) — got: ' + call.sql
        );

        // The payload must have been forwarded to replacements, not the SQL string.
        assert.strictEqual(
            call.opts.replacements.login,
            payload.value,
            'replacements.login must carry the (un-modified) payload value'
        );
    });
});

// ============================================================
// Group 3: Positive path — found user renders view correctly
// ============================================================
console.log('\n-- Positive path: found user rendered correctly --');

testAsync('userSearch: found user is rendered in app/usersearch view', async function () {
    const fakeUser = [{ name: 'Alice', id: 42 }];
    resetStub(fakeUser);
    const req = makeReqWithFlash('alice');
    const res = makeRes();

    await new Promise(resolve => {
        dbStub.sequelize.query = function (sql, opts) {
            return Promise.resolve(fakeUser).then(result => { resolve(); return result; });
        };
        appHandler.userSearch(req, res);
    });

    // Allow the then() chain to complete.
    await new Promise(r => setTimeout(r, 10));

    assert.strictEqual(res._rendered, 'app/usersearch', 'must render app/usersearch');
    assert.ok(res._locals && res._locals.output, 'locals.output must be set');
    assert.strictEqual(res._locals.output.user.name, 'Alice');
    assert.strictEqual(res._locals.output.user.id, 42);
});

// ============================================================
// Group 4: Negative path — user not found flashes warning
// ============================================================
console.log('\n-- Negative path: user not found triggers warning flash --');

testAsync('userSearch: empty result flashes warning and renders with null output', async function () {
    resetStub([]);
    const req = makeReqWithFlash('nobody');
    const flashes = [];
    req.flash = function (type, msg) { flashes.push({ type, msg }); };
    const res = makeRes();

    await new Promise(resolve => {
        dbStub.sequelize.query = function (sql, opts) {
            return Promise.resolve([]).then(result => { resolve(); return result; });
        };
        appHandler.userSearch(req, res);
    });

    await new Promise(r => setTimeout(r, 10));

    assert.strictEqual(res._rendered, 'app/usersearch', 'must still render app/usersearch');
    assert.strictEqual(res._locals.output, null, 'output must be null for not-found case');
    assert.ok(
        flashes.some(f => f.type === 'warning'),
        'a warning flash must be emitted for not-found'
    );
});

// ============================================================
// Group 5: Error path — database error is handled safely
// ============================================================
console.log('\n-- Error path: DB error produces generic flash, no internal detail --');

testAsync('userSearch: DB rejection flashes generic "Internal Error", does not expose details', async function () {
    const req = makeReqWithFlash('alice');
    const flashes = [];
    req.flash = function (type, msg) { flashes.push({ type, msg }); };
    const res = makeRes();

    await new Promise(resolve => {
        dbStub.sequelize.query = function (sql, opts) {
            return Promise.reject(new Error('DB connection refused — internal detail')).catch(err => {
                resolve();
                return Promise.reject(err);
            });
        };
        appHandler.userSearch(req, res);
    });

    await new Promise(r => setTimeout(r, 10));

    assert.strictEqual(res._rendered, 'app/usersearch', 'must render app/usersearch on error');
    assert.strictEqual(res._locals.output, null, 'output must be null on error');

    const dangerFlash = flashes.find(f => f.type === 'danger');
    assert.ok(dangerFlash, 'a danger flash must be emitted on DB error');

    // The flash message must NOT expose internal error details (information disclosure).
    assert.ok(
        !dangerFlash.msg.includes('connection refused') &&
        !dangerFlash.msg.includes('internal detail'),
        'danger flash must not expose raw DB error details — got: ' + dangerFlash.msg
    );
});

// ============================================================
// Run all async tests then print summary
// ============================================================
(async function runAll() {
    for (const t of asyncTests) {
        try {
            await t.fn();
            console.log('  PASS:', t.name);
            passed++;
        } catch (err) {
            console.error('  FAIL:', t.name);
            console.error('       ', err.message);
            failed++;
        }
    }

    console.log('\n--- Results ---');
    console.log('Passed:', passed);
    console.log('Failed:', failed);
    console.log('');

    if (failed > 0) {
        process.exitCode = 1;
    }
})();

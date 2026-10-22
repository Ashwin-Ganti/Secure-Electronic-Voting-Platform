const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const { join } = require('node:path');
const source = readFileSync(join(__dirname, '../../evp/static/js/receipt.js'), 'utf8');

function show(fragment) {
    const target = { textContent: 'No receipt' };
    const history = [];
    runInNewContext(source, {
        document: { getElementById: () => target },
        window: {
            location: { hash: fragment, pathname: '/voter/elections/1/confirmation', search: '' },
            history: { replaceState: (...args) => { history.push(args); } },
        },
        localStorage: new Proxy({}, { get() { throw Error('Receipt must not enter storage'); } }),
        sessionStorage: new Proxy({}, { get() { throw Error('Receipt must not enter storage'); } }),
    });
    return { target, history };
}

test('valid one-time receipt is rendered and removed from browser URL', () => {
    const code = 'ab'.repeat(16);
    const { target, history } = show('#receipt=' + code);
    assert.equal(target.textContent, code);
    assert.equal(history.length, 1);
    assert.equal(history[0][2], '/voter/elections/1/confirmation');
});

for (const code of ['<img src=x onerror=alert(1)>', 'AB'.repeat(16), 'a'.repeat(64), '']) {
    test(`invalid receipt fragment is cleared without rendering: ${code}`, () => {
        const { target, history } = show('#receipt=' + code);
        assert.equal(target.textContent, 'No receipt');
        assert.equal(history.length, 1);
    });
}

test('later confirmation without a receipt cannot recover one', () => {
    const { target, history } = show('');
    assert.equal(target.textContent, 'No receipt');
    assert.equal(history.length, 0);
});

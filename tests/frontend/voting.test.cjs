const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const { join } = require('node:path');
const source = readFileSync(join(__dirname, '../../evp/static/js/voting.js'), 'utf8');

function ballot(size, values = []) {
    const selects = Array.from({ length: size }, (_, index) => ({
        value: values[index] || '',
        options: ['', ...Array.from({ length: size }, (_, rank) => String(rank + 1))]
            .map(value => ({ value, disabled: false })),
        setCustomValidity(message) { this.error = message; },
    }));
    const events = {};
    const form = {
        querySelectorAll: () => selects,
        addEventListener: (name, callback) => { events[name] = callback; },
    };
    runInNewContext(source, {
        document: { getElementById: () => form },
        window: { addEventListener: (name, callback) => { events[name] = callback; } },
    });
    return { selects, events };
}

for (const size of [1, 2, 3, 7]) {
    test(`rank availability updates for ${size} candidates`, () => {
        const { selects, events } = ballot(size);
        assert.ok(selects.every(select => select.options.every(option => !option.disabled)));
        selects[0].value = '1';
        events.change();
        assert.equal(selects[0].options[1].disabled, false);
        for (const select of selects.slice(1)) {
            assert.equal(select.options[1].disabled, true);
            assert.equal(select.options[0].disabled, false);
        }
        selects[0].value = '';
        events.change();
        assert.ok(selects.every(select => !select.options[1].disabled));
        if (size > 1) {
            selects[1].value = '1';
            events.change();
            assert.equal(selects[0].options[1].disabled, true);
            assert.equal(selects[1].options[1].disabled, false);
        }
    });
}

test('restored duplicate ranks block validation until corrected', () => {
    const { selects, events } = ballot(3, ['1', '1', '3']);
    assert.match(selects[0].error, /unique/);
    assert.match(selects[1].error, /unique/);
    assert.equal(selects[2].error, '');
    selects[1].value = '2';
    events.change();
    assert.ok(selects.every(select => select.error === ''));
    // Back/forward navigation must refresh rank availability and validity too.
    selects[1].value = '1';
    events.pageshow();
    assert.match(selects[1].error, /unique/);
});

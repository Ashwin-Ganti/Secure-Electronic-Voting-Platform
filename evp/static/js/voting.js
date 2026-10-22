(() => {
    const form = document.getElementById('preferential-ballot');
    if (!form) return;
    const selects = [...form.querySelectorAll('select[name^="rank_"]')];

    function updateRanks() {
        const counts = new Map();
        for (const select of selects) {
            if (select.value) counts.set(select.value, (counts.get(select.value) || 0) + 1);
        }
        for (const select of selects) {
            for (const option of select.options) {
                option.disabled = option.value !== '' && option.value !== select.value && counts.has(option.value);
            }
            // Also handle duplicate values restored by the browser or returned after
            // a rejected POST. Server validation remains authoritative.
            select.setCustomValidity(counts.get(select.value) > 1
                ? 'Each preference must be unique. Choose a different rank.' : '');
        }
    }

    form.addEventListener('change', updateRanks);
    window.addEventListener('pageshow', updateRanks);
    updateRanks();
})();

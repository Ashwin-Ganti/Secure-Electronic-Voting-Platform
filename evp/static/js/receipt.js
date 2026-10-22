(() => {
    const target = document.getElementById('receipt-code');
    const fragment = window.location.hash;
    if (!target || !fragment.startsWith('#receipt=')) return;
    // Clear the temporary handoff before rendering. Do not persist a receipt in
    // local/session storage, cookies or a voter-specific server lookup.
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    const code = fragment.slice('#receipt='.length);
    if (/^[0-9a-f]{32}$/.test(code)) target.textContent = code;
})();

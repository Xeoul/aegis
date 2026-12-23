// Runs before the first paint: the saved theme, or the system's.
'use strict';
(() => {
    let saved = null;
    try { saved = localStorage.getItem('aegis-demo-theme'); } catch { /* storage unavailable */ }
    document.documentElement.dataset.theme = saved || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
})();

/**
 * Platform Capabilities page interactions.
 * Handles module tab switching between Core Detection Engines.
 */
window.switchTab = function (targetId) {
  var panels = document.querySelectorAll('.tab-panel');
  panels.forEach(function (p) {
    p.classList.add('hidden');
  });

  var activePanel = document.getElementById(targetId);
  if (activePanel) {
    activePanel.classList.remove('hidden');
  }

  var buttons = [
    { id: 'tab-btn-a', target: 'mod-a' },
    { id: 'tab-btn-b', target: 'mod-b' },
    { id: 'tab-btn-c', target: 'mod-c' },
    { id: 'tab-btn-d', target: 'mod-d' },
    { id: 'tab-btn-e', target: 'mod-e' }
  ];

  buttons.forEach(function (b) {
    var btnEl = document.getElementById(b.id);
    if (btnEl) {
      if (b.target === targetId) {
        btnEl.className =
          'px-space-md py-space-xs font-label-md text-label-md rounded bg-surface text-primary font-semibold shadow-sm transition-colors whitespace-nowrap flex items-center gap-space-xs';
      } else {
        btnEl.className =
          'px-space-md py-space-xs font-label-md text-label-md rounded text-on-surface-variant hover:text-on-surface hover:bg-surface/60 transition-colors whitespace-nowrap flex items-center gap-space-xs';
      }
    }
  });
};

document.addEventListener('DOMContentLoaded', () => {
  const defaultView = document.getElementById('populated-view');
  const emptyView = document.getElementById('empty-state-view');
  const btnDefault = document.getElementById('btn-state-default');
  const btnEmpty = document.getElementById('btn-state-empty');

  const scope5Class = document.getElementById('scope-5class');
  const scopeBinary = document.getElementById('scope-binary');

  function toggleState(mode) {
    if (!defaultView || !emptyView || !btnDefault || !btnEmpty) return;
    if (mode === 'empty') {
      defaultView.classList.add('hidden');
      emptyView.classList.remove('hidden');
      emptyView.classList.add('flex');

      btnEmpty.className =
        'px-2.5 py-1 text-label-sm rounded-[3px] bg-white text-[#101828] font-semibold border border-[#D9DEE5] transition-colors';
      btnDefault.className =
        'px-2.5 py-1 text-label-sm rounded-[3px] text-secondary hover:text-on-surface transition-colors';
    } else {
      emptyView.classList.add('hidden');
      emptyView.classList.remove('flex');
      defaultView.classList.remove('hidden');

      btnDefault.className =
        'px-2.5 py-1 text-label-sm rounded-[3px] bg-white text-[#101828] font-semibold border border-[#D9DEE5] transition-colors';
      btnEmpty.className =
        'px-2.5 py-1 text-label-sm rounded-[3px] text-secondary hover:text-on-surface transition-colors';
    }
  }

  function switchScope(scope) {
    if (!scope5Class || !scopeBinary) return;
    if (scope === 'binary') {
      scopeBinary.className =
        'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#101828] font-semibold transition-colors';
      scope5Class.className =
        'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#101828] transition-colors';
    } else {
      scope5Class.className =
        'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#101828] font-semibold transition-colors';
      scopeBinary.className =
        'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#101828] transition-colors';
    }
  }

  function toggleConfig() {
    const content = document.getElementById('config-content');
    const chevron = document.getElementById('config-chevron');
    if (!content || !chevron) return;
    if (content.classList.contains('hidden')) {
      content.classList.remove('hidden');
      chevron.style.transform = 'rotate(0deg)';
    } else {
      content.classList.add('hidden');
      chevron.style.transform = 'rotate(-90deg)';
    }
  }

  document.querySelectorAll('[data-models-state]').forEach((btn) => {
    btn.addEventListener('click', () => toggleState(btn.dataset.modelsState));
  });

  document.querySelectorAll('[data-models-scope]').forEach((btn) => {
    btn.addEventListener('click', () => switchScope(btn.dataset.modelsScope));
  });

  const btnToggleConfig = document.getElementById('btn-toggle-config');
  if (btnToggleConfig) btnToggleConfig.addEventListener('click', toggleConfig);

  const classSelect = document.getElementById('model-class-select');
  if (classSelect) {
    classSelect.addEventListener('change', () => {
      if (window.NidsUI) {
        window.NidsUI.showToast(`Per-class metrics view: ${classSelect.value}`);
      }
    });
  }
});

document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  const defaultView = document.getElementById('populated-view');
  const emptyView = document.getElementById('empty-state-view');
  const scope5Class = document.getElementById('scope-5class');
  const scopeBinary = document.getElementById('scope-binary');

  function showView(hasModels) {
    if (defaultView) defaultView.classList.toggle('hidden', !hasModels);
    if (emptyView) {
      emptyView.classList.toggle('hidden', hasModels);
      emptyView.classList.toggle('flex', !hasModels);
    }
  }

  function loadModels(scope) {
    window.NidsData.getModels(scope)
      .then((models) => {
        showView(Array.isArray(models) && models.length > 0);
      })
      .catch(() => {
        showView(false);
      });
  }

  function switchScope(scope) {
    if (scope5Class && scopeBinary) {
      const isBinary = scope === 'binary';
      scopeBinary.className = isBinary
        ? 'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#1F2937] font-semibold transition-colors'
        : 'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#1F2937] transition-colors';
      scope5Class.className = !isBinary
        ? 'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#1F2937] font-semibold transition-colors'
        : 'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#1F2937] transition-colors';
    }
    loadModels(scope);
  }

  function toggleConfig() {
    const content = document.getElementById('config-content');
    const chevron = document.getElementById('config-chevron');
    if (!content || !chevron) return;
    const isHidden = content.classList.contains('hidden');
    content.classList.toggle('hidden', !isHidden);
    chevron.style.transform = isHidden ? 'rotate(0deg)' : 'rotate(-90deg)';
  }

  document.querySelectorAll('[data-models-scope]').forEach((btn) => {
    btn.addEventListener('click', () => switchScope(btn.dataset.modelsScope));
  });

  const btnToggleConfig = document.getElementById('btn-toggle-config');
  if (btnToggleConfig) btnToggleConfig.addEventListener('click', toggleConfig);

  const btnRetry = document.getElementById('btn-retry-models');
  if (btnRetry) btnRetry.addEventListener('click', () => loadModels('5class'));

  const classSelect = document.getElementById('model-class-select');
  if (classSelect) {
    classSelect.addEventListener('change', () => {
      if (window.NidsUI) {
        window.NidsUI.showToast('Per-class metrics view: ' + classSelect.value + ' (Pending training)');
      }
    });
  }

  loadModels('5class');
});

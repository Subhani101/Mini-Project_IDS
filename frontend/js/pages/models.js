/**
 * Models & Evaluation page interactions.
 * Loads model metrics & confusion matrix via NidsApi.getModels and allows Admin-only active model switching.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = window.NidsAuth && window.NidsAuth.isAdmin();
  var defaultView = document.getElementById('populated-view');
  var emptyView = document.getElementById('empty-state-view');
  var scope5Class = document.getElementById('scope-5class');
  var scopeBinary = document.getElementById('scope-binary');

  function showView(hasModels) {
    if (defaultView) defaultView.classList.toggle('hidden', !hasModels);
    if (emptyView) {
      emptyView.classList.toggle('hidden', hasModels);
      emptyView.classList.toggle('flex', !hasModels);
    }
  }

  function loadModels() {
    window.NidsApi.getModels().then(function (res) {
      var list = res && res.ok && res.data && Array.isArray(res.data.models) ? res.data.models : [];
      showView(list.length > 0);
    }).catch(function () {
      showView(false);
    });
  }

  function switchScope(scope) {
    if (scope5Class && scopeBinary) {
      var isBinary = scope === 'binary';
      scopeBinary.className = isBinary
        ? 'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#1F2937] font-semibold transition-colors'
        : 'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#1F2937] transition-colors';
      scope5Class.className = !isBinary
        ? 'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#1F2937] font-semibold transition-colors'
        : 'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#1F2937] transition-colors';
    }
    loadModels();
  }

  function toggleConfig() {
    var content = document.getElementById('config-content');
    var chevron = document.getElementById('config-chevron');
    if (!content || !chevron) return;
    var isHidden = content.classList.contains('hidden');
    content.classList.toggle('hidden', !isHidden);
    chevron.style.transform = isHidden ? 'rotate(0deg)' : 'rotate(-90deg)';
  }

  document.querySelectorAll('[data-models-scope]').forEach(function (btn) {
    btn.addEventListener('click', function () { switchScope(btn.dataset.modelsScope); });
  });

  var btnToggleConfig = document.getElementById('btn-toggle-config');
  if (btnToggleConfig) btnToggleConfig.addEventListener('click', toggleConfig);

  var btnRetry = document.getElementById('btn-retry-models');
  if (btnRetry) btnRetry.addEventListener('click', loadModels);

  var classSelect = document.getElementById('model-class-select');
  if (classSelect) {
    classSelect.addEventListener('change', function () {
      if (window.NidsUI) {
        window.NidsUI.showToast('Per-class metrics view: ' + classSelect.value + ' (Sample data)', 'info');
      }
    });
  }

  document.querySelectorAll('[data-set-active-model]').forEach(function (btn) {
    if (!isAdmin) {
      btn.classList.add('hidden');
      return;
    }
    btn.addEventListener('click', function () {
      var modelId = btn.dataset.setActiveModel;
      window.NidsApi.setActiveModel(modelId).then(function (r) {
        if (r && r.ok && window.NidsUI) {
          window.NidsUI.showToast('Active model switched to ' + modelId + '.', 'success');
        }
      });
    });
  });

  loadModels();
});

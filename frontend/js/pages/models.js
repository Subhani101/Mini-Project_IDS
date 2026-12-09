/**
 * Models & Evaluation page interactions.
 * Displays trained ML/DL benchmarks (5-class / binary), artifacts, and Admin model activation.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var el = window.NidsUI.el;
  var populatedView = document.getElementById('populated-view');
  var loadingView = document.getElementById('models-loading-view');
  var emptyView = document.getElementById('empty-state-view');
  var errorBanner = document.getElementById('models-error-banner');
  var errorText = document.getElementById('models-error-text');

  var headerBadge = document.getElementById('models-header-badge');
  var statusNote = document.getElementById('models-status-note');
  var tbody = document.getElementById('models-table-body');
  var activeBadge = document.getElementById('models-active-badge');
  var detailName = document.getElementById('detail-model-name');
  var detailFamily = document.getElementById('detail-model-family');
  var detailStatus = document.getElementById('detail-model-status');
  var detailDesc = document.getElementById('detail-model-desc');
  var detailDataset = document.getElementById('detail-model-dataset');
  var detailTrained = document.getElementById('detail-model-trained');
  var detailMetrics = document.getElementById('detail-model-metrics');
  var detailPerClass = document.getElementById('detail-model-perclass');
  var detailExplainer = document.getElementById('detail-model-explainer');
  var activateBtn = document.getElementById('btn-activate-model');
  var datasetsWrap = document.getElementById('models-datasets-wrap');
  var artifactsWrap = document.getElementById('models-artifacts-wrap');
  var scope5Btn = document.getElementById('scope-5class');
  var scopeBinBtn = document.getElementById('scope-binary');

  var state = {
    models: [],
    datasets: [],
    trainedArtifacts: [],
    activeModelId: 'rule-based',
    detectorStatus: 'no_detector_loaded',
    selectedModelId: null,
    scope: '5-class',
  };

  function setViewState(view) {
    if (loadingView) loadingView.classList.toggle('hidden', view !== 'loading');
    if (populatedView) {
      populatedView.classList.toggle('hidden', view !== 'loaded');
      populatedView.classList.toggle('flex', view === 'loaded');
    }
    if (emptyView) {
      emptyView.classList.toggle('hidden', view !== 'empty');
      emptyView.classList.toggle('flex', view === 'empty');
    }
  }

  function showError(msg) {
    if (!errorBanner || !errorText) return;
    if (msg) {
      errorText.textContent = msg;
      errorBanner.classList.remove('hidden');
      errorBanner.classList.add('flex');
    } else {
      errorBanner.classList.add('hidden');
      errorBanner.classList.remove('flex');
    }
  }

  function fmtPct(v) {
    return v != null ? (Number(v) * 100).toFixed(2) + '%' : '—';
  }

  function scopedMetricsFor(m) {
    if (state.scope === 'binary' && m.binaryMetrics) {
      return {
        accuracy: m.binaryMetrics.accuracy,
        macroF1: m.binaryMetrics.macroF1,
        fpr: m.binaryMetrics.fpr,
        perClassF1: null,
      };
    }
    return {
      accuracy: m.accuracy,
      macroF1: m.macroF1 != null ? m.macroF1 : m.f1,
      fpr: null,
      perClassF1: m.perClassF1 || null,
    };
  }

  function renderDetailMetrics(m) {
    if (detailMetrics) {
      detailMetrics.textContent = '';
      var sm = scopedMetricsFor(m);
      var cards = [
        { label: state.scope === 'binary' ? 'Binary Accuracy' : '5-Class Accuracy', val: fmtPct(sm.accuracy) },
        { label: 'Macro F1', val: fmtPct(sm.macroF1) },
        {
          label: state.scope === 'binary' ? 'False Positive Rate' : '5-Fold CV Acc',
          val: state.scope === 'binary'
            ? fmtPct(sm.fpr)
            : (m.cvMetrics ? fmtPct(m.cvMetrics.accuracy) : '—'),
        },
      ];
      cards.forEach(function (c) {
        detailMetrics.appendChild(
          el('div', { className: 'p-2.5 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC]' }, [
            el('span', { className: 'text-[10px] uppercase tracking-wider text-[#64748B] block', text: c.label }),
            el('span', { className: 'font-mono font-semibold text-[#101828]', text: c.val }),
          ])
        );
      });
    }

    if (detailPerClass) {
      detailPerClass.textContent = '';
      if (state.scope === '5-class' && m.perClassF1) {
        Object.keys(m.perClassF1).forEach(function (cls) {
          detailPerClass.appendChild(
            el('span', {
              className: 'px-2 py-0.5 rounded-[3px] bg-[#F2F4F7] border border-[#E4E7EC] font-mono text-[#334155]',
              text: cls + ' F1: ' + fmtPct(m.perClassF1[cls]),
            })
          );
        });
      }
    }

    if (detailExplainer) {
      detailExplainer.textContent = 'Attribution: ' + (m.explainer || 'Rule-based');
    }

    if (activateBtn) {
      var canActivate = isAdmin && m.trained && state.activeModelId !== m.id;
      activateBtn.classList.toggle('hidden', !isAdmin || !m.trained);
      activateBtn.disabled = !canActivate;
      activateBtn.textContent = state.activeModelId === m.id ? 'Currently Active' : 'Set Active Engine';
      activateBtn.classList.toggle('opacity-50', state.activeModelId === m.id);
    }
  }

  function selectModel(modelId) {
    var found = state.models.find(function (m) { return m.id === modelId; }) || state.models[0];
    if (!found) return;
    state.selectedModelId = found.id;

    if (detailName) detailName.textContent = found.name || found.id;
    if (detailFamily) detailFamily.textContent = found.family || '—';
    if (detailStatus) {
      detailStatus.textContent = found.status || 'Planned (Not Trained)';
      detailStatus.className = found.trained ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-medium';
    }
    if (detailDesc) detailDesc.textContent = found.description || '';
    if (detailDataset) detailDataset.textContent = found.dataset || 'NSL-KDD';
    if (detailTrained) detailTrained.textContent = found.trained ? 'Loaded & Ready' : 'Not trained yet';

    renderDetailMetrics(found);
    renderTable();
  }

  function renderTable() {
    if (!tbody) return;
    tbody.textContent = '';
    state.models.forEach(function (m) {
      var isSelected = m.id === state.selectedModelId;
      var isActive = m.id === state.activeModelId;
      var sm = scopedMetricsFor(m);
      var tr = el('tr', {
        className: 'h-10 cursor-pointer transition-colors ' + (isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'),
        onClick: function () { selectModel(m.id); },
      }, [
        el('td', { className: 'px-4 py-2 font-medium text-[#101828]' }, [
          el('span', { text: m.name }),
          isActive ? el('span', { className: 'ml-2 px-1.5 py-0.5 text-[10px] font-semibold rounded-[3px] bg-[#ECFDF3] text-[#027A48] border border-[#A7F3D0]', text: 'Active' }) : null,
        ]),
        el('td', { className: 'px-4 py-2 text-[#475467]', text: m.family || '—' }),
        el('td', { className: 'px-4 py-2' }, [
          el('span', {
            className: m.trained ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-medium',
            text: m.status || 'Planned (Not Trained)',
          }),
        ]),
        el('td', { className: 'px-4 py-2 font-mono text-[12px] text-[#475467]', text: m.dataset || 'NSL-KDD' }),
        el('td', { className: 'px-4 py-2 text-right font-mono', text: fmtPct(sm.accuracy) }),
        el('td', { className: 'px-4 py-2 text-right' }, [
          el('button', {
            type: 'button',
            className: 'text-[12px] font-medium text-[#1D4ED8] hover:underline',
            text: isSelected ? 'Selected' : 'Inspect',
            onClick: function (ev) {
              ev.stopPropagation();
              selectModel(m.id);
            },
          }),
        ]),
      ]);
      tbody.appendChild(tr);
    });
  }

  function renderDatasetsAndArtifacts() {
    if (datasetsWrap) {
      datasetsWrap.textContent = '';
      if (!state.datasets.length) {
        datasetsWrap.appendChild(el('p', { className: 'text-[#64748B]', text: 'No dataset metadata available.' }));
      } else {
        state.datasets.forEach(function (ds) {
          datasetsWrap.appendChild(el('div', { className: 'p-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC]' }, [
            el('div', { className: 'flex items-center justify-between gap-2' }, [
              el('span', { className: 'font-semibold text-[#101828]', text: ds.name }),
              el('span', { className: 'nids-badge nids-badge-info', text: ds.status || 'Benchmark' }),
            ]),
            el('p', { className: 'text-[12px] text-[#475467] mt-1 font-mono', text: (ds.features || 41) + ' features · Classes: ' + (ds.classes || []).join(', ') }),
          ]));
        });
      }
    }

    if (artifactsWrap) {
      artifactsWrap.textContent = '';
      if (!state.trainedArtifacts.length) {
        artifactsWrap.appendChild(el('p', { className: 'text-[#64748B]', text: 'Trained artifacts: None (0 files).' }));
      } else {
        artifactsWrap.appendChild(el('p', { className: 'font-medium text-[#101828] mb-1', text: 'Trained artifacts found (' + state.trainedArtifacts.length + '):' }));
        state.trainedArtifacts.forEach(function (a) {
          var loc = a.location ? '[' + a.location + '] ' : '';
          artifactsWrap.appendChild(el('div', { className: 'font-mono text-[12px] text-[#334155]', text: loc + a.name + ' (' + a.sizeBytes.toLocaleString('en-US') + ' bytes)' }));
        });
      }
    }
  }

  function updateScopeButtons() {
    if (scope5Btn) {
      scope5Btn.className = state.scope === '5-class'
        ? 'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#101828] font-semibold transition-colors'
        : 'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#101828] transition-colors';
    }
    if (scopeBinBtn) {
      scopeBinBtn.className = state.scope === 'binary'
        ? 'h-full px-3.5 rounded-[4px] font-label-md bg-[#F4F6F8] text-[#101828] font-semibold transition-colors'
        : 'h-full px-3.5 rounded-[4px] font-label-md text-secondary hover:text-[#101828] transition-colors';
    }
  }

  function loadModels() {
    showError(null);
    if (!state.models.length) {
      setViewState('loading');
    }
    window.NidsApi.getModels().then(function (res) {
      if (!res || !res.ok || !res.data || !Array.isArray(res.data.models)) {
        showError((res && res.error) || 'Failed to retrieve model information from backend.');
        if (!state.models.length) setViewState('empty');
        return;
      }
      state.models = res.data.models;
      state.datasets = Array.isArray(res.data.datasets) ? res.data.datasets : [];
      state.trainedArtifacts = Array.isArray(res.data.trainedArtifacts) ? res.data.trainedArtifacts : [];
      state.activeModelId = res.data.activeModelId || 'rule-based';
      state.detectorStatus = res.data.detectorStatus || 'no_detector_loaded';

      var trainedCount = state.models.filter(function (m) { return !!m.trained; }).length;
      if (headerBadge) {
        headerBadge.textContent = trainedCount > 0 ? (trainedCount + ' / ' + state.models.length + ' Models Ready') : 'Rule-based Mode';
      }
      if (activeBadge) activeBadge.textContent = 'Active engine: ' + state.activeModelId;
      if (statusNote) {
        if (trainedCount > 0) {
          statusNote.className = 'p-3.5 bg-[#ECFDF3] border border-[#A7F3D0] rounded-[6px] text-[13px] text-[#027A48]';
          statusNote.textContent = 'ML Pipeline Active: ' + trainedCount + ' trained NSL-KDD models loaded from ml/models/ (' + state.trainedArtifacts.length + ' artifact files). Active live/default detector: ' + state.activeModelId + '.';
        } else {
          statusNote.className = 'p-3.5 bg-[#EFF6FF] border border-[#BFDBFE] rounded-[6px] text-[13px] text-[#1E3A8A]';
          statusNote.textContent = 'Live network monitoring falls back to the explainable rule-based engine until trained artifacts are present.';
        }
      }

      if (!state.models.length) {
        setViewState('empty');
        return;
      }

      setViewState('loaded');
      renderDatasetsAndArtifacts();
      selectModel(state.selectedModelId || state.activeModelId || state.models[0].id);
    }).catch(function () {
      showError('Network error while retrieving model information.');
      if (!state.models.length) setViewState('empty');
    });
  }

  if (scope5Btn) {
    scope5Btn.addEventListener('click', function () {
      state.scope = '5-class';
      updateScopeButtons();
      selectModel(state.selectedModelId);
    });
  }
  if (scopeBinBtn) {
    scopeBinBtn.addEventListener('click', function () {
      state.scope = 'binary';
      updateScopeButtons();
      selectModel(state.selectedModelId);
    });
  }

  if (activateBtn) {
    activateBtn.addEventListener('click', function () {
      if (!state.selectedModelId || !isAdmin) return;
      activateBtn.disabled = true;
      window.NidsApi.setActiveModel(state.selectedModelId).then(function (res) {
        if (!res || !res.ok) {
          window.NidsUI.showToast((res && res.error) || 'Failed to activate model.', 'error');
          activateBtn.disabled = false;
          return;
        }
        window.NidsUI.showToast('Active ML engine switched to ' + res.data.activeModelId, 'success');
        loadModels();
      });
    });
  }

  var btnRetry = document.getElementById('btn-retry-models');
  var btnRetryBanner = document.getElementById('btn-retry-models-banner');
  if (btnRetry) btnRetry.addEventListener('click', loadModels);
  if (btnRetryBanner) btnRetryBanner.addEventListener('click', loadModels);

  updateScopeButtons();
  loadModels();
});

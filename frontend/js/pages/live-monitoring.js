/**
 * Live Network Monitoring page logic (real backend data only).
 * Displays compact traffic counters, paginated Recent Captured Flows table,
 * row-click flow details, and clean user-friendly error states.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var el = window.NidsUI.el;

  var alertBanner = document.getElementById('mon-alert-banner');
  var alertBannerText = document.getElementById('mon-alert-banner-text');
  var skeletonEl = document.getElementById('mon-loading-skeleton');
  var mainEl = document.getElementById('mon-main-content');

  var statusPill = document.getElementById('mon-status-pill');
  var statusIcon = document.getElementById('mon-status-icon');
  var statusText = document.getElementById('mon-status-text');
  var ifaceText = document.getElementById('mon-iface-text');
  var settingsLink = document.getElementById('mon-settings-link');

  var adminControls = document.getElementById('mon-admin-controls');
  var analystNote = document.getElementById('mon-analyst-note');
  var startBtn = document.getElementById('mon-start-btn');
  var stopBtn = document.getElementById('mon-stop-btn');
  var uptimeEl = document.getElementById('mon-uptime');
  var lastUpdateEl = document.getElementById('mon-last-update');
  var connDot = document.getElementById('mon-conn-dot');
  var connText = document.getElementById('mon-conn-text');

  var pauseBtn = document.getElementById('mon-pause-btn');
  var filterIp = document.getElementById('flow-filter-ip');
  var filterProto = document.getElementById('flow-filter-proto');
  var flowsTbody = document.getElementById('mon-flows-tbody');
  var flowsEmpty = document.getElementById('mon-flows-empty');
  var flowsCountLabel = document.getElementById('mon-flows-count-label');
  var prevBtn = document.getElementById('mon-flows-prev');
  var nextBtn = document.getElementById('mon-flows-next');
  var pageInfo = document.getElementById('mon-flows-page-info');

  var flowModal = document.getElementById('mon-flow-modal');
  var flowModalBody = document.getElementById('mon-flow-modal-body');

  if (adminControls) adminControls.classList.toggle('hidden', !isAdmin);
  if (analystNote) analystNote.classList.toggle('hidden', isAdmin);
  if (settingsLink) settingsLink.classList.toggle('hidden', !isAdmin);

  var currentStatus = null;
  var flowsBuffer = [];
  var totalFlows = 0;
  var currentPage = 1;
  var perPage = 20;
  var tablePaused = false;
  var waitingAction = false;
  var backendUnreachable = false;
  var streamHandle = null;
  var filterTimer = null;

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    var h = String(Math.floor(s / 3600)).padStart(2, '0');
    var m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    var rem = String(s % 60).padStart(2, '0');
    return h + ':' + m + ':' + rem;
  }

  function formatTimeOnly(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso).slice(11, 19) || '—';
    return String(d.getHours()).padStart(2, '0') + ':' +
      String(d.getMinutes()).padStart(2, '0') + ':' +
      String(d.getSeconds()).padStart(2, '0');
  }

  function setButtonLoading(btn, isLoading, label) {
    if (!btn) return;
    btn.textContent = '';
    if (isLoading) btn.appendChild(el('span', { className: 'nids-btn-spinner', 'aria-hidden': 'true' }));
    btn.appendChild(el('span', { text: label }));
  }

  function showErrorBanner(msg) {
    if (!alertBanner || !alertBannerText) return;
    if (msg) {
      alertBannerText.textContent = msg;
      alertBanner.classList.remove('hidden');
    } else {
      alertBanner.classList.add('hidden');
    }
  }

  function markBackendUnreachable() {
    backendUnreachable = true;
    showErrorBanner('Monitoring service is currently unavailable. Please verify the backend is running.');
    if (statusPill) statusPill.className = 'nids-status-pill nids-status-pill--error';
    if (statusIcon) statusIcon.textContent = '✕';
    if (statusText) statusText.textContent = 'Unavailable';
    if (connDot) connDot.className = 'w-2 h-2 rounded-full bg-[#B42318]';
    if (connText) connText.textContent = 'Disconnected';
    if (startBtn) startBtn.disabled = true;
    if (stopBtn) stopBtn.disabled = true;
  }

  function renderStatus(st) {
    if (!st || typeof st !== 'object') return;
    backendUnreachable = false;
    currentStatus = st;
    var state = st.state || st.monitoring || 'stopped';
    var isRunning = state === 'running' || state === 'starting';

    var pillLabel = 'Stopped';
    var pillCls = 'nids-status-pill';
    var iconSym = '■';
    if (state === 'running') {
      pillLabel = 'Monitoring active';
      pillCls = 'nids-status-pill nids-status-pill--monitoring';
      iconSym = '●';
    } else if (state === 'starting') {
      pillLabel = 'Starting';
      pillCls = 'nids-status-pill nids-status-pill--starting';
      iconSym = '●';
    } else if (state === 'error') {
      pillLabel = 'Capture unavailable';
      pillCls = 'nids-status-pill nids-status-pill--error';
      iconSym = '✕';
    }

    if (statusPill) statusPill.className = pillCls;
    if (statusIcon) statusIcon.textContent = iconSym;
    if (statusText) statusText.textContent = pillLabel;

    if (ifaceText) {
      var ipPart = st.interface_ip ? (' – ' + st.interface_ip) : '';
      ifaceText.textContent = (st.interface || 'None') + ipPart;
    }

    if (state === 'error') {
      showErrorBanner('Packet capture could not start on the selected interface. Check capture privileges and interface settings.');
    } else {
      showErrorBanner(null);
    }

    if (startBtn && !waitingAction) {
      startBtn.disabled = isRunning;
      setButtonLoading(startBtn, false, 'Start Monitoring');
    }
    if (stopBtn && !waitingAction) {
      stopBtn.disabled = !isRunning;
      setButtonLoading(stopBtn, false, 'Stop Monitoring');
    }

    if (uptimeEl) uptimeEl.textContent = isRunning ? formatDuration(st.uptime_s) : '00:00:00';
    if (lastUpdateEl) lastUpdateEl.textContent = st.last_heartbeat ? formatTimeOnly(st.last_heartbeat) : '—';

    var setNum = function (id, val) {
      var node = document.getElementById(id);
      if (node) node.textContent = Number(val || 0).toLocaleString('en-US');
    };
    setNum('kpi-mon-packets', st.packets);
    setNum('kpi-mon-flows', st.flows);
    setNum('kpi-mon-allowed', st.allowed_flows);
    setNum('kpi-mon-alerts', st.alerts);
  }

  function openFlowDetails(f) {
    if (!flowModal || !flowModalBody || !f) return;
    flowModalBody.textContent = '';
    var pairs = [
      ['Flow ID', f.id || '—'],
      ['Captured Time', f.time || '—'],
      ['Source', (f.src_ip || '—') + ':' + (f.src_port || 0)],
      ['Destination', (f.dst_ip || '—') + ':' + (f.dst_port || 0)],
      ['Protocol', String(f.protocol || 'TCP').toUpperCase()],
      ['Service / Flag', (f.service || '-') + ' / ' + (f.flag || '-')],
      ['Packets', Number(f.packets || 0).toLocaleString('en-US')],
      ['Bytes', Number(f.bytes || 0).toLocaleString('en-US')],
      ['Duration', Number(f.duration_s || 0).toFixed(2) + ' s'],
      ['Classification', f.prediction || 'Unclassified'],
    ];
    pairs.forEach(function (item) {
      var wrap = el('div', { className: 'border-b border-[#F2F4F7] pb-1.5' }, [
        el('dt', { className: 'text-[11px] uppercase tracking-wide text-[#64748B]', text: item[0] }),
        el('dd', { className: 'font-mono text-[#101828] mt-0.5 break-all', text: item[1] }),
      ]);
      flowModalBody.appendChild(wrap);
    });
    flowModal.classList.remove('hidden');
  }

  function closeFlowDetails() {
    if (flowModal) flowModal.classList.add('hidden');
  }

  document.querySelectorAll('[data-close-flow-modal]').forEach(function (node) {
    node.addEventListener('click', closeFlowDetails);
  });

  function buildFlowRow(f) {
    var tr = el('tr', {
      className: 'nids-flow-row-quiet cursor-pointer hover:bg-[#F8FAFC]',
      'data-flow-id': f.id || '',
      onClick: function () { openFlowDetails(f); },
    }, [
      el('td', { className: 'nids-mono whitespace-nowrap', text: formatTimeOnly(f.time) }),
      el('td', { className: 'nids-mono whitespace-nowrap font-medium text-[#101828]', text: f.src_ip || '—' }),
      el('td', { className: 'nids-mono whitespace-nowrap text-[#101828]', text: f.dst_ip || '—' }),
      el('td', { className: 'whitespace-nowrap', text: String(f.protocol || 'TCP').toUpperCase() }),
      el('td', { className: 'nids-mono whitespace-nowrap', text: (f.src_port || 0) + ' → ' + (f.dst_port || 0) }),
      el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.packets || 0).toLocaleString('en-US') }),
      el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.bytes || 0).toLocaleString('en-US') }),
      el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.duration_s || 0).toFixed(2) + ' s' }),
      el('td', { className: 'nids-mono whitespace-nowrap', text: (f.service || '-') + ' / ' + (f.flag || '-') }),
      el('td', { className: 'whitespace-nowrap', text: f.prediction || '—' }),
    ]);
    return tr;
  }

  function renderFlowsTable() {
    if (!flowsTbody) return;
    var totalPages = Math.max(1, Math.ceil(totalFlows / perPage));
    if (currentPage > totalPages) currentPage = totalPages;

    if (flowsCountLabel) {
      flowsCountLabel.textContent = totalFlows + ' flow' + (totalFlows === 1 ? '' : 's');
    }
    if (pageInfo) pageInfo.textContent = 'Page ' + currentPage + ' of ' + totalPages;
    if (prevBtn) prevBtn.disabled = currentPage <= 1;
    if (nextBtn) nextBtn.disabled = currentPage >= totalPages;
    if (flowsEmpty) flowsEmpty.classList.toggle('hidden', flowsBuffer.length > 0);

    var existingKeys = Array.prototype.map.call(flowsTbody.children, function (tr) {
      return tr.getAttribute('data-flow-id') || '';
    });
    var nextKeys = flowsBuffer.map(function (f) { return String(f.id || ''); });

    if (existingKeys.length === nextKeys.length && existingKeys.every(function (k, i) { return k === nextKeys[i]; })) {
      return;
    }

    flowsTbody.textContent = '';
    flowsBuffer.forEach(function (f) {
      flowsTbody.appendChild(buildFlowRow(f));
    });
  }

  function fetchFlowsPage() {
    var ipVal = filterIp ? filterIp.value.trim() : '';
    var protoVal = filterProto ? filterProto.value : 'all';
    return window.NidsApi.getMonitorFlows({
      page: currentPage,
      perPage: perPage,
      ip: ipVal,
      protocol: protoVal,
    }).then(function (res) {
      if (!res || !res.ok || !res.data) {
        if (res && !res.status) markBackendUnreachable();
        return;
      }
      if (Array.isArray(res.data)) {
        flowsBuffer = res.data.slice(0, perPage);
        totalFlows = res.data.length;
      } else {
        flowsBuffer = Array.isArray(res.data.flows) ? res.data.flows : [];
        totalFlows = Number(res.data.total || flowsBuffer.length);
      }
      renderFlowsTable();
    });
  }

  function handleFlows(batch, replaceAll) {
    if (tablePaused) return;
    if (replaceAll) {
      if (Array.isArray(batch)) {
        flowsBuffer = batch.slice(0, perPage);
        totalFlows = batch.length;
      } else if (batch && Array.isArray(batch.flows)) {
        flowsBuffer = batch.flows;
        totalFlows = Number(batch.total || flowsBuffer.length);
      }
      renderFlowsTable();
      return;
    }
    if (currentPage === 1 && Array.isArray(batch) && batch.length) {
      fetchFlowsPage();
    }
  }

  if (startBtn) {
    startBtn.addEventListener('click', function () {
      if (!isAdmin || !currentStatus) return;
      window.NidsApi.getMonitorStatus().then(function (latest) {
        var st = (latest && latest.ok && latest.data) ? latest.data : currentStatus;
        renderStatus(st);
        var ifaceLabel = (st.interface || 'Selected interface') + (st.interface_ip ? (' (' + st.interface_ip + ')') : '');
        window.NidsUI.openModal({
          title: 'Start Live Monitoring',
          body: 'Capture real packet headers on ' + ifaceLabel + '?',
          confirmLabel: 'Start Monitoring',
          onConfirm: function () {
            waitingAction = true;
            startBtn.disabled = true;
            setButtonLoading(startBtn, true, 'Starting...');
            window.NidsApi.startMonitoring({}).then(function (res) {
              waitingAction = false;
              if (!res || !res.ok) {
                showErrorBanner('Unable to start monitoring on the selected interface.');
                window.NidsUI.showToast('Unable to start monitoring.', 'error');
                renderStatus(st);
                return;
              }
              currentPage = 1;
              flowsBuffer = [];
              totalFlows = 0;
              renderFlowsTable();
              renderStatus(res.data);
              window.NidsUI.showToast('Monitoring started on ' + res.data.interface, 'success');
            });
          },
        });
      });
    });
  }

  if (stopBtn) {
    stopBtn.addEventListener('click', function () {
      if (!isAdmin) return;
      waitingAction = true;
      stopBtn.disabled = true;
      setButtonLoading(stopBtn, true, 'Stopping...');
      window.NidsApi.stopMonitoring().then(function (res) {
        waitingAction = false;
        if (!res || !res.ok) {
          showErrorBanner('Unable to stop monitoring cleanly.');
          renderStatus(currentStatus);
          return;
        }
        renderStatus(res.data);
        window.NidsUI.showToast('Monitoring stopped.', 'info');
      });
    });
  }

  if (pauseBtn) {
    pauseBtn.addEventListener('click', function () {
      tablePaused = !tablePaused;
      pauseBtn.textContent = tablePaused ? 'Resume table' : 'Pause table';
      if (!tablePaused) fetchFlowsPage();
    });
  }

  if (filterIp) {
    filterIp.addEventListener('input', function () {
      if (filterTimer) clearTimeout(filterTimer);
      filterTimer = setTimeout(function () {
        currentPage = 1;
        fetchFlowsPage();
      }, 200);
    });
  }
  if (filterProto) {
    filterProto.addEventListener('change', function () {
      currentPage = 1;
      fetchFlowsPage();
    });
  }
  if (prevBtn) {
    prevBtn.addEventListener('click', function () {
      if (currentPage > 1) {
        currentPage -= 1;
        fetchFlowsPage();
      }
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', function () {
      var totalPages = Math.max(1, Math.ceil(totalFlows / perPage));
      if (currentPage < totalPages) {
        currentPage += 1;
        fetchFlowsPage();
      }
    });
  }

  function onKeydown(ev) {
    if (ev.key === 'Escape') closeFlowDetails();
  }
  document.addEventListener('keydown', onKeydown);

  Promise.all([
    window.NidsApi.getHealth(),
    window.NidsApi.getMonitorStatus(),
    window.NidsApi.getMonitorFlows({ page: currentPage, perPage: perPage }),
  ]).then(function (results) {
    if (skeletonEl) skeletonEl.classList.add('hidden');
    if (mainEl) mainEl.classList.remove('hidden');

    var healthRes = results[0];
    var stRes = results[1];
    var flRes = results[2];

    if (!healthRes || !healthRes.ok) {
      markBackendUnreachable();
    } else if (stRes && stRes.ok && stRes.data) {
      renderStatus(stRes.data);
    } else {
      markBackendUnreachable();
    }

    if (flRes && flRes.ok && flRes.data) {
      handleFlows(flRes.data, true);
    } else {
      renderFlowsTable();
    }

    streamHandle = window.NidsApi.openMonitorStream({
      onConnectionChange: function (mode) {
        if (!connText || !connDot || backendUnreachable) return;
        connText.textContent = mode === 'polling' ? 'Polling every 2 s' : 'Live updates connected';
        connDot.className = mode === 'polling' ? 'w-2 h-2 rounded-full bg-[#B54708]' : 'w-2 h-2 rounded-full bg-[#027A48]';
      },
      onStatus: function (st) { renderStatus(st); },
      onFlows: function (batch, replaceAll) { handleFlows(batch, replaceAll); },
      onError: function () {
        markBackendUnreachable();
      },
    });
  });

  function cleanup() {
    if (filterTimer) { clearTimeout(filterTimer); filterTimer = null; }
    document.removeEventListener('keydown', onKeydown);
    if (streamHandle && typeof streamHandle.close === 'function') {
      streamHandle.close();
      streamHandle = null;
    }
  }
  window.addEventListener('beforeunload', cleanup);
  window.addEventListener('pagehide', cleanup);
});

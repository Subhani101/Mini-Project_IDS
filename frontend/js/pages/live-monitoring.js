/**
 * Live Network Monitoring page logic.
 * Connects via NidsApi.openMonitorStream (EventSource with 2s polling fallback / simulation).
 * Uses NidsUI.el and textContent only (no innerHTML with untrusted data).
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var useMock = !!(window.NidsConfig && window.NidsConfig.USE_MOCK);

  var el = window.NidsUI.el;
  var simBanner = document.getElementById('mon-sim-banner');
  var alertBanner = document.getElementById('mon-alert-banner');
  var alertBannerText = document.getElementById('mon-alert-banner-text');
  var skeletonEl = document.getElementById('mon-loading-skeleton');
  var mainEl = document.getElementById('mon-main-content');

  var statusPill = document.getElementById('mon-status-pill');
  var statusIcon = document.getElementById('mon-status-icon');
  var statusText = document.getElementById('mon-status-text');
  var ifaceText = document.getElementById('mon-iface-text');
  var settingsLink = document.getElementById('mon-settings-link');
  var modeBadge = document.getElementById('mon-mode-badge');

  var adminControls = document.getElementById('mon-admin-controls');
  var analystNote = document.getElementById('mon-analyst-note');
  var startBtn = document.getElementById('mon-start-btn');
  var stopBtn = document.getElementById('mon-stop-btn');
  var uptimeEl = document.getElementById('mon-uptime');
  var lastUpdateEl = document.getElementById('mon-last-update');
  var connDot = document.getElementById('mon-conn-dot');
  var connText = document.getElementById('mon-conn-text');

  var kpiSection = document.getElementById('mon-kpi-section');
  var droppedCard = document.getElementById('kpi-mon-dropped-card');
  var stoppedCallout = document.getElementById('mon-stopped-callout');
  var stoppedHint = document.getElementById('mon-stopped-hint');

  var pauseBtn = document.getElementById('mon-pause-btn');
  var filterIp = document.getElementById('flow-filter-ip');
  var filterStatus = document.getElementById('flow-filter-status');
  var filterProto = document.getElementById('flow-filter-proto');
  var flowsTbody = document.getElementById('mon-flows-tbody');
  var flowsEmpty = document.getElementById('mon-flows-empty');
  var flowsCountLabel = document.getElementById('mon-flows-count-label');

  var feedList = document.getElementById('mon-feed-list');
  var feedEmpty = document.getElementById('mon-feed-empty');

  var chartToggleBtn = document.getElementById('mon-chart-toggle-btn');
  var chartSvgWrap = document.getElementById('mon-chart-svg-wrap');
  var chartTableWrap = document.getElementById('mon-chart-table-wrap');
  var trafficSvg = document.getElementById('mon-traffic-svg');
  var chartTbody = document.getElementById('mon-chart-tbody');

  // Role UI
  if (adminControls) adminControls.classList.toggle('hidden', !isAdmin);
  if (analystNote) analystNote.classList.toggle('hidden', isAdmin);
  if (settingsLink) settingsLink.classList.toggle('hidden', !isAdmin);
  if (stoppedHint) {
    stoppedHint.textContent = isAdmin
      ? 'Press Start Monitoring above to begin observing packet headers and flow summaries.'
      : 'Monitoring is currently stopped. Only administrators can start or stop monitoring.';
  }
  if (simBanner) simBanner.classList.toggle('hidden', !useMock);

  var currentStatus = null;
  var flowsBuffer = [];
  var alertsFeed = [];
  var seenAlertIds = {};
  var tablePaused = false;
  var waitingAction = false;
  var lastHeartbeatMs = Date.now();
  var minuteBuckets = {}; // "HH:MM" -> { all: n, susp: n }
  var streamHandle = null;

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

  function formatMinuteKey(iso) {
    var d = iso ? new Date(iso) : new Date();
    if (isNaN(d.getTime())) d = new Date();
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  }

  function timeAgo(iso) {
    if (!iso) return 'just now';
    var diff = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
    if (diff < 5) return 'just now';
    if (diff < 60) return diff + 's ago';
    if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
    return Math.floor(diff / 3600) + 'h ago';
  }

  function originBadge(source) {
    var src = String(source || (useMock ? 'simulation' : 'live')).toLowerCase();
    if (src === 'simulation') return el('span', { className: 'nids-label-sim', text: 'Simulation' });
    if (src === 'pcap') return el('span', { className: 'nids-label-pcap', text: 'PCAP' });
    return el('span', { className: 'nids-label-live', text: 'Live' });
  }

  function priorityBadge(prio) {
    var p = prio || 'Medium';
    var cls = 'nids-badge nids-badge-medium';
    if (p === 'Critical') cls = 'nids-badge nids-badge-critical';
    else if (p === 'High') cls = 'nids-badge nids-badge-high';
    else if (p === 'Low') cls = 'nids-badge nids-badge-low';
    else if (p === 'Informational') cls = 'nids-badge nids-badge-info';
    return el('span', { className: cls, text: p });
  }

  function flowStatusBadge(st) {
    if (st === 'suspicious') return el('span', { className: 'nids-badge nids-badge-high', text: 'Suspicious' });
    if (st === 'needs_investigation') return el('span', { className: 'nids-badge nids-badge-medium', text: 'Needs investigation' });
    return el('span', { className: 'nids-badge nids-badge-low', text: 'Normal' });
  }

  function setButtonLoading(btn, isLoading, label) {
    if (!btn) return;
    btn.textContent = '';
    if (isLoading) {
      btn.appendChild(el('span', { className: 'nids-btn-spinner', 'aria-hidden': 'true' }));
    }
    btn.appendChild(el('span', { text: label }));
  }

  function renderStatus(st) {
    if (!st) return;
    currentStatus = st;
    if (st.last_heartbeat) {
      var hb = Date.parse(st.last_heartbeat);
      if (!isNaN(hb)) lastHeartbeatMs = hb;
    }

    var state = st.state || 'stopped';
    var stale = state === 'monitoring' && (Date.now() - lastHeartbeatMs > 15000);

    var pillLabel = 'Stopped';
    var pillCls = 'nids-status-pill';
    var iconSym = '■';
    if (stale) {
      pillLabel = 'Service not responding';
      pillCls = 'nids-status-pill nids-status-pill--stale';
      iconSym = '!';
    } else if (state === 'monitoring') {
      pillLabel = 'Monitoring';
      pillCls = 'nids-status-pill nids-status-pill--monitoring';
      iconSym = '●';
    } else if (state === 'starting') {
      pillLabel = 'Starting';
      pillCls = 'nids-status-pill nids-status-pill--starting';
      iconSym = '◌';
    } else if (state === 'stopping') {
      pillLabel = 'Stopping';
      pillCls = 'nids-status-pill nids-status-pill--stopping';
      iconSym = '◌';
    } else if (state === 'error') {
      pillLabel = 'Error';
      pillCls = 'nids-status-pill nids-status-pill--error';
      iconSym = '✕';
    }

    if (statusPill) statusPill.className = pillCls;
    if (statusIcon) statusIcon.textContent = iconSym;
    if (statusText) statusText.textContent = pillLabel;

    if (ifaceText) {
      var ipPart = st.interface_ip ? (' – ' + st.interface_ip) : '';
      ifaceText.textContent = (st.interface || 'Ethernet') + ipPart;
    }

    if (modeBadge) {
      var mode = st.mode || 'simulation';
      if (mode === 'live' && st.source !== 'simulation') {
        modeBadge.className = 'nids-label-live';
        modeBadge.textContent = 'Live capture';
      } else if (mode === 'pcap') {
        modeBadge.className = 'nids-label-pcap';
        modeBadge.textContent = 'PCAP replay';
      } else {
        modeBadge.className = 'nids-label-sim';
        modeBadge.textContent = 'Simulation';
      }
    }

    if (simBanner) simBanner.classList.toggle('hidden', !(useMock || st.source === 'simulation'));

    if (alertBanner && alertBannerText) {
      if (stale) {
        alertBannerText.textContent = 'Service not responding (no heartbeat for over 15 seconds). Showing last known numbers.';
        alertBanner.classList.remove('hidden');
      } else if (state === 'error' && st.last_error) {
        alertBannerText.textContent = 'Monitoring error: ' + st.last_error;
        alertBanner.classList.remove('hidden');
      } else {
        alertBanner.classList.add('hidden');
      }
    }

    if (kpiSection) kpiSection.classList.toggle('nids-mon-card-muted', stale);

    // Button states
    if (startBtn && !waitingAction) {
      startBtn.disabled = (state === 'monitoring' || state === 'starting' || state === 'stopping');
      setButtonLoading(startBtn, false, 'Start Monitoring');
    }
    if (stopBtn && !waitingAction) {
      stopBtn.disabled = (state === 'stopped' || state === 'stopping');
      setButtonLoading(stopBtn, false, 'Stop Monitoring');
    }

    if (uptimeEl) {
      uptimeEl.textContent = state === 'monitoring' ? formatDuration(st.uptime_s) : '00:00:00';
    }
    if (lastUpdateEl) {
      lastUpdateEl.textContent = st.last_heartbeat ? formatTimeOnly(st.last_heartbeat) : formatTimeOnly(new Date().toISOString());
    }

    var setNum = function (id, val) {
      var node = document.getElementById(id);
      if (node) node.textContent = Number(val || 0).toLocaleString('en-US');
    };
    setNum('kpi-mon-packets', st.packets);
    setNum('kpi-mon-flows', st.flows);
    setNum('kpi-mon-normal', st.normal_flows);
    setNum('kpi-mon-investigate', st.needs_investigation);
    setNum('kpi-mon-suspicious', st.suspicious_flows);
    setNum('kpi-mon-alerts', st.alerts);

    var dropped = Number(st.dropped || 0);
    if (droppedCard) droppedCard.classList.toggle('hidden', dropped <= 0);
    setNum('kpi-mon-dropped', dropped);

    if (stoppedCallout) {
      stoppedCallout.classList.toggle('hidden', state !== 'stopped' || flowsBuffer.length > 0);
    }
  }

  function renderFlowsTable() {
    if (!flowsTbody) return;
    var q = (filterIp ? filterIp.value : '').trim().toLowerCase();
    var fSt = filterStatus ? filterStatus.value : 'all';
    var fPr = filterProto ? filterProto.value : 'all';

    var filtered = flowsBuffer.filter(function (f) {
      if (fSt !== 'all' && f.status !== fSt) return false;
      if (fPr !== 'all' && String(f.protocol || '').toUpperCase() !== fPr) return false;
      if (q) {
        var matchIp = String(f.src_ip || '').toLowerCase().includes(q) || String(f.dst_ip || '').toLowerCase().includes(q);
        if (!matchIp) return false;
      }
      return true;
    });

    flowsTbody.textContent = '';
    if (flowsCountLabel) flowsCountLabel.textContent = filtered.length + ' / 100 rows';
    if (flowsEmpty) flowsEmpty.classList.toggle('hidden', filtered.length > 0);

    filtered.forEach(function (f) {
      var rowCls = 'nids-flow-row-quiet';
      if (f.status === 'needs_investigation') rowCls = 'nids-flow-row-investigate';
      else if (f.status === 'suspicious') {
        rowCls = (f.priority === 'High' || f.priority === 'Critical') ? 'nids-flow-row-critical' : 'nids-flow-row-suspicious';
      }
      if (f.alert_id) rowCls += ' cursor-pointer hover:bg-[#EFF6FF]';

      var tr = el('tr', {
        className: rowCls,
        tabIndex: f.alert_id ? '0' : undefined,
        onClick: f.alert_id ? function () {
          window.location.href = 'alert-detail.html?id=' + encodeURIComponent(f.alert_id);
        } : undefined,
        onKeydown: f.alert_id ? function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            window.location.href = 'alert-detail.html?id=' + encodeURIComponent(f.alert_id);
          }
        } : undefined,
      }, [
        el('td', { className: 'nids-mono whitespace-nowrap', text: formatTimeOnly(f.time) }),
        el('td', { className: 'nids-mono whitespace-nowrap font-medium text-[#101828]', text: f.src_ip || '—' }),
        el('td', { className: 'nids-mono whitespace-nowrap text-[#101828]', text: f.dst_ip || '—' }),
        el('td', { className: 'whitespace-nowrap', text: String(f.protocol || 'TCP').toUpperCase() }),
        el('td', { className: 'nids-mono whitespace-nowrap', text: (f.src_port || 0) + ' → ' + (f.dst_port || 0) }),
        el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.packets || 0).toLocaleString('en-US') }),
        el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.bytes || 0).toLocaleString('en-US') }),
        el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.duration_s || 0).toFixed(1) + ' s' }),
        el('td', { className: 'whitespace-nowrap' }, [flowStatusBadge(f.status)]),
        el('td', { className: 'whitespace-nowrap' }, [originBadge(f.source)]),
      ]);
      flowsTbody.appendChild(tr);
    });
  }

  function renderAlertFeed(highlightId) {
    if (!feedList) return;
    feedList.textContent = '';
    if (feedEmpty) feedEmpty.classList.toggle('hidden', alertsFeed.length > 0);

    alertsFeed.forEach(function (a) {
      var isNew = highlightId && a.id === highlightId;
      var card = el('div', {
        className: 'nids-feed-item' + (isNew ? ' nids-feed-item--new' : ''),
        role: 'button',
        tabIndex: '0',
        onClick: function () {
          window.location.href = 'alert-detail.html?id=' + encodeURIComponent(a.id);
        },
        onKeydown: function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            window.location.href = 'alert-detail.html?id=' + encodeURIComponent(a.id);
          }
        },
      }, [
        el('div', { className: 'flex flex-wrap items-center justify-between gap-2 mb-1.5' }, [
          el('div', { className: 'flex flex-wrap items-center gap-1.5' }, [
            priorityBadge(a.priority || a.priority_label),
            el('span', { className: 'font-semibold text-[#101828]', text: a.category || a.attack_type || 'Rule matched' }),
            el('span', { className: 'nids-label-rule', text: 'Rule-based' }),
          ]),
          originBadge(a.source),
        ]),
        el('div', { className: 'nids-mono text-[12px] text-[#101828] mb-1', text: (a.src_ip || '—') + ' → ' + (a.dst_ip || '—') + ' (' + String(a.protocol || 'TCP').toUpperCase() + ')' }),
        el('p', { className: 'text-[13px] text-[#475467] mb-1.5', text: a.evidence || 'Suspicious flow pattern matched rule.' }),
        el('div', { className: 'flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#64748B]' }, [
          el('span', {
            text: Number(a.times_seen || 1) > 1
              ? ('seen ' + a.times_seen + ' times, last ' + formatTimeOnly(a.last_seen || a.timestamp))
              : timeAgo(a.last_seen || a.timestamp),
          }),
          el('span', { className: 'font-medium text-[#344054]', text: a.review_status || a.status || 'Unreviewed' }),
        ]),
      ]);
      feedList.appendChild(card);
    });
  }

  function recordChartPoints(flowsBatch) {
    flowsBatch.forEach(function (f) {
      var key = formatMinuteKey(f.time);
      if (!minuteBuckets[key]) minuteBuckets[key] = { all: 0, susp: 0 };
      minuteBuckets[key].all += 1;
      if (f.status === 'suspicious' || f.status === 'needs_investigation') {
        minuteBuckets[key].susp += 1;
      }
    });
    renderTrafficChart();
  }

  function renderTrafficChart() {
    var keys = Object.keys(minuteBuckets).sort().slice(-12);
    if (chartTbody) {
      chartTbody.textContent = '';
      if (!keys.length) {
        chartTbody.appendChild(el('tr', {}, [
          el('td', { colspan: '3', className: 'text-center text-[#64748B] py-4', text: 'No flow data recorded yet.' }),
        ]));
      } else {
        keys.forEach(function (k) {
          chartTbody.appendChild(el('tr', {}, [
            el('td', { className: 'nids-mono', text: k }),
            el('td', { className: 'text-right nids-kpi-num', text: String(minuteBuckets[k].all) }),
            el('td', { className: 'text-right nids-kpi-num text-[#C2410C] font-medium', text: String(minuteBuckets[k].susp) }),
          ]));
        });
      }
    }

    if (!trafficSvg) return;
    while (trafficSvg.firstChild) trafficSvg.removeChild(trafficSvg.firstChild);

    var svgNs = 'http://www.w3.org/2000/svg';
    function svgNode(tag, attrs, text) {
      var n = document.createElementNS(svgNs, tag);
      Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, String(attrs[k])); });
      if (text !== undefined) n.textContent = text;
      return n;
    }

    // Grid lines
    [25, 65, 105, 145].forEach(function (y) {
      trafficSvg.appendChild(svgNode('line', { x1: 42, x2: 705, y1: y, y2: y, stroke: '#E5E7EB', 'stroke-width': 1 }));
    });

    if (!keys.length) {
      trafficSvg.appendChild(svgNode('text', { x: 360, y: 95, 'text-anchor': 'middle', fill: '#64748B', 'font-size': 13 }, 'Waiting for flow data...'));
      return;
    }

    var maxAll = keys.reduce(function (m, k) { return Math.max(m, minuteBuckets[k].all); }, 5);
    trafficSvg.appendChild(svgNode('text', { x: 36, y: 29, 'text-anchor': 'end', fill: '#64748B', 'font-size': 11 }, String(maxAll)));
    trafficSvg.appendChild(svgNode('text', { x: 36, y: 149, 'text-anchor': 'end', fill: '#64748B', 'font-size': 11 }, '0'));

    var chartW = 650;
    var step = chartW / Math.max(1, keys.length);
    var barW = Math.min(28, Math.max(8, step * 0.35));

    keys.forEach(function (k, idx) {
      var cx = 52 + idx * step + step * 0.25;
      var hAll = Math.max(2, (minuteBuckets[k].all / maxAll) * 120);
      var hSusp = minuteBuckets[k].susp > 0 ? Math.max(2, (minuteBuckets[k].susp / maxAll) * 120) : 0;

      trafficSvg.appendChild(svgNode('rect', {
        x: cx,
        y: 145 - hAll,
        width: barW,
        height: hAll,
        rx: 2,
        fill: '#94A3B8',
      }));
      if (hSusp > 0) {
        trafficSvg.appendChild(svgNode('rect', {
          x: cx + barW + 2,
          y: 145 - hSusp,
          width: barW,
          height: hSusp,
          rx: 2,
          fill: '#C2410C',
        }));
      }
      trafficSvg.appendChild(svgNode('text', {
        x: cx + barW,
        y: 166,
        'text-anchor': 'middle',
        fill: '#64748B',
        'font-size': 11,
      }, k));
    });
  }

  function mergeAlertItem(al) {
    if (!al || !al.id) return;
    var idx = alertsFeed.findIndex(function (x) { return x.id === al.id; });
    if (idx >= 0) {
      alertsFeed[idx] = al;
      renderAlertFeed(al.id);
    } else {
      alertsFeed.unshift(al);
      if (alertsFeed.length > 50) alertsFeed.length = 50;
      seenAlertIds[al.id] = true;
      renderAlertFeed(al.id);
    }
  }

  function handleFlows(batch, replaceAll) {
    if (!Array.isArray(batch)) return;
    if (replaceAll) {
      flowsBuffer = batch.slice(0, 100);
    } else {
      batch.slice().reverse().forEach(function (f) {
        if (!flowsBuffer.some(function (x) { return x.id === f.id; })) {
          flowsBuffer.unshift(f);
        }
      });
      if (flowsBuffer.length > 100) flowsBuffer.length = 100;
      recordChartPoints(batch);
    }
    if (!tablePaused) renderFlowsTable();
  }

  // Controls wiring
  if (startBtn) {
    startBtn.addEventListener('click', function () {
      if (!isAdmin || !currentStatus) return;
      var ifaceLabel = (currentStatus.interface || 'Ethernet') + (currentStatus.interface_ip ? (' (' + currentStatus.interface_ip + ')') : '');
      window.NidsUI.openModal({
        title: 'Start Live Monitoring',
        body: 'Monitor traffic on ' + ifaceLabel + '? Only packet headers are analysed. Only suspicious activity is recorded as alerts.',
        confirmLabel: 'Start Monitoring',
        onConfirm: function () {
          waitingAction = true;
          startBtn.disabled = true;
          setButtonLoading(startBtn, true, 'Starting...');
          window.NidsApi.startMonitoring({
            interface: currentStatus.interface,
            mode: currentStatus.mode,
            pcap: currentStatus.pcap_file,
          }).then(function (res) {
            waitingAction = false;
            if (!res || !res.ok) {
              window.NidsUI.showToast((res && res.error) || 'Could not start monitoring.', 'error');
              renderStatus(currentStatus);
              return;
            }
            flowsBuffer = [];
            minuteBuckets = {};
            renderFlowsTable();
            renderTrafficChart();
            renderStatus(res.data);
            window.NidsUI.showToast('Monitoring started on ' + (res.data.interface || 'interface') + '.', 'success');
          }).catch(function () {
            waitingAction = false;
            window.NidsUI.showToast('Failed to start monitoring.', 'error');
            renderStatus(currentStatus);
          });
        },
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
          window.NidsUI.showToast((res && res.error) || 'Could not stop monitoring.', 'error');
          renderStatus(currentStatus);
          return;
        }
        renderStatus(res.data);
        window.NidsUI.showToast('Monitoring stopped.', 'info');
      }).catch(function () {
        waitingAction = false;
        window.NidsUI.showToast('Failed to stop monitoring.', 'error');
        renderStatus(currentStatus);
      });
    });
  }

  if (pauseBtn) {
    pauseBtn.addEventListener('click', function () {
      tablePaused = !tablePaused;
      pauseBtn.textContent = tablePaused ? 'Resume table' : 'Pause table';
      if (!tablePaused) renderFlowsTable();
    });
  }

  if (filterIp) filterIp.addEventListener('input', renderFlowsTable);
  if (filterStatus) filterStatus.addEventListener('change', renderFlowsTable);
  if (filterProto) filterProto.addEventListener('change', renderFlowsTable);

  if (chartToggleBtn) {
    chartToggleBtn.addEventListener('click', function () {
      var showTable = chartTableWrap.classList.contains('hidden');
      chartTableWrap.classList.toggle('hidden', !showTable);
      chartSvgWrap.classList.toggle('hidden', showTable);
      chartToggleBtn.textContent = showTable ? 'Show chart' : 'Show data table';
    });
  }

  // Initial load
  Promise.all([
    window.NidsApi.getMonitorStatus(),
    window.NidsApi.getMonitorFlows({ limit: 100 }),
    window.NidsApi.getAlerts({}),
  ]).then(function (results) {
    if (skeletonEl) skeletonEl.classList.add('hidden');
    if (mainEl) mainEl.classList.remove('hidden');

    var stRes = results[0];
    var flRes = results[1];
    var alRes = results[2];

    if (stRes && stRes.ok && stRes.data) {
      renderStatus(stRes.data);
    } else {
      renderStatus({ state: 'error', last_error: (stRes && stRes.error) || 'Unable to reach monitor service.' });
    }

    if (flRes && flRes.ok && Array.isArray(flRes.data)) {
      handleFlows(flRes.data, true);
      recordChartPoints(flRes.data);
    } else {
      renderFlowsTable();
      renderTrafficChart();
    }

    if (alRes && alRes.ok && Array.isArray(alRes.data)) {
      alertsFeed = alRes.data.filter(function (a) {
        return a.detection_method === 'rule' || String(a.id || '').indexOf('MON-') === 0;
      }).slice(0, 20);
      renderAlertFeed(null);
    }

    streamHandle = window.NidsApi.openMonitorStream({
      onConnectionChange: function (mode) {
        if (!connText || !connDot) return;
        if (mode === 'polling') {
          connText.textContent = 'Reconnecting, using polling';
          connDot.className = 'w-2 h-2 rounded-full bg-[#B54708]';
        } else {
          connText.textContent = 'Live updates connected';
          connDot.className = 'w-2 h-2 rounded-full bg-[#027A48]';
        }
      },
      onStatus: function (st) {
        renderStatus(st);
      },
      onFlows: function (batch, replaceAll) {
        handleFlows(batch, replaceAll);
      },
      onAlert: function (al) {
        mergeAlertItem(al);
      },
      onHeartbeat: function (hb) {
        lastHeartbeatMs = (hb && hb.timestamp && Date.parse(hb.timestamp)) || Date.now();
        if (lastUpdateEl && hb && hb.timestamp) lastUpdateEl.textContent = formatTimeOnly(hb.timestamp);
      },
    });
  });

  // Periodic UI heartbeat freshness & uptime check
  var hbTicker = setInterval(function () {
    if (currentStatus) renderStatus(currentStatus);
  }, 2000);

  function cleanup() {
    clearInterval(hbTicker);
    if (streamHandle && typeof streamHandle.close === 'function') {
      streamHandle.close();
      streamHandle = null;
    }
  }
  window.addEventListener('beforeunload', cleanup);
  window.addEventListener('pagehide', cleanup);
});

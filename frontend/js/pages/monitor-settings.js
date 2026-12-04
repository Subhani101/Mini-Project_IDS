/**
 * Monitor Settings page (Admin only).
 * Shows an inline "Admin only" message if an Analyst navigates here directly.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var adminOnlyCard = document.getElementById('ms-admin-only-card');
  var mainWrap = document.getElementById('ms-main-form-wrap');

  if (!isAdmin) {
    if (adminOnlyCard) adminOnlyCard.classList.remove('hidden');
    if (mainWrap) mainWrap.classList.add('hidden');
    return;
  }
  if (mainWrap) mainWrap.classList.remove('hidden');

  var ifaceSelect = document.getElementById('ms-interface');
  var pcapWrap = document.getElementById('ms-pcap-wrap');
  var pcapInput = document.getElementById('ms-pcap-file');
  var saveBtn = document.getElementById('ms-save-btn');
  var unsavedBadge = document.getElementById('ms-unsaved-badge');
  var runningWarn = document.getElementById('ms-running-warning');
  var hostsTbody = document.getElementById('ms-hosts-tbody');

  var isRunning = false;
  var dirty = false;
  var hostsState = [];
  var interfacesList = [];

  function markDirty(flag) {
    dirty = flag !== false;
    if (unsavedBadge) unsavedBadge.classList.toggle('hidden', !dirty);
  }

  function renderInterfaces(list, selectedName) {
    if (!ifaceSelect) return;
    interfacesList = list || [];
    ifaceSelect.textContent = '';
    interfacesList.forEach(function (item) {
      var label = (item.friendly_name || item.name) + ' (' + (item.ip || 'no IP') + ' · ' + (item.state || 'Up') + ')';
      var opt = el('option', { value: item.name, text: label });
      if (item.name === selectedName) opt.selected = true;
      ifaceSelect.appendChild(opt);
    });
  }

  function renderHosts() {
    if (!hostsTbody) return;
    hostsTbody.textContent = '';
    hostsState.forEach(function (h, idx) {
      var isMon = h.is_monitor || String(h.role || '').toLowerCase() === 'monitor';
      var labelIn = el('input', {
        type: 'text',
        className: 'nids-input',
        value: h.label || '',
        'aria-label': 'Host label',
        onInput: function (e) { h.label = e.target.value; markDirty(true); },
      });
      var ipIn = el('input', {
        type: 'text',
        className: 'nids-input nids-mono',
        value: h.ip || '',
        'aria-label': 'Host IP address',
        onInput: function (e) { h.ip = e.target.value; markDirty(true); },
      });
      var roleSel = el('select', {
        className: 'nids-select',
        'aria-label': 'Host role',
        onChange: function (e) {
          h.role = e.target.value;
          h.is_monitor = e.target.value === 'Monitor';
          markDirty(true);
          renderHosts();
        },
      }, ['Web server', 'Normal user', 'Monitor', 'Other'].map(function (r) {
        var opt = el('option', { value: r, text: r });
        if (h.role === r) opt.selected = true;
        return opt;
      }));
      var portsIn = el('input', {
        type: 'text',
        className: 'nids-input nids-mono',
        value: h.allowed_ports || '',
        'aria-label': 'Allowed ports',
        onInput: function (e) { h.allowed_ports = e.target.value; markDirty(true); },
      });
      var noteNode = isMon
        ? el('span', { className: 'nids-badge nids-badge-info', text: 'Monitor – never reported as a source' })
        : el('span', { className: 'text-[12px] text-[#64748B]', text: 'Monitored host' });

      var delBtn = el('button', {
        type: 'button',
        className: 'nids-btn-sm nids-btn-secondary',
        disabled: isMon,
        onClick: function () {
          hostsState.splice(idx, 1);
          markDirty(true);
          renderHosts();
        },
      }, 'Remove');

      hostsTbody.appendChild(el('tr', {}, [
        el('td', {}, [labelIn]),
        el('td', {}, [ipIn]),
        el('td', {}, [roleSel]),
        el('td', {}, [portsIn]),
        el('td', {}, [noteNode]),
        el('td', { className: 'text-right' }, [delBtn]),
      ]));
    });
  }

  function updatePcapVisibility() {
    var sel = document.querySelector('input[name="ms-mode"]:checked');
    if (pcapWrap) pcapWrap.classList.toggle('hidden', !sel || sel.value !== 'pcap');
  }

  function applySettingsToForm(s) {
    if (!s) return;
    renderInterfaces(interfacesList, s.interface);
    var modeVal = s.mode || 'simulation';
    document.querySelectorAll('input[name="ms-mode"]').forEach(function (r) { r.checked = r.value === modeVal; });
    if (pcapInput) pcapInput.value = s.pcap_file || '';
    updatePcapVisibility();

    var placeVal = s.placement || 'mirror';
    document.querySelectorAll('input[name="ms-placement"]').forEach(function (r) { r.checked = r.value === placeVal; });

    var th = s.thresholds || {};
    document.getElementById('th-conns').value = String(th.new_connections_10s || 20);
    document.getElementById('th-ports').value = String(th.distinct_ports_10s || 10);
    var inc = Number(th.incomplete_ratio || 70);
    document.getElementById('th-incomplete').value = String(inc <= 1 ? Math.round(inc * 100) : inc);
    document.getElementById('th-multiple').value = String(th.baseline_multiple || 4);
    document.getElementById('th-repeat').value = String(th.repeat_windows || 2);

    var bl = s.baseline || {};
    var blBadge = document.getElementById('ms-baseline-status');
    if (blBadge) {
      blBadge.textContent = bl.status || 'Not learned';
      blBadge.className = bl.status === 'Ready'
        ? 'nids-badge nids-badge-low'
        : (bl.status === 'Learning' ? 'nids-badge nids-badge-medium' : 'nids-badge nids-badge-info');
    }
    document.getElementById('ms-baseline-mins').value = String(bl.learning_minutes || 5);

    var ret = s.retention || {};
    document.getElementById('ret-flows').value = String(ret.flow_days || 7);
    document.getElementById('ret-alerts').value = String(ret.alert_days || 30);

    hostsState = (s.known_hosts || []).map(function (h) { return Object.assign({}, h); });
    renderHosts();
    markDirty(false);
  }

  function validateThresholds() {
    var checks = [
      { id: 'th-conns', err: 'err-th-conns', min: 1, max: 100000, label: 'New connections per 10 s' },
      { id: 'th-ports', err: 'err-th-ports', min: 1, max: 65535, label: 'Distinct ports per 10 s' },
      { id: 'th-incomplete', err: 'err-th-incomplete', min: 1, max: 100, label: 'Incomplete-connection ratio' },
      { id: 'th-multiple', err: 'err-th-multiple', min: 1, max: 1000, label: 'Rate multiple over baseline' },
      { id: 'th-repeat', err: 'err-th-repeat', min: 1, max: 100, label: 'Repeat windows' },
    ];
    var valid = true;
    checks.forEach(function (c) {
      var input = document.getElementById(c.id);
      var errEl = document.getElementById(c.err);
      var raw = input ? input.value.trim() : '';
      var num = Number(raw);
      var msg = '';
      if (!raw || isNaN(num)) msg = c.label + ' must be a number.';
      else if (num < c.min || num > c.max) msg = c.label + ' must be between ' + c.min + ' and ' + c.max + '.';
      if (errEl) {
        errEl.textContent = msg;
        errEl.classList.toggle('hidden', !msg);
      }
      if (msg) valid = false;
    });
    return valid;
  }

  // Load initial data
  Promise.all([
    window.NidsApi.getMonitorInterfaces(),
    window.NidsApi.getMonitorSettings(),
    window.NidsApi.getMonitorStatus(),
  ]).then(function (results) {
    var ifRes = results[0];
    var setRes = results[1];
    var stRes = results[2];

    interfacesList = (ifRes && ifRes.ok && ifRes.data) ? ifRes.data : [];
    if (stRes && stRes.ok && stRes.data) {
      isRunning = stRes.data.state === 'monitoring' || stRes.data.state === 'starting';
      if (runningWarn) runningWarn.classList.toggle('hidden', !isRunning);
      if (saveBtn) saveBtn.disabled = isRunning;
    }
    if (setRes && setRes.ok && setRes.data) {
      applySettingsToForm(setRes.data);
    } else {
      window.NidsUI.showToast((setRes && setRes.error) || 'Failed to load settings.', 'error');
    }
  });

  document.getElementById('ms-refresh-ifaces').addEventListener('click', function () {
    window.NidsApi.getMonitorInterfaces().then(function (res) {
      if (res && res.ok) {
        renderInterfaces(res.data, ifaceSelect.value);
        window.NidsUI.showToast('Interface list refreshed.', 'info');
      }
    });
  });

  document.querySelectorAll('input[name="ms-mode"]').forEach(function (r) {
    r.addEventListener('change', function () { updatePcapVisibility(); markDirty(true); });
  });
  document.querySelectorAll('input[name="ms-placement"]').forEach(function (r) {
    r.addEventListener('change', function () { markDirty(true); });
  });
  ['ms-interface', 'ms-pcap-file', 'th-conns', 'th-ports', 'th-incomplete', 'th-multiple', 'th-repeat', 'ret-flows', 'ret-alerts'].forEach(function (id) {
    var node = document.getElementById(id);
    if (node) node.addEventListener('input', function () { markDirty(true); });
  });

  document.getElementById('ms-reset-thresholds').addEventListener('click', function () {
    document.getElementById('th-conns').value = '20';
    document.getElementById('th-ports').value = '10';
    document.getElementById('th-incomplete').value = '70';
    document.getElementById('th-multiple').value = '4';
    document.getElementById('th-repeat').value = '2';
    validateThresholds();
    markDirty(true);
    window.NidsUI.showToast('Thresholds reset to defaults (save to apply).', 'info');
  });

  document.getElementById('ms-baseline-start').addEventListener('click', function () {
    var mins = Number(document.getElementById('ms-baseline-mins').value || 5);
    if (isNaN(mins) || mins < 1) {
      window.NidsUI.showToast('Baseline duration must be at least 1 minute.', 'error');
      return;
    }
    window.NidsApi.startBaseline(mins).then(function (res) {
      if (res && res.ok) {
        applySettingsToForm(res.data);
        window.NidsUI.showToast('Baseline learning started.', 'success');
      } else {
        window.NidsUI.showToast((res && res.error) || 'Could not start baseline.', 'error');
      }
    });
  });

  document.getElementById('ms-baseline-reset').addEventListener('click', function () {
    window.NidsApi.resetBaseline().then(function (res) {
      if (res && res.ok) {
        applySettingsToForm(res.data);
        window.NidsUI.showToast('Baseline reset.', 'info');
      }
    });
  });

  document.getElementById('ms-add-host').addEventListener('click', function () {
    hostsState.push({
      id: 'HOST-' + String(hostsState.length + 1).padStart(2, '0'),
      label: 'New Host',
      ip: '192.168.1.',
      role: 'Other',
      allowed_ports: '80, 443',
      is_monitor: false,
    });
    markDirty(true);
    renderHosts();
  });

  saveBtn.addEventListener('click', function () {
    if (isRunning) {
      window.NidsUI.showToast('Stop monitoring before saving capture settings.', 'error');
      return;
    }
    if (!validateThresholds()) {
      window.NidsUI.showToast('Fix threshold validation errors before saving.', 'error');
      return;
    }
    var modeSel = document.querySelector('input[name="ms-mode"]:checked');
    var placeSel = document.querySelector('input[name="ms-placement"]:checked');
    var chosenIface = ifaceSelect.value;
    var ifaceObj = interfacesList.find(function (i) { return i.name === chosenIface; });

    var patch = {
      interface: chosenIface,
      interface_ip: ifaceObj ? ifaceObj.ip : '192.168.1.40',
      mode: modeSel ? modeSel.value : 'simulation',
      pcap_file: pcapInput ? pcapInput.value.trim() : '',
      placement: placeSel ? placeSel.value : 'mirror',
      thresholds: {
        new_connections_10s: Number(document.getElementById('th-conns').value),
        distinct_ports_10s: Number(document.getElementById('th-ports').value),
        incomplete_ratio: Number(document.getElementById('th-incomplete').value),
        baseline_multiple: Number(document.getElementById('th-multiple').value),
        repeat_windows: Number(document.getElementById('th-repeat').value),
      },
      retention: {
        flow_days: Math.max(1, Number(document.getElementById('ret-flows').value || 7)),
        alert_days: Math.max(1, Number(document.getElementById('ret-alerts').value || 30)),
      },
      known_hosts: hostsState,
    };

    window.NidsApi.saveMonitorSettings(patch).then(function (res) {
      if (!res || !res.ok) {
        window.NidsUI.showToast((res && res.error) || 'Failed to save settings.', 'error');
        return;
      }
      applySettingsToForm(res.data);
      window.NidsUI.showToast('Monitor settings saved.', 'success');
    });
  });

  window.addEventListener('beforeunload', function (e) {
    if (dirty) {
      e.preventDefault();
      e.returnValue = '';
    }
  });
});

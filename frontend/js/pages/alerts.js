/**
 * Alerts Queue page interactions.
 * Loads alerts via NidsApi.getAlerts, supports filtering, sorting, pagination,
 * CSV export (gated by canDownloadReports), and triage/quarantine/revoke actions.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = window.NidsAuth && window.NidsAuth.isAdmin();
  var views = ['default', 'skeleton', 'empty', 'error'];

  function showView(state) {
    views.forEach(function (v) {
      var node = document.getElementById('view-' + v);
      if (node) node.classList.toggle('hidden', v !== state);
    });
  }

  var searchInput = document.getElementById('alerts-search-input');
  var typeSelect = document.getElementById('alerts-filter-type');
  var prioritySelect = document.getElementById('alerts-filter-priority');
  var statusSelect = document.getElementById('alerts-filter-status');
  var clearFiltersBtn = document.getElementById('alerts-clear-filters');
  var retryBtn = document.getElementById('btn-retry-alerts');
  var exportBtn = document.getElementById('alerts-export-btn');
  var tbody = document.querySelector('#view-default tbody');
  var pageSizeSelect = document.getElementById('alerts-page-size');
  var paginationWrap = document.getElementById('alerts-pagination');
  var totalBadge = document.getElementById('alerts-total-badge');
  var showingStart = document.getElementById('alerts-showing-start');
  var showingEnd = document.getElementById('alerts-showing-end');
  var showingTotal = document.getElementById('alerts-showing-total');

  var allAlerts = [];
  var sortKey = 'priority';
  var sortDir = 'desc';
  var currentPage = 1;
  var pageSize = 10;

  var PRIO_RANK = { High: 3, Medium: 2, Low: 1 };

  function prioBadge(prio) {
    var cls = 'nids-badge-low';
    if (prio === 'High') cls = 'nids-badge-high';
    else if (prio === 'Medium') cls = 'nids-badge-medium';
    return window.NidsUI.el('span', { className: cls }, prio || 'Low');
  }

  function statusBadge(st) {
    var cls = 'inline-flex items-center px-2 py-0.5 rounded-[3px] text-[12px] font-medium bg-[#F2F4F7] text-[#475467]';
    if (st === 'Confirmed Attack' || st === 'Confirmed') cls = 'inline-flex items-center px-2 py-0.5 rounded-[3px] text-[12px] font-medium bg-[#FEF3F2] text-[#B42318]';
    else if (st === 'Quarantined') cls = 'inline-flex items-center px-2 py-0.5 rounded-[3px] text-[12px] font-medium bg-[#FFFAEB] text-[#B54708]';
    else if (st === 'Revoked') cls = 'inline-flex items-center px-2 py-0.5 rounded-[3px] text-[12px] font-medium bg-[#F5F3FF] text-[#6D28D9]';
    else if (st === 'False Positive') cls = 'inline-flex items-center px-2 py-0.5 rounded-[3px] text-[12px] font-medium bg-[#ECFDF3] text-[#027A48]';
    return window.NidsUI.el('span', { className: cls }, st || 'Unreviewed');
  }

  function openReasonModal(title, confirmLabel, onConfirm) {
    var area = window.NidsUI.el('textarea', {
      className: 'nids-textarea w-full',
      placeholder: 'Enter reason (required for audit log)...',
      rows: 3,
    });
    var err = window.NidsUI.el('p', { className: 'text-[12px] text-[#B42318] mt-1 hidden' }, 'A reason is required.');
    var body = window.NidsUI.el('div', {}, [area, err]);

    window.NidsUI.openModal({
      title: title,
      bodyEl: body,
      confirmText: confirmLabel,
      onConfirm: function () {
        var val = area.value.trim();
        if (!val) {
          err.classList.remove('hidden');
          return false;
        }
        onConfirm(val);
        return true;
      },
    });
  }

  function renderTable() {
    if (!tbody) return;
    tbody.textContent = '';

    var sorted = allAlerts.slice().sort(function (a, b) {
      var va = a[sortKey];
      var vb = b[sortKey];
      if (sortKey === 'priority') {
        va = Number(a.priority || 0) || (PRIO_RANK[a.priority_label] || 0);
        vb = Number(b.priority || 0) || (PRIO_RANK[b.priority_label] || 0);
      } else if (sortKey === 'confidence') {
        va = Number(a.confidence || 0);
        vb = Number(b.confidence || 0);
      } else {
        va = String(va || '').toLowerCase();
        vb = String(vb || '').toLowerCase();
      }
      if (va < vb) return sortDir === 'asc' ? -1 : 1;
      if (va > vb) return sortDir === 'asc' ? 1 : -1;
      return 0;
    });

    var totalCount = sorted.length;
    var totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    if (currentPage > totalPages) currentPage = totalPages;
    var start = (currentPage - 1) * pageSize;
    var pageItems = sorted.slice(start, start + pageSize);

    if (totalBadge) totalBadge.textContent = totalCount.toLocaleString() + ' alert' + (totalCount === 1 ? '' : 's');
    if (showingStart) showingStart.textContent = totalCount ? String(start + 1) : '0';
    if (showingEnd) showingEnd.textContent = String(start + pageItems.length);
    if (showingTotal) showingTotal.textContent = totalCount.toLocaleString();

    if (!pageItems.length) {
      showView('empty');
      if (paginationWrap) paginationWrap.textContent = '';
      return;
    }
    showView('default');

    pageItems.forEach(function (a) {
      var prioLabel = a.priority_label || (typeof a.priority === 'string' ? a.priority : 'Low');
      var srcIp = a.src_ip || a.srcIp || '—';
      var dstIp = a.dst_ip || a.dstIp || '—';
      var proto = (a.protocol_type || a.protocol || 'TCP').toUpperCase();
      var atype = a.attack_type || a.attackType || 'Unknown';
      var fpBtn = window.NidsUI.el('button', {
        type: 'button',
        className: 'nids-btn-sm nids-btn-secondary',
        onClick: function (e) {
          e.stopPropagation();
          window.NidsApi.reviewAlert(a.id, 'False Positive').then(function (r) {
            if (r && r.ok) {
              window.NidsUI.showToast('Marked ' + a.id + ' as False Positive.', 'success');
              loadAlerts();
            }
          });
        },
      }, 'False Positive');

      var confirmBtn = window.NidsUI.el('button', {
        type: 'button',
        className: 'nids-btn-sm nids-btn-primary',
        onClick: function (e) {
          e.stopPropagation();
          window.NidsApi.reviewAlert(a.id, 'Confirmed Attack').then(function (r) {
            if (r && r.ok) {
              window.NidsUI.showToast('Confirmed attack on ' + a.id + '.', 'success');
              loadAlerts();
            }
          });
        },
      }, 'Confirm');

      var qBtn = window.NidsUI.el('button', {
        type: 'button',
        className: 'nids-btn-sm nids-btn-secondary',
        onClick: function (e) {
          e.stopPropagation();
          openReasonModal('Emergency Quarantine — ' + a.id, 'Quarantine', function (reason) {
            window.NidsApi.quarantineAlert(a.id, reason).then(function (r) {
              if (r && r.ok) {
                window.NidsUI.showToast('Quarantined ' + srcIp + '.', 'info');
                loadAlerts();
              }
            });
          });
        },
      }, 'Quarantine');

      var actions = [fpBtn, confirmBtn, qBtn];
      if (isAdmin) {
        actions.push(window.NidsUI.el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-danger',
          onClick: function (e) {
            e.stopPropagation();
            openReasonModal('Revoke Alert — ' + a.id, 'Revoke Alert', function (reason) {
              window.NidsApi.revokeAlert(a.id, reason).then(function (r) {
                if (r && r.ok) {
                  window.NidsUI.showToast('Alert ' + a.id + ' revoked.', 'info');
                  loadAlerts();
                } else {
                  window.NidsUI.showToast((r && r.error) || 'Failed to revoke.', 'error');
                }
              });
            });
          },
        }, 'Revoke'));
      }

      var tr = window.NidsUI.el('tr', {
        className: 'hover:bg-[#F9FAFB] transition-colors cursor-pointer',
        onClick: function () {
          window.location.href = 'alert-detail.html?id=' + encodeURIComponent(a.id);
        },
      }, [
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap' }, [prioBadge(prioLabel)]),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap text-[13px] text-[#475467]' }, (a.timestamp || '').replace('T', ' ').slice(0, 19) || '—'),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap font-mono-custom text-[13px] text-[#101828] font-medium' }, srcIp),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap font-mono-custom text-[13px] text-[#101828]' }, dstIp),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap text-[#475467]' }, proto),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap text-[#475467]' }, a.service || '—'),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap text-[#101828] font-medium' }, atype + (a.subtype ? ' (' + a.subtype + ')' : '')),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap text-[13px] text-right text-[#101828]' }, ((Number(a.confidence || 0) * 100).toFixed(1)) + '%'),
        window.NidsUI.el('td', { className: 'px-3.5 py-2 whitespace-nowrap' }, [statusBadge(a.status)]),
        window.NidsUI.el('td', { className: 'px-3 py-2 whitespace-nowrap text-right' }, [
          window.NidsUI.el('div', { className: 'inline-flex items-center gap-1' }, actions),
        ]),
      ]);
      tbody.appendChild(tr);
    });

    if (paginationWrap) {
      paginationWrap.textContent = '';
      var prev = window.NidsUI.el('button', {
        type: 'button',
        className: 'nids-btn-sm nids-btn-secondary',
        disabled: currentPage <= 1,
        onClick: function () { currentPage -= 1; renderTable(); },
      }, 'Previous');
      paginationWrap.appendChild(prev);

      var pages = [];
      if (totalPages <= 7) {
        for (var p = 1; p <= totalPages; p++) pages.push(p);
      } else {
        pages.push(1);
        if (currentPage > 3) pages.push('...');
        var winStart = Math.max(2, currentPage - 1);
        var winEnd = Math.min(totalPages - 1, currentPage + 1);
        for (var w = winStart; w <= winEnd; w++) pages.push(w);
        if (currentPage < totalPages - 2) pages.push('...');
        pages.push(totalPages);
      }
      pages.forEach(function (item) {
        if (item === '...') {
          paginationWrap.appendChild(window.NidsUI.el('span', { className: 'px-1.5 text-[#98A2B3]' }, '…'));
          return;
        }
        var isCurr = item === currentPage;
        paginationWrap.appendChild(window.NidsUI.el('button', {
          type: 'button',
          className: isCurr
            ? 'h-[30px] min-w-[30px] px-2 rounded-[4px] bg-[#17335A] text-white text-[13px] font-semibold flex items-center justify-center'
            : 'h-[30px] min-w-[30px] px-2 rounded-[4px] border border-[#D9DEE5] bg-white text-[13px] font-medium text-[#344054] hover:bg-[#F9FAFB] flex items-center justify-center',
          onClick: function () { currentPage = item; renderTable(); },
        }, String(item)));
      });

      var next = window.NidsUI.el('button', {
        type: 'button',
        className: 'nids-btn-sm nids-btn-secondary',
        disabled: currentPage >= totalPages,
        onClick: function () { currentPage += 1; renderTable(); },
      }, 'Next');
      paginationWrap.appendChild(next);
    }
  }

  function loadAlerts() {
    showView('skeleton');
    var filters = {
      search: searchInput ? searchInput.value.trim() : '',
      attackType: typeSelect ? typeSelect.value : 'all',
      priority: prioritySelect ? prioritySelect.value : 'all',
      status: statusSelect ? statusSelect.value : 'all',
    };
    window.NidsApi.getAlerts(filters).then(function (res) {
      if (!res || !res.ok) {
        showView('error');
        return;
      }
      allAlerts = Array.isArray(res.data) ? res.data : [];
      currentPage = 1;
      renderTable();
    }).catch(function () {
      showView('error');
    });
  }

  // Wire sortable headers
  var colKeys = ['priority', 'timestamp', 'src_ip', 'dst_ip', 'protocol_type', 'service', 'attack_type', 'confidence', 'status'];
  document.querySelectorAll('#view-default thead th').forEach(function (th, idx) {
    var key = colKeys[idx];
    if (!key) return;
    th.addEventListener('click', function () {
      if (sortKey === key) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
      else { sortKey = key; sortDir = 'desc'; }
      renderTable();
    });
  });

  if (pageSizeSelect) {
    pageSizeSelect.addEventListener('change', function () {
      pageSize = Number(pageSizeSelect.value) || 10;
      currentPage = 1;
      renderTable();
    });
  }

  function resetAllFilters() {
    if (searchInput) searchInput.value = '';
    if (typeSelect) typeSelect.value = 'all';
    if (prioritySelect) prioritySelect.value = 'all';
    if (statusSelect) statusSelect.value = 'all';
    window.history.replaceState(null, '', window.location.pathname);
    loadAlerts();
  }

  if (searchInput) searchInput.addEventListener('input', loadAlerts);
  if (typeSelect) typeSelect.addEventListener('change', loadAlerts);
  if (prioritySelect) prioritySelect.addEventListener('change', loadAlerts);
  if (statusSelect) statusSelect.addEventListener('change', loadAlerts);
  if (clearFiltersBtn) clearFiltersBtn.addEventListener('click', resetAllFilters);
  if (retryBtn) retryBtn.addEventListener('click', loadAlerts);

  document.querySelectorAll('[data-reset-alert-filters]').forEach(function (btn) {
    btn.addEventListener('click', resetAllFilters);
  });

  if (exportBtn) {
    exportBtn.addEventListener('click', function () {
      if (window.NidsAuth && !window.NidsAuth.canDownloadReports()) {
        window.NidsUI.showToast('Not authorised: CSV export requires report download permission.', 'error');
        return;
      }
      var headers = ['ID', 'Timestamp', 'Source IP', 'Destination IP', 'Protocol', 'Service', 'Attack Type', 'Priority', 'Confidence', 'Status'];
      var lines = [headers.join(',')].concat(allAlerts.map(function (a) {
        return [a.id, a.timestamp, a.srcIp, a.dstIp, a.protocol, a.service, a.attackType, a.priority, a.confidence, a.status].join(',');
      }));
      var blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
      var url = URL.createObjectURL(blob);
      var link = document.createElement('a');
      link.href = url;
      link.download = 'nids_alerts_sample.csv';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      window.NidsUI.showToast('Alerts CSV exported.', 'success');
    });
  }

  // The notification bell routes here with the queue filtered to unreviewed alerts.
  var urlStatus = new URLSearchParams(window.location.search).get('status');
  if (urlStatus && statusSelect) {
    for (var i = 0; i < statusSelect.options.length; i++) {
      if (statusSelect.options[i].value === urlStatus) {
        statusSelect.value = urlStatus;
        break;
      }
    }
  }

  loadAlerts();
});

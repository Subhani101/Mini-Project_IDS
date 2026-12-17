/**
 * Alerts Queue (Admin) & My Assigned Alerts (Analyst) with real DB persistence and 15s polling.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var currentUser = (window.NidsAuth && window.NidsAuth.getCurrentUser()) || null;
  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin && window.NidsAuth.isAdmin());

  var pageHeading = document.getElementById('alerts-page-heading');
  var totalBadge = document.getElementById('alerts-total-badge');
  var summaryPills = document.getElementById('alerts-summary-pills');
  var errBanner = document.getElementById('alerts-error-banner');
  var errText = document.getElementById('alerts-error-text');

  var adminMonitoringSection = document.getElementById('admin-monitoring-section');
  var statAssigned = document.getElementById('stat-assigned');
  var statUnassigned = document.getElementById('stat-unassigned');
  var statInvestigating = document.getElementById('stat-investigating');
  var statResolved = document.getElementById('stat-resolved');
  var perAnalystCounts = document.getElementById('per-analyst-counts');

  var searchInput = document.getElementById('alerts-search-input');
  var clearFiltersBtn = document.getElementById('alerts-clear-filters');
  var prioritySelect = document.getElementById('alerts-filter-priority');
  var statusSelect = document.getElementById('alerts-filter-status');
  var typeSelect = document.getElementById('alerts-filter-type');
  var pageSizeSelect = document.getElementById('alerts-page-size');

  var viewDefault = document.getElementById('view-default');
  var viewAnalyst = document.getElementById('view-analyst');
  var viewSkeleton = document.getElementById('view-skeleton');
  var viewEmpty = document.getElementById('view-empty');
  var emptyTitle = document.getElementById('alerts-empty-title');
  var emptyDesc = document.getElementById('alerts-empty-desc');
  var adminTbody = document.getElementById('admin-alerts-tbody');
  var analystTbody = document.getElementById('analyst-alerts-tbody');

  var paginationBar = document.getElementById('alerts-pagination-bar');
  var showingStart = document.getElementById('alerts-showing-start');
  var showingEnd = document.getElementById('alerts-showing-end');
  var showingTotal = document.getElementById('alerts-showing-total');
  var paginationWrap = document.getElementById('alerts-pagination');

  var assignModal = document.getElementById('assign-analyst-modal');
  var assignHeading = document.getElementById('assign-modal-heading');
  var assignForm = document.getElementById('assign-analyst-form');
  var assignCloseBtn = document.getElementById('assign-modal-close');
  var assignCancelBtn = document.getElementById('assign-modal-cancel');
  var assignSubmitBtn = document.getElementById('assign-modal-submit');
  var assignAnalystSelect = document.getElementById('assign-analyst-select');
  var assignPrioritySelect = document.getElementById('assign-priority-select');
  var assignInstructions = document.getElementById('assign-instructions-input');
  var noAnalystsWarn = document.getElementById('no-analysts-warning');

  var currentPage = 1;
  var pageSize = 20;
  var activeModalAlert = null;
  var activeModalMode = 'assign';
  var pollTimer = null;

  if (!isAdmin) {
    if (pageHeading) pageHeading.textContent = 'My Assigned Alerts';
    if (document.getElementById('filter-priority-wrap')) document.getElementById('filter-priority-wrap').classList.add('hidden');
    if (document.getElementById('filter-type-wrap')) document.getElementById('filter-type-wrap').classList.add('hidden');
    if (document.getElementById('filter-pagesize-wrap')) document.getElementById('filter-pagesize-wrap').classList.add('hidden');
    if (paginationBar) paginationBar.classList.add('hidden');
    if (statusSelect) {
      var optUn = statusSelect.querySelector('option[value="Unassigned"]');
      if (optUn) optUn.remove();
    }
  } else {
    if (adminMonitoringSection) adminMonitoringSection.classList.remove('hidden');
  }

  function showState(st) {
    if (viewDefault) viewDefault.classList.toggle('hidden', st !== 'admin');
    if (viewAnalyst) viewAnalyst.classList.toggle('hidden', st !== 'analyst');
    if (viewSkeleton) viewSkeleton.classList.toggle('hidden', st !== 'skeleton');
    if (viewEmpty) viewEmpty.classList.toggle('hidden', st !== 'empty');
  }

  function prioBadge(p) {
    var cls = 'nids-badge nids-badge-low';
    if (p === 'High' || p === 'Critical') cls = 'nids-badge nids-badge-high';
    else if (p === 'Medium') cls = 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: p || 'Low' });
  }

  function statusBadge(status) {
    var st = status || 'New';
    var cls = 'nids-badge nids-badge-medium';
    if (st === 'New') cls = 'nids-badge nids-badge-medium';
    else if (st === 'Assigned') cls = 'nids-badge nids-badge-analyst';
    else if (st === 'Acknowledged') cls = 'nids-badge nids-badge-info';
    else if (st === 'Investigating') cls = 'nids-badge nids-badge-high';
    else if (st === 'Resolved') cls = 'nids-badge nids-badge-low';
    return el('span', { className: cls, text: st });
  }

  function formatDate(iso) {
    return iso ? String(iso).replace('T', ' ').slice(0, 19) : '—';
  }

  function detailUrl(a) {
    return 'alert-detail.html?id=' + encodeURIComponent(a.id);
  }

  function caseReportUrl(a) {
    if (a.case_report_id) {
      return 'case-report.html?reportId=' + encodeURIComponent(a.case_report_id);
    }
    return 'case-report.html?id=' + encodeURIComponent(a.id);
  }

  function renderAdminMonitoring(summary) {
    if (!summary) return;
    if (statAssigned) statAssigned.textContent = String(summary.assigned || 0);
    if (statUnassigned) statUnassigned.textContent = String(summary.unassigned || 0);
    if (statInvestigating) statInvestigating.textContent = String(summary.investigating || 0);
    if (statResolved) statResolved.textContent = String(summary.resolved || 0);
    if (perAnalystCounts) {
      perAnalystCounts.textContent = '';
      var list = Array.isArray(summary.perAnalyst) ? summary.perAnalyst : [];
      if (!list.length) {
        perAnalystCounts.appendChild(el('span', { className: 'text-[#667085]', text: 'No active analysts' }));
      } else {
        list.forEach(function (item) {
          perAnalystCounts.appendChild(el('span', {
            className: 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] bg-[#F8FAFC] border border-[#D9DEE5] text-[#344054]',
            text: item.name + ' (' + item.analystId + '): ' + item.activeCount + ' active / ' + item.resolvedCount + ' resolved',
          }));
        });
      }
    }
  }

  function closeAssignModal() {
    activeModalAlert = null;
    if (assignModal) assignModal.classList.add('hidden');
  }

  function openAssignModal(alertObj, mode) {
    activeModalAlert = alertObj;
    activeModalMode = mode || 'assign';
    if (assignHeading) {
      assignHeading.textContent = activeModalMode === 'reassign' ? 'Reassign Analyst' : 'Assign Analyst';
    }
    if (assignSubmitBtn) {
      assignSubmitBtn.textContent = activeModalMode === 'reassign' ? 'Reassign Alert' : 'Assign Alert';
    }
    document.getElementById('assign-alert-id').textContent = '#' + alertObj.id;
    var sevEl = document.getElementById('assign-alert-severity');
    sevEl.textContent = '';
    sevEl.appendChild(prioBadge(alertObj.priority));
    document.getElementById('assign-alert-title').textContent = alertObj.title || (alertObj.attack_type + ' Alert');
    document.getElementById('assign-alert-desc').textContent =
      'Source ' + (alertObj.source_ip || '—') + ':' + (alertObj.src_port || 0) +
      ' -> Dest ' + (alertObj.dest_ip || '—') + ':' + (alertObj.dst_port || 0) +
      ' (' + (alertObj.protocol || 'TCP') + ', confidence ' + (Number(alertObj.confidence || 0) * 100).toFixed(1) + '%)';

    if (assignPrioritySelect) {
      assignPrioritySelect.value = alertObj.assignment_priority || alertObj.priority || 'Medium';
    }
    if (assignInstructions) {
      assignInstructions.value = alertObj.instructions || '';
    }
    if (assignAnalystSelect) {
      assignAnalystSelect.innerHTML = '<option value="">Loading active analysts...</option>';
    }
    if (assignSubmitBtn) assignSubmitBtn.disabled = true;
    if (noAnalystsWarn) noAnalystsWarn.classList.add('hidden');
    if (assignModal) assignModal.classList.remove('hidden');

    window.NidsApi.getEligibleAnalysts().then(function (res) {
      if (!res || !res.ok || !res.data) {
        if (assignAnalystSelect) assignAnalystSelect.innerHTML = '<option value="">Failed to load analysts</option>';
        if (window.NidsUI) window.NidsUI.showToast((res && res.error) || 'Failed to load eligible analysts.', 'error');
        return;
      }
      var analysts = Array.isArray(res.data.analysts) ? res.data.analysts : [];
      if (!analysts.length) {
        if (assignAnalystSelect) assignAnalystSelect.innerHTML = '<option value="">No eligible analysts available</option>';
        if (noAnalystsWarn) noAnalystsWarn.classList.remove('hidden');
        if (assignSubmitBtn) assignSubmitBtn.disabled = true;
        return;
      }
      if (noAnalystsWarn) noAnalystsWarn.classList.add('hidden');
      if (assignAnalystSelect) {
        assignAnalystSelect.textContent = '';
        analysts.forEach(function (u) {
          var opt = document.createElement('option');
          opt.value = u.id;
          opt.textContent = u.name + ' (' + u.id + ') — ' + u.email + ' · ' + u.role + ' · ' + u.activeAssignments + ' active';
          if (alertObj.status !== 'Resolved' && alertObj.analyst_id && u.id === alertObj.analyst_id && activeModalMode === 'reassign') {
            opt.disabled = true;
            opt.textContent += ' (Current)';
          }
          assignAnalystSelect.appendChild(opt);
        });
        var firstEnabled = Array.prototype.find.call(assignAnalystSelect.options, function (o) { return !o.disabled; });
        if (firstEnabled) assignAnalystSelect.value = firstEnabled.value;
      }
      if (assignSubmitBtn) assignSubmitBtn.disabled = false;
    }).catch(function () {
      if (assignAnalystSelect) assignAnalystSelect.innerHTML = '<option value="">Backend unreachable</option>';
      if (window.NidsUI) window.NidsUI.showToast('Unable to reach backend to load analysts.', 'error');
    });
  }

  if (assignCloseBtn) assignCloseBtn.addEventListener('click', closeAssignModal);
  if (assignCancelBtn) assignCancelBtn.addEventListener('click', closeAssignModal);
  if (assignModal) {
    assignModal.addEventListener('click', function (e) {
      if (e.target === assignModal) closeAssignModal();
    });
  }

  if (assignForm) {
    assignForm.addEventListener('submit', function (e) {
      e.preventDefault();
      if (!activeModalAlert) return;
      var analystId = assignAnalystSelect ? assignAnalystSelect.value : '';
      if (!analystId) {
        if (window.NidsUI) window.NidsUI.showToast('Please select an active analyst.', 'error');
        return;
      }
      var payload = {
        analyst_id: analystId,
        priority: assignPrioritySelect ? assignPrioritySelect.value : 'Medium',
        instructions: assignInstructions ? assignInstructions.value.trim() : '',
      };
      if (assignSubmitBtn) assignSubmitBtn.disabled = true;

      var fn = activeModalMode === 'reassign' ? window.NidsApi.reassignAlert : window.NidsApi.assignAlert;
      fn(activeModalAlert.id, payload).then(function (res) {
        if (assignSubmitBtn) assignSubmitBtn.disabled = false;
        if (!res || !res.ok) {
          if (window.NidsUI) window.NidsUI.showToast((res && res.error) || 'Assignment failed. Please try again.', 'error');
          return;
        }
        var msg = activeModalMode === 'reassign'
          ? ('Alert #' + activeModalAlert.id + ' reassigned.')
          : ('Alert #' + activeModalAlert.id + ' assigned.');
        closeAssignModal();
        if (window.NidsUI) window.NidsUI.showToast(msg, 'success');
        loadAlerts(true);
      }).catch(function () {
        if (assignSubmitBtn) assignSubmitBtn.disabled = false;
        if (window.NidsUI) window.NidsUI.showToast('Backend unreachable. Assignment was not saved.', 'error');
      });
    });
  }

  function loadAnalystAssignments(silent) {
    if (!silent) showState('skeleton');
    if (errBanner) errBanner.classList.add('hidden');

    var statusFilter = statusSelect ? statusSelect.value : 'all';
    var search = searchInput ? searchInput.value.trim().toLowerCase() : '';

    window.NidsApi.getMyAssignments({ status: statusFilter }).then(function (res) {
      if (!res || !res.ok || !res.data) {
        if (errBanner && errText) {
          errText.textContent = (res && res.error) || 'Unable to load your assigned alerts.';
          errBanner.classList.remove('hidden');
        }
        showState('empty');
        return;
      }

      var items = Array.isArray(res.data.assignments) ? res.data.assignments : [];
      if (search) {
        items = items.filter(function (a) {
          return String(a.id).indexOf(search) !== -1 ||
            (a.title || '').toLowerCase().indexOf(search) !== -1 ||
            (a.instructions || '').toLowerCase().indexOf(search) !== -1 ||
            (a.assigned_by_name || '').toLowerCase().indexOf(search) !== -1;
        });
      }

      if (totalBadge) totalBadge.textContent = items.length + ' assigned alert' + (items.length === 1 ? '' : 's');
      if (summaryPills && currentUser) {
        summaryPills.textContent = 'Analyst: ' + (currentUser.name || currentUser.id);
      }

      if (!items.length) {
        if (emptyTitle && emptyDesc) {
          emptyTitle.textContent = 'No assigned alerts';
          emptyDesc.textContent = 'You currently have no alerts assigned matching the selected filter.';
        }
        showState('empty');
        return;
      }

      analystTbody.textContent = '';
      items.forEach(function (a) {
        var viewLink = el('a', {
          href: detailUrl(a),
          className: 'nids-btn-secondary nids-btn-sm no-underline',
          text: 'View Details',
        });

        var reportLink = el('a', {
          href: caseReportUrl(a),
          className: a.case_report_id ? 'nids-btn-secondary nids-btn-sm no-underline' : 'nids-btn-success nids-btn-sm no-underline',
          text: a.case_report_id ? 'View Case Report' : 'Write Case Report',
        });

        analystTbody.appendChild(el('tr', { className: 'hover:bg-[#F9FAFB]' }, [
          el('td', { className: 'nids-mono font-semibold text-[#101828]', text: '#' + a.id }),
          el('td', { className: 'text-[#101828] font-medium', text: a.title || a.attack_type }),
          el('td', {}, [prioBadge(a.assignment_priority || a.priority)]),
          el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: formatDate(a.assigned_at) }),
          el('td', { className: 'text-[#475467] max-w-[260px] truncate', text: a.instructions || '—' }),
          el('td', {}, [statusBadge(a.status)]),
          el('td', { className: 'text-[#344054]', text: a.assigned_by_name || a.assigned_by || '—' }),
          el('td', { className: 'text-right' }, [
            el('div', { className: 'inline-flex items-center justify-end gap-1.5' }, [viewLink, reportLink]),
          ]),
        ]));
      });

      showState('analyst');
    }).catch(function () {
      if (errBanner && errText) {
        errText.textContent = 'Unable to reach backend server.';
        errBanner.classList.remove('hidden');
      }
      showState('empty');
    });
  }

  function loadAdminAlerts(silent) {
    if (!silent) showState('skeleton');
    if (errBanner) errBanner.classList.add('hidden');

    var params = {
      page: currentPage,
      perPage: pageSize,
      priority: prioritySelect ? prioritySelect.value : 'all',
      attack_type: typeSelect ? typeSelect.value : 'all',
      status: statusSelect ? statusSelect.value : 'all',
      search: searchInput ? searchInput.value.trim() : '',
    };

    Promise.all([
      window.NidsApi.getAlerts(params),
      window.NidsApi.getPrioritySummary(),
    ]).then(function (results) {
      var res = results[0];
      var sumRes = results[1];

      if (!res || !res.ok || !res.data) {
        if (errBanner && errText) {
          errText.textContent = (res && res.error) || 'Unable to load alerts from the server. Please refresh or try again.';
          errBanner.classList.remove('hidden');
        }
        showState('empty');
        return;
      }

      var data = res.data;
      if (data.summary) renderAdminMonitoring(data.summary);

      var items = Array.isArray(data.alerts) ? data.alerts : [];
      var total = Number(data.total || 0);
      if (totalBadge) totalBadge.textContent = total.toLocaleString('en-US') + ' alert' + (total === 1 ? '' : 's');

      if (sumRes && sumRes.ok && sumRes.data && summaryPills) {
        var sd = sumRes.data;
        summaryPills.textContent = 'Severity — High: ' + sd.High + ' · Medium: ' + sd.Medium + ' · Low: ' + sd.Low;
      }

      if (!items.length) {
        if (emptyTitle && emptyDesc) {
          emptyTitle.textContent = 'No alerts in queue';
          emptyDesc.textContent = 'No alerts match the selected filters.';
        }
        if (showingStart) showingStart.textContent = '0';
        if (showingEnd) showingEnd.textContent = '0';
        if (showingTotal) showingTotal.textContent = '0';
        if (paginationWrap) paginationWrap.textContent = '';
        showState('empty');
        return;
      }

      adminTbody.textContent = '';
      items.forEach(function (a) {
        var viewBtn = el('a', {
          href: detailUrl(a),
          className: 'nids-btn-secondary nids-btn-sm no-underline',
          text: 'View',
        });

        var actionNodes = [viewBtn];
        if (a.case_report_id) {
          actionNodes.push(el('a', {
            href: caseReportUrl(a),
            className: 'nids-btn-secondary nids-btn-sm no-underline',
            text: 'View Report',
          }));
        }
        var isAssignedOrResolved = !!(a.analyst_id || a.status === 'Resolved');
        var assignBtn = el('button', {
          type: 'button',
          className: isAssignedOrResolved ? 'nids-btn-secondary nids-btn-sm' : 'nids-btn-primary nids-btn-sm',
          onClick: function () {
            openAssignModal(a, isAssignedOrResolved ? 'reassign' : 'assign');
          },
        }, isAssignedOrResolved ? 'Reassign' : 'Assign');
        actionNodes.push(assignBtn);

        adminTbody.appendChild(el('tr', { className: 'hover:bg-[#F9FAFB]' }, [
          el('td', { className: 'nids-mono font-semibold text-[#101828]', text: '#' + a.id }),
          el('td', { className: 'text-[#101828] font-medium', text: a.title || (a.attack_type + ' · ' + a.protocol) }),
          el('td', {}, [prioBadge(a.priority)]),
          el('td', {}, [statusBadge(a.status)]),
          el('td', { className: 'text-[#344054]', text: a.assigned_to_name ? (a.assigned_to_name + ' (' + a.analyst_id + ')') : 'Unassigned' }),
          el('td', { className: 'text-[#475467]', text: a.assigned_by_name || '—' }),
          el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: formatDate(a.assigned_at) }),
          el('td', { className: 'text-right' }, [
            el('div', { className: 'inline-flex items-center justify-end gap-1.5' }, actionNodes),
          ]),
        ]));
      });

      var startIdx = (currentPage - 1) * pageSize + 1;
      var endIdx = Math.min(total, startIdx + items.length - 1);
      if (showingStart) showingStart.textContent = String(startIdx);
      if (showingEnd) showingEnd.textContent = String(endIdx);
      if (showingTotal) showingTotal.textContent = total.toLocaleString('en-US');

      var totalPages = Math.max(1, Math.ceil(total / pageSize));
      if (paginationWrap) {
        paginationWrap.textContent = '';
        paginationWrap.appendChild(el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-secondary',
          disabled: currentPage <= 1,
          onClick: function () { currentPage -= 1; loadAlerts(); },
        }, 'Previous'));
        paginationWrap.appendChild(el('span', { className: 'px-2 text-[13px]', text: currentPage + ' / ' + totalPages }));
        paginationWrap.appendChild(el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-secondary',
          disabled: currentPage >= totalPages,
          onClick: function () { currentPage += 1; loadAlerts(); },
        }, 'Next'));
      }

      showState('admin');
    }).catch(function () {
      if (errBanner && errText) {
        errText.textContent = 'Unable to reach backend server.';
        errBanner.classList.remove('hidden');
      }
      showState('empty');
    });
  }

  function loadAlerts(silent) {
    if (isAdmin) loadAdminAlerts(silent);
    else loadAnalystAssignments(silent);
  }

  if (searchInput) searchInput.addEventListener('input', function () { currentPage = 1; loadAlerts(); });
  if (typeSelect) typeSelect.addEventListener('change', function () { currentPage = 1; loadAlerts(); });
  if (prioritySelect) prioritySelect.addEventListener('change', function () { currentPage = 1; loadAlerts(); });
  if (statusSelect) statusSelect.addEventListener('change', function () { currentPage = 1; loadAlerts(); });
  if (pageSizeSelect) pageSizeSelect.addEventListener('change', function () { pageSize = Number(pageSizeSelect.value) || 20; currentPage = 1; loadAlerts(); });
  if (clearFiltersBtn) clearFiltersBtn.addEventListener('click', function () {
    if (searchInput) searchInput.value = '';
    if (typeSelect) typeSelect.value = 'all';
    if (prioritySelect) prioritySelect.value = 'all';
    if (statusSelect) statusSelect.value = 'all';
    currentPage = 1;
    loadAlerts();
  });

  var urlStatus = new URLSearchParams(window.location.search).get('status');
  if (urlStatus && statusSelect) statusSelect.value = urlStatus;

  var manualPanel = document.getElementById('admin-manual-alert-panel');
  var manualForm = document.getElementById('manual-alert-form');
  if (manualPanel && isAdmin) {
    manualPanel.classList.remove('hidden');
    if (manualForm) {
      manualForm.addEventListener('submit', function (e) {
        e.preventDefault();
        var payload = {
          attack_type: document.getElementById('ma-type').value,
          confidence: Number(document.getElementById('ma-conf').value || 0.9),
          source_ip: document.getElementById('ma-src').value.trim(),
          dest_ip: document.getElementById('ma-dst').value.trim(),
          analyst_note: document.getElementById('ma-note').value.trim(),
        };
        window.NidsApi.createAlert(payload).then(function (r) {
          if (window.NidsUI) {
            window.NidsUI.showToast(r && r.ok ? ('Alert #' + r.data.id + ' created.') : ((r && r.error) || 'Unable to create alert.'), r && r.ok ? 'success' : 'error');
          }
          if (r && r.ok) {
            manualForm.reset();
            loadAlerts(true);
          }
        });
      });
    }
  }

  loadAlerts(false);
  pollTimer = setInterval(function () { loadAlerts(true); }, 15000);
  window.addEventListener('beforeunload', function () {
    if (pollTimer) clearInterval(pollTimer);
  });
});

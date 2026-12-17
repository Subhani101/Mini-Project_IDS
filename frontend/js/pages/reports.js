/**
 * Security Reports & Regulatory Compliance page:
 * 1) Automatic Case Reports (from resolved alerts/cases)
 * 2) Custom Reports (Admin create, edit, publish, version history, PDF export)
 * 3) Compliance Records (1:1 linked, reviewer-only status updates with required reason)
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var currentUser = (window.NidsAuth && window.NidsAuth.getCurrentUser()) || {};
  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin && window.NidsAuth.isAdmin());
  var isReviewer = isAdmin || currentUser.role === 'Compliance Reviewer' || currentUser.role === 'Compliance';

  var errBanner = document.getElementById('rc-error-banner');
  var errText = document.getElementById('rc-error-text');
  var createBtn = document.getElementById('btn-create-custom-report');
  if (createBtn && isAdmin) createBtn.classList.remove('hidden');

  var state = { autoPage: 1, customPage: 1, cmpPage: 1, perPage: 10 };
  var editingReportId = null;
  var activeDetailReport = null;
  var activeCompId = null;

  function fmtDate(iso) {
    return iso ? String(iso).replace('T', ' ').slice(0, 19) : '—';
  }

  function showErr(msg) {
    if (errBanner && errText) {
      errText.textContent = msg;
      errBanner.classList.remove('hidden');
    }
  }

  function sevBadge(s) {
    var cls = 'nids-badge nids-badge-low';
    if (s === 'High' || s === 'Critical') cls = 'nids-badge nids-badge-high';
    else if (s === 'Medium') cls = 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: s || '—' });
  }

  function cmpBadge(st) {
    var cls = 'nids-badge nids-badge-medium';
    if (st === 'compliant') cls = 'nids-badge nids-badge-low';
    else if (st === 'non_compliant' || st === 'requires_attention') cls = 'nids-badge nids-badge-high';
    else if (st === 'under_review') cls = 'nids-badge nids-badge-info';
    return el('span', { className: cls, text: st || 'pending_review' });
  }

  function rptStatusBadge(st) {
    var cls = st === 'published' ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: st || 'draft' });
  }

  function renderPagination(wrapId, showingId, page, total, perPage, onPage) {
    var wrap = document.getElementById(wrapId);
    var show = document.getElementById(showingId);
    var totalPages = Math.max(1, Math.ceil(total / perPage));
    if (show) {
      var s = total ? ((page - 1) * perPage + 1) : 0;
      var e = Math.min(total, page * perPage);
      show.textContent = 'Showing ' + s + ' to ' + e + ' of ' + total;
    }
    if (!wrap) return;
    wrap.textContent = '';
    wrap.appendChild(el('button', {
      type: 'button',
      className: 'nids-btn-secondary nids-btn-sm',
      disabled: page <= 1,
      onClick: function () { onPage(page - 1); },
    }, 'Previous'));
    wrap.appendChild(el('span', { className: 'px-2', text: page + ' / ' + totalPages }));
    wrap.appendChild(el('button', {
      type: 'button',
      className: 'nids-btn-secondary nids-btn-sm',
      disabled: page >= totalPages,
      onClick: function () { onPage(page + 1); },
    }, 'Next'));
  }

  function triggerPdfDownload(reportId) {
    window.NidsApi.downloadReportPdf(reportId).then(function (blob) {
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = reportId + '.pdf';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    }).catch(function (err) {
      if (window.NidsUI) window.NidsUI.showToast(err.message || 'PDF export failed.', 'error');
    });
  }

  function sharedReportFilters() {
    var sortVal = (document.getElementById('rpt-sort') ? document.getElementById('rpt-sort').value : 'createdAt:desc').split(':');
    return {
      search: document.getElementById('rpt-search') ? document.getElementById('rpt-search').value.trim() : '',
      severity: document.getElementById('rpt-filter-severity') ? document.getElementById('rpt-filter-severity').value : 'all',
      priority: document.getElementById('rpt-filter-priority') ? document.getElementById('rpt-filter-priority').value : 'all',
      status: document.getElementById('rpt-filter-status') ? document.getElementById('rpt-filter-status').value : 'all',
      dateFrom: document.getElementById('rpt-filter-from') ? document.getElementById('rpt-filter-from').value : '',
      dateTo: document.getElementById('rpt-filter-to') ? document.getElementById('rpt-filter-to').value : '',
      sortBy: sortVal[0] || 'createdAt',
      sortDir: sortVal[1] || 'desc',
    };
  }

  function loadAutomaticReports() {
    var params = Object.assign(sharedReportFilters(), {
      reportKind: 'automatic',
      page: state.autoPage,
      perPage: state.perPage,
    });
    window.NidsApi.getReports(params).then(function (res) {
      var tbody = document.getElementById('auto-reports-tbody');
      if (!res || !res.ok || !res.data) {
        showErr((res && res.error) || 'Failed to load automatic case reports.');
        return;
      }
      var items = res.data.reports || [];
      var total = Number(res.data.total || 0);
      var cnt = document.getElementById('auto-rpt-count');
      if (cnt) cnt.textContent = total + ' report' + (total === 1 ? '' : 's');
      renderPagination('auto-pagination', 'auto-showing', state.autoPage, total, state.perPage, function (p) {
        state.autoPage = p;
        loadAutomaticReports();
      });

      tbody.textContent = '';
      if (!items.length) {
        tbody.appendChild(el('tr', {}, [
          el('td', { colSpan: 9, className: 'px-4 py-6 text-center text-[#667085]', text: 'No automatic case reports found.' }),
        ]));
        return;
      }

      items.forEach(function (r) {
        var alertLink = r.alertId != null
          ? el('a', { href: 'alert-detail.html?id=' + encodeURIComponent(r.alertId), className: 'nids-mono text-[#1D4ED8] hover:underline', text: '#' + r.alertId })
          : el('span', { text: '—' });
        var caseLink = r.caseId
          ? el('a', { href: 'case-report.html?reportId=' + encodeURIComponent(r.caseId), className: 'nids-mono text-[#1D4ED8] hover:underline', text: r.caseId })
          : el('span', { text: '—' });
        var compNode = r.complianceRecordId
          ? el('button', {
              type: 'button',
              className: 'cursor-pointer',
              onClick: function () { openComplianceModal(r.complianceRecordId); },
            }, [cmpBadge(r.complianceStatus || 'pending_review')])
          : el('span', { text: '—' });

        tbody.appendChild(el('tr', { className: 'hover:bg-[#F9FAFB]' }, [
          el('td', { className: 'nids-mono font-semibold text-[#101828]', text: r.id }),
          el('td', { className: 'font-medium text-[#101828]', text: r.title }),
          el('td', {}, [alertLink]),
          el('td', {}, [caseLink]),
          el('td', {}, [sevBadge(r.severity || r.priority)]),
          el('td', { text: r.assignedAnalystName || r.createdBy || '—' }),
          el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: fmtDate(r.resolvedAt || r.createdAt) }),
          el('td', {}, [compNode]),
          el('td', { className: 'text-right' }, [
            el('div', { className: 'inline-flex items-center gap-1.5' }, [
              el('button', { type: 'button', className: 'nids-btn-secondary nids-btn-sm', onClick: function () { openReportDetail(r.id); } }, 'View'),
              el('button', { type: 'button', className: 'nids-btn-secondary nids-btn-sm', onClick: function () { triggerPdfDownload(r.id); } }, 'PDF'),
            ]),
          ]),
        ]));
      });
    });
  }

  function loadCustomReports() {
    var params = Object.assign(sharedReportFilters(), {
      reportKind: 'custom',
      page: state.customPage,
      perPage: state.perPage,
    });
    window.NidsApi.getReports(params).then(function (res) {
      var tbody = document.getElementById('custom-reports-tbody');
      if (!res || !res.ok || !res.data) return;
      var items = res.data.reports || [];
      var total = Number(res.data.total || 0);
      var cnt = document.getElementById('custom-rpt-count');
      if (cnt) cnt.textContent = total + ' report' + (total === 1 ? '' : 's');
      renderPagination('custom-pagination', 'custom-showing', state.customPage, total, state.perPage, function (p) {
        state.customPage = p;
        loadCustomReports();
      });

      tbody.textContent = '';
      if (!items.length) {
        tbody.appendChild(el('tr', {}, [
          el('td', { colSpan: 8, className: 'px-4 py-6 text-center text-[#667085]', text: 'No custom reports created yet.' }),
        ]));
        return;
      }

      items.forEach(function (r) {
        var actions = [
          el('button', { type: 'button', className: 'nids-btn-secondary nids-btn-sm', onClick: function () { openReportDetail(r.id); } }, 'View / History'),
          el('button', { type: 'button', className: 'nids-btn-secondary nids-btn-sm', onClick: function () { triggerPdfDownload(r.id); } }, 'PDF'),
        ];
        if (isAdmin) {
          actions.push(el('button', { type: 'button', className: 'nids-btn-secondary nids-btn-sm', onClick: function () { openCustomReportModal(r); } }, 'Edit'));
          if (r.status !== 'published') {
            actions.push(el('button', {
              type: 'button',
              className: 'nids-btn-primary nids-btn-sm',
              onClick: function () {
                window.NidsApi.publishReport(r.id).then(function (pr) {
                  if (!pr || !pr.ok) {
                    window.NidsUI.showToast((pr && pr.error) || 'Publish failed.', 'error');
                    return;
                  }
                  window.NidsUI.showToast('Report ' + r.id + ' published.', 'success');
                  loadCustomReports();
                });
              },
            }, 'Publish'));
          }
        }

        tbody.appendChild(el('tr', { className: 'hover:bg-[#F9FAFB]' }, [
          el('td', { className: 'nids-mono font-semibold text-[#101828]', text: r.id }),
          el('td', { className: 'font-medium text-[#101828]', text: r.title }),
          el('td', { text: r.category || r.type || '—' }),
          el('td', {}, [rptStatusBadge(r.status)]),
          el('td', { className: 'nids-mono', text: 'v' + (r.version || 1) }),
          el('td', { text: r.createdBy || '—' }),
          el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: fmtDate(r.updatedAt || r.createdAt) }),
          el('td', { className: 'text-right' }, [
            el('div', { className: 'inline-flex items-center justify-end gap-1.5' }, actions),
          ]),
        ]));
      });
    });
  }

  function loadComplianceRecords() {
    var params = {
      page: state.cmpPage,
      perPage: state.perPage,
      framework: document.getElementById('cmp-filter-framework') ? document.getElementById('cmp-filter-framework').value : 'all',
      status: document.getElementById('cmp-filter-status') ? document.getElementById('cmp-filter-status').value : 'all',
      search: document.getElementById('cmp-search') ? document.getElementById('cmp-search').value.trim() : '',
    };
    window.NidsApi.getComplianceRecords(params).then(function (res) {
      var tbody = document.getElementById('compliance-tbody');
      if (!res || !res.ok || !res.data) return;

      var s = res.data.summary || {};
      document.getElementById('cmp-stat-pending').textContent = String(s.pending_review || 0);
      document.getElementById('cmp-stat-under').textContent = String(s.under_review || 0);
      document.getElementById('cmp-stat-compliant').textContent = String(s.compliant || 0);
      document.getElementById('cmp-stat-attention').textContent = String(s.attention || 0);

      var items = res.data.records || [];
      var total = Number(res.data.total || 0);
      renderPagination('cmp-pagination', 'cmp-showing', state.cmpPage, total, state.perPage, function (p) {
        state.cmpPage = p;
        loadComplianceRecords();
      });

      tbody.textContent = '';
      if (!items.length) {
        tbody.appendChild(el('tr', {}, [
          el('td', { colSpan: 10, className: 'px-4 py-6 text-center text-[#667085]', text: 'No compliance records found.' }),
        ]));
        return;
      }

      items.forEach(function (c) {
        var alertLink = c.alertId != null
          ? el('a', { href: 'alert-detail.html?id=' + encodeURIComponent(c.alertId), className: 'nids-mono text-[#1D4ED8] hover:underline', text: '#' + c.alertId })
          : el('span', { text: '—' });
        var repBtn = c.reportId
          ? el('button', { type: 'button', className: 'nids-mono text-[#1D4ED8] hover:underline cursor-pointer', onClick: function () { openReportDetail(c.reportId); } }, c.reportId)
          : el('span', { text: '—' });

        tbody.appendChild(el('tr', { className: 'hover:bg-[#F9FAFB]' }, [
          el('td', { className: 'nids-mono font-semibold text-[#101828]', text: c.id }),
          el('td', { text: c.framework }),
          el('td', { text: c.category || '—' }),
          el('td', {}, [sevBadge(c.severity)]),
          el('td', {}, [alertLink]),
          el('td', {}, [repBtn]),
          el('td', {}, [cmpBadge(c.status)]),
          el('td', { text: c.reviewedByName || 'Pending' }),
          el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: fmtDate(c.lastUpdated) }),
          el('td', { className: 'text-right' }, [
            el('button', {
              type: 'button',
              className: 'nids-btn-secondary nids-btn-sm',
              onClick: function () { openComplianceModal(c.id); },
            }, isReviewer ? 'Review' : 'View'),
          ]),
        ]));
      });
    });
  }

  // ── Custom Report Create / Edit Modal ──────────────────────────────────
  var crModal = document.getElementById('custom-report-modal');
  var crForm = document.getElementById('custom-report-form');

  function openCustomReportModal(existing) {
    editingReportId = existing ? existing.id : null;
    document.getElementById('cr-modal-title').textContent = existing ? ('Edit Report ' + existing.id) : 'Create Custom Report';
    document.getElementById('crf-save-draft').textContent = existing ? 'Save New Version' : 'Save Draft';
    var body = (existing && existing.body) || {};
    document.getElementById('crf-title').value = existing ? existing.title : '';
    document.getElementById('crf-category').value = existing ? (existing.category || '') : '';
    document.getElementById('crf-period').value = body.reportingPeriod || (existing ? existing.range : '');
    document.getElementById('crf-severity').value = (existing && existing.severity) || 'Medium';
    document.getElementById('crf-priority').value = (existing && existing.priority) || 'Medium';
    document.getElementById('crf-description').value = existing ? (existing.description || '') : '';
    document.getElementById('crf-incident').value = body.incidentDetails || '';
    document.getElementById('crf-findings').value = body.findings || '';
    document.getElementById('crf-investigation').value = body.investigationSummary || '';
    document.getElementById('crf-actions').value = body.actionsTaken || '';
    document.getElementById('crf-recommendations').value = body.recommendations || '';
    document.getElementById('crf-compliance-refs').value = body.complianceReferences || '';
    document.getElementById('crf-conclusion').value = body.conclusion || '';
    if (crModal) crModal.classList.remove('hidden');
  }

  function closeCustomReportModal() {
    editingReportId = null;
    if (crModal) crModal.classList.add('hidden');
  }

  if (createBtn) createBtn.addEventListener('click', function () { openCustomReportModal(null); });
  if (document.getElementById('cr-modal-close')) document.getElementById('cr-modal-close').addEventListener('click', closeCustomReportModal);
  if (document.getElementById('crf-cancel')) document.getElementById('crf-cancel').addEventListener('click', closeCustomReportModal);

  if (crForm) {
    crForm.addEventListener('submit', function (e) {
      e.preventDefault();
      var payload = {
        reportKind: 'custom',
        title: document.getElementById('crf-title').value.trim(),
        category: document.getElementById('crf-category').value.trim(),
        dateRange: document.getElementById('crf-period').value.trim() || 'Custom',
        severity: document.getElementById('crf-severity').value,
        priority: document.getElementById('crf-priority').value,
        description: document.getElementById('crf-description').value.trim(),
        body: {
          reportingPeriod: document.getElementById('crf-period').value.trim(),
          incidentDetails: document.getElementById('crf-incident').value.trim(),
          findings: document.getElementById('crf-findings').value.trim(),
          investigationSummary: document.getElementById('crf-investigation').value.trim(),
          actionsTaken: document.getElementById('crf-actions').value.trim(),
          recommendations: document.getElementById('crf-recommendations').value.trim(),
          complianceReferences: document.getElementById('crf-compliance-refs').value.trim(),
          conclusion: document.getElementById('crf-conclusion').value.trim(),
        },
      };
      var req = editingReportId
        ? window.NidsApi.updateCustomReport(editingReportId, payload)
        : window.NidsApi.createCustomReport(Object.assign(payload, { status: 'draft' }));
      req.then(function (res) {
        if (!res || !res.ok) {
          window.NidsUI.showToast((res && res.error) || 'Could not save report.', 'error');
          return;
        }
        window.NidsUI.showToast(editingReportId ? ('Report updated to v' + res.data.version + '.') : ('Draft ' + res.data.id + ' created.'), 'success');
        closeCustomReportModal();
        loadCustomReports();
      });
    });
  }

  // ── Report Detail & Versions Modal ──────────────────────────────────────
  var rdModal = document.getElementById('report-detail-modal');
  if (document.getElementById('rd-modal-close')) {
    document.getElementById('rd-modal-close').addEventListener('click', function () { rdModal.classList.add('hidden'); });
  }
  if (document.getElementById('rd-export-pdf')) {
    document.getElementById('rd-export-pdf').addEventListener('click', function () {
      if (activeDetailReport) triggerPdfDownload(activeDetailReport.id);
    });
  }

  function openReportDetail(reportId) {
    Promise.all([
      window.NidsApi.getReportDetail(reportId),
      window.NidsApi.getReportVersions(reportId),
    ]).then(function (results) {
      var res = results[0];
      var verRes = results[1];
      if (!res || !res.ok || !res.data) {
        window.NidsUI.showToast((res && res.error) || 'Failed to load report details.', 'error');
        return;
      }
      var r = res.data;
      activeDetailReport = r;
      document.getElementById('rd-modal-title').textContent = r.title;
      document.getElementById('rd-modal-subtitle').textContent = r.id + ' · ' + r.reportKind + ' · ' + r.status + ' · v' + (r.version || 1);

      var bodyEl = document.getElementById('rd-modal-body');
      bodyEl.textContent = '';

      var links = [];
      if (r.alertId != null) {
        links.push(el('a', { href: 'alert-detail.html?id=' + encodeURIComponent(r.alertId), className: 'nids-btn-secondary nids-btn-sm no-underline', text: 'Alert #' + r.alertId }));
      }
      if (r.caseId) {
        links.push(el('a', { href: 'case-report.html?reportId=' + encodeURIComponent(r.caseId), className: 'nids-btn-secondary nids-btn-sm no-underline', text: 'Case ' + r.caseId }));
      }
      if (r.complianceRecord && r.complianceRecord.id) {
        links.push(el('button', {
          type: 'button',
          className: 'nids-btn-secondary nids-btn-sm',
          onClick: function () { rdModal.classList.add('hidden'); openComplianceModal(r.complianceRecord.id); },
        }, 'Compliance ' + r.complianceRecord.id + ' (' + r.complianceRecord.status + ')'));
      }
      if (links.length) bodyEl.appendChild(el('div', { className: 'flex flex-wrap gap-2 pb-2 border-b border-[#E4E7EC]' }, links));

      var fields = r.reportKind === 'automatic'
        ? [
            ['Source Engine', r.source],
            ['Attack Category', r.attackCategory],
            ['Endpoints', (r.sourceIp || '—') + ' -> ' + (r.destIp || '—')],
            ['Detection Timestamp', fmtDate(r.detectedAt)],
            ['Assigned Analyst', r.assignedAnalystName || r.createdBy],
            ['Resolution Timestamp', fmtDate(r.resolvedAt)],
            ['Resolution Summary', r.resolutionSummary],
            ['Actions Taken', r.actionsTaken],
            ['Investigation Details', r.investigationDetails],
            ['Evidence References', (r.evidenceRefs || []).join(', ')],
          ]
        : [
            ['Category', r.category],
            ['Description', r.description],
            ['Reporting Period', (r.body && r.body.reportingPeriod) || r.range],
            ['Incident Details', r.body && r.body.incidentDetails],
            ['Findings', r.body && r.body.findings],
            ['Investigation Summary', r.body && r.body.investigationSummary],
            ['Actions Taken', r.body && r.body.actionsTaken],
            ['Recommendations', r.body && r.body.recommendations],
            ['Compliance References', r.body && r.body.complianceReferences],
            ['Conclusion', r.body && r.body.conclusion],
          ];

      fields.forEach(function (pair) {
        if (!pair[1]) return;
        bodyEl.appendChild(el('div', { className: 'p-2.5 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC]' }, [
          el('div', { className: 'text-[11px] uppercase font-semibold text-[#64748B]', text: pair[0] }),
          el('div', { className: 'text-[#101828] mt-0.5 whitespace-pre-wrap', text: String(pair[1]) }),
        ]));
      });

      var versions = (verRes && verRes.ok && verRes.data && verRes.data.versions) || [];
      if (versions.length) {
        bodyEl.appendChild(el('div', { className: 'text-[12px] font-semibold uppercase text-[#64748B] pt-2', text: 'Version History (' + versions.length + ')' }));
        versions.forEach(function (v) {
          bodyEl.appendChild(el('div', { className: 'p-2 rounded-[4px] border border-[#E4E7EC] flex items-center justify-between text-[12px]' }, [
            el('span', { className: 'font-semibold', text: 'v' + v.version + ' — ' + (v.editedByName || v.editedBy) }),
            el('span', { className: 'nids-mono text-[#475467]', text: fmtDate(v.editedAt) }),
          ]));
        });
      }

      rdModal.classList.remove('hidden');
    });
  }

  // ── Compliance Detail & Reviewer Modal ──────────────────────────────────
  var cmpModal = document.getElementById('compliance-modal');
  var cmpStatusForm = document.getElementById('cmp-status-form');
  if (document.getElementById('cmp-modal-close')) {
    document.getElementById('cmp-modal-close').addEventListener('click', function () { cmpModal.classList.add('hidden'); });
  }

  function openComplianceModal(compId) {
    window.NidsApi.getComplianceDetail(compId).then(function (res) {
      if (!res || !res.ok || !res.data) {
        window.NidsUI.showToast((res && res.error) || 'Failed to load compliance record.', 'error');
        return;
      }
      var c = res.data;
      activeCompId = c.id;
      document.getElementById('cmp-modal-title').textContent = 'Compliance ' + c.id + ' (' + c.framework + ')';
      var det = document.getElementById('cmp-modal-details');
      det.textContent = '';

      var links = [];
      if (c.alertId != null) {
        links.push(el('a', { href: 'alert-detail.html?id=' + encodeURIComponent(c.alertId), className: 'nids-btn-secondary nids-btn-sm no-underline', text: 'Investigation / Alert #' + c.alertId }));
      }
      if (c.reportId) {
        links.push(el('button', { type: 'button', className: 'nids-btn-secondary nids-btn-sm', onClick: function () { cmpModal.classList.add('hidden'); openReportDetail(c.reportId); } }, 'Report ' + c.reportId));
      }
      if (links.length) det.appendChild(el('div', { className: 'flex flex-wrap gap-2 pb-2 border-b border-[#E4E7EC]' }, links));

      det.appendChild(el('div', { className: 'flex items-center gap-2' }, [
        el('span', { className: 'font-semibold', text: 'Current Status:' }),
        cmpBadge(c.status),
        sevBadge(c.severity),
      ]));
      det.appendChild(el('p', { text: 'Category: ' + (c.category || '—') }));
      det.appendChild(el('p', { text: 'Resolution Details: ' + (c.resolutionDetails || '—') }));
      det.appendChild(el('p', { text: 'Last Reviewer: ' + (c.reviewedByName ? (c.reviewedByName + ' at ' + fmtDate(c.reviewedAt)) : 'Pending review') }));
      if (c.reviewReason) det.appendChild(el('p', { text: 'Review Reason: ' + c.reviewReason }));

      if (cmpStatusForm) {
        cmpStatusForm.classList.toggle('hidden', !isReviewer);
        document.getElementById('cmp-new-status').value = c.status;
        document.getElementById('cmp-reason').value = '';
      }
      cmpModal.classList.remove('hidden');
    });
  }

  if (cmpStatusForm) {
    cmpStatusForm.addEventListener('submit', function (e) {
      e.preventDefault();
      if (!activeCompId) return;
      var st = document.getElementById('cmp-new-status').value;
      var reason = document.getElementById('cmp-reason').value.trim();
      if (reason.length < 3) {
        window.NidsUI.showToast('Please enter a review reason.', 'error');
        return;
      }
      window.NidsApi.updateComplianceStatus(activeCompId, st, reason).then(function (res) {
        if (!res || !res.ok) {
          window.NidsUI.showToast((res && res.error) || 'Failed to update compliance status.', 'error');
          return;
        }
        window.NidsUI.showToast('Compliance status updated to ' + res.data.status + '.', 'success');
        cmpModal.classList.add('hidden');
        loadComplianceRecords();
        loadAutomaticReports();
      });
    });
  }

  function loadAll() {
    if (errBanner) errBanner.classList.add('hidden');
    loadAutomaticReports();
    loadCustomReports();
    loadComplianceRecords();
  }

  ['rpt-search', 'rpt-filter-severity', 'rpt-filter-priority', 'rpt-filter-status', 'rpt-filter-from', 'rpt-filter-to', 'rpt-sort'].forEach(function (id) {
    var node = document.getElementById(id);
    if (node) node.addEventListener(id === 'rpt-search' ? 'input' : 'change', function () {
      state.autoPage = 1;
      state.customPage = 1;
      loadAutomaticReports();
      loadCustomReports();
    });
  });

  if (document.getElementById('rpt-reset-filters')) {
    document.getElementById('rpt-reset-filters').addEventListener('click', function () {
      document.getElementById('rpt-search').value = '';
      document.getElementById('rpt-filter-severity').value = 'all';
      document.getElementById('rpt-filter-priority').value = 'all';
      document.getElementById('rpt-filter-status').value = 'all';
      document.getElementById('rpt-filter-from').value = '';
      document.getElementById('rpt-filter-to').value = '';
      document.getElementById('rpt-sort').value = 'createdAt:desc';
      state.autoPage = 1;
      state.customPage = 1;
      loadAutomaticReports();
      loadCustomReports();
    });
  }

  ['cmp-search', 'cmp-filter-framework', 'cmp-filter-status'].forEach(function (id) {
    var node = document.getElementById(id);
    if (node) node.addEventListener(id === 'cmp-search' ? 'input' : 'change', function () {
      state.cmpPage = 1;
      loadComplianceRecords();
    });
  });

  loadAll();

  var qs = new URLSearchParams(window.location.search);
  if (qs.get('reportId')) openReportDetail(qs.get('reportId'));
  else if (qs.get('complianceId')) openComplianceModal(qs.get('complianceId'));
});

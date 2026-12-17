/**
 * Alert Investigation & Detail page:
 * - Source/Dest IP, detection details, severity, instructions
 * - Workflow transitions: Acknowledge -> Start Investigating -> Resolve
 * - Append-only timestamped investigation notes
 * - Full assignment & status change history
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var loadingView = document.getElementById('view-loading');
  var notfoundView = document.getElementById('view-notfound');
  var mainView = document.getElementById('view-main');
  var notfoundHeading = document.getElementById('notfound-heading');
  var notfoundMsg = document.getElementById('notfound-msg');

  var btnAck = document.getElementById('btn-acknowledge');
  var btnInv = document.getElementById('btn-investigate');
  var btnRes = document.getElementById('btn-resolve');
  var workflowHint = document.getElementById('ad-workflow-hint');
  var noteInput = document.getElementById('new-note-input');
  var btnAddNote = document.getElementById('btn-add-note');

  function showView(name) {
    if (loadingView) loadingView.classList.toggle('hidden', name !== 'loading');
    if (notfoundView) notfoundView.classList.toggle('hidden', name !== 'notfound');
    if (mainView) mainView.classList.toggle('hidden', name !== 'default');
  }

  function formatDate(iso) {
    return iso ? String(iso).replace('T', ' ').slice(0, 19) : '—';
  }

  var alertId = new URLSearchParams(window.location.search).get('id');
  if (!alertId) {
    if (notfoundMsg) notfoundMsg.textContent = 'Missing ?id= parameter.';
    showView('notfound');
    return;
  }

  function statusBadgeCls(st) {
    if (st === 'New') return 'nids-badge nids-badge-medium';
    if (st === 'Assigned') return 'nids-badge nids-badge-analyst';
    if (st === 'Acknowledged') return 'nids-badge nids-badge-info';
    if (st === 'Investigating') return 'nids-badge nids-badge-high';
    if (st === 'Resolved') return 'nids-badge nids-badge-low';
    return 'nids-badge nids-badge-info';
  }

  function renderNotes(notes) {
    var notesEl = document.getElementById('ad-notes-list');
    if (!notesEl) return;
    notesEl.textContent = '';
    if (!notes || !notes.length) {
      notesEl.appendChild(el('p', { className: 'text-[#64748B]', text: 'No investigation notes recorded yet.' }));
      return;
    }
    notes.forEach(function (n) {
      notesEl.appendChild(el('div', { className: 'p-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC]' }, [
        el('div', { className: 'flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#475467] mb-1' }, [
          el('span', { className: 'font-semibold text-[#101828]', text: (n.author_name || n.author_id) + ' (' + (n.author_role || 'Analyst') + ')' }),
          el('span', { className: 'nids-mono', text: formatDate(n.created_at) }),
        ]),
        el('p', { className: 'text-[#101828] whitespace-pre-wrap', text: n.note }),
      ]));
    });
  }

  function renderHistory(historyData) {
    var histEl = document.getElementById('ad-history-list');
    if (!histEl) return;
    histEl.textContent = '';

    var assignments = (historyData && historyData.assignments) || [];
    var statusHistory = (historyData && historyData.statusHistory) || [];

    if (!assignments.length && !statusHistory.length) {
      histEl.appendChild(el('p', { className: 'text-[#64748B]', text: 'No assignment or status history recorded yet.' }));
      return;
    }

    if (assignments.length) {
      histEl.appendChild(el('div', { className: 'text-[12px] font-semibold uppercase text-[#64748B] mt-1', text: 'Assignments' }));
      assignments.forEach(function (asn) {
        histEl.appendChild(el('div', { className: 'p-2.5 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2' }, [
          el('div', {}, [
            el('span', { className: 'font-semibold text-[#101828]', text: asn.assigned_by_name + ' assigned to ' + asn.analyst_name + ' (' + asn.analyst_id + ')' }),
            el('span', { className: 'text-[#475467] ml-2', text: 'Priority: ' + asn.priority + ' · Status: ' + asn.assignment_status }),
          ]),
          el('span', { className: 'nids-mono text-[12px] text-[#475467]', text: formatDate(asn.assigned_at) + (asn.closed_at ? ' (closed ' + formatDate(asn.closed_at) + ')' : '') }),
        ]));
      });
    }

    if (statusHistory.length) {
      histEl.appendChild(el('div', { className: 'text-[12px] font-semibold uppercase text-[#64748B] mt-3', text: 'Status Transitions' }));
      statusHistory.forEach(function (h) {
        histEl.appendChild(el('div', { className: 'p-2.5 rounded-[4px] bg-white border border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2' }, [
          el('div', {}, [
            el('span', { className: 'font-semibold text-[#101828]', text: (h.from_status || '—') + ' → ' + h.to_status }),
            el('span', { className: 'text-[#475467] ml-2', text: 'by ' + h.changed_by_name + ' (' + h.changed_by_role + ')' }),
            h.note ? el('div', { className: 'text-[12px] text-[#475467] mt-0.5', text: h.note }) : null,
          ].filter(Boolean)),
          el('span', { className: 'nids-mono text-[12px] text-[#475467]', text: formatDate(h.created_at) }),
        ]));
      });
    }
  }

  function updateWorkflowButtons(a) {
    var st = a.status || 'New';
    var hasActiveAsn = !!a.assignment_id && st !== 'Resolved';
    if (btnAck) btnAck.disabled = !(hasActiveAsn && st === 'Assigned');
    if (btnInv) btnInv.disabled = !(hasActiveAsn && (st === 'Assigned' || st === 'Acknowledged'));
    if (btnRes) btnRes.disabled = !(hasActiveAsn && (st === 'Acknowledged' || st === 'Investigating'));

    if (workflowHint) {
      if (st === 'New') workflowHint.textContent = 'This alert is unassigned. An Admin must assign it before investigation can begin.';
      else if (st === 'Assigned') workflowHint.textContent = 'Click Acknowledge or Start Investigating to begin triage.';
      else if (st === 'Acknowledged') workflowHint.textContent = 'Click Start Investigating to work the alert, or Resolve once complete.';
      else if (st === 'Investigating') workflowHint.textContent = 'Investigation in progress. Add notes and click Resolve when complete.';
      else if (st === 'Resolved') workflowHint.textContent = 'This alert is Resolved.';
    }
  }

  function renderAlert(a) {
    document.title = 'NIDS - Alert #' + a.id;
    document.getElementById('ad-id').textContent = 'Alert #' + a.id;
    document.getElementById('ad-title').textContent = a.title || ('Alert #' + a.id + ' · ' + a.attack_type);
    document.getElementById('ad-created').textContent = 'Created ' + formatDate(a.created_at);

    var pHolder = document.getElementById('ad-priority-badge');
    pHolder.textContent = '';
    var pCls = a.priority === 'High' ? 'nids-badge nids-badge-high' : (a.priority === 'Medium' ? 'nids-badge nids-badge-medium' : 'nids-badge nids-badge-low');
    pHolder.appendChild(el('span', { className: pCls, text: a.priority }));

    var sHolder = document.getElementById('ad-status-badge');
    sHolder.textContent = '';
    sHolder.appendChild(el('span', { className: statusBadgeCls(a.status), text: a.status }));

    document.getElementById('ad-score').textContent = Number(a.priority_score || 0).toFixed(4);
    document.getElementById('ad-weight-formula').textContent = 'weight ' + a.severity_weight + ' × confidence ' + Number(a.confidence || 0).toFixed(4);
    document.getElementById('ad-confidence').textContent = (Number(a.confidence || 0) * 100).toFixed(1) + '%';
    document.getElementById('ad-flow-endpoints').textContent = (a.source_ip || '—') + ':' + (a.src_port || 0) + ' → ' + (a.dest_ip || '—') + ':' + (a.dst_port || 0);
    document.getElementById('ad-flow-meta').textContent = 'Protocol: ' + (a.protocol || 'TCP') + ' · Flow start: ' + (a.flow_start || '—');

    document.getElementById('ad-assigned-to').textContent = a.assigned_to_name ? (a.assigned_to_name + ' (' + a.analyst_id + ')') : 'Unassigned';
    document.getElementById('ad-assigned-by').textContent = a.assigned_by_name || '—';
    document.getElementById('ad-assigned-at').textContent = formatDate(a.assigned_at);
    document.getElementById('ad-assign-priority').textContent = a.assignment_priority || '—';
    document.getElementById('ad-instructions').textContent = a.instructions || 'No instructions provided.';

    var featsEl = document.getElementById('ad-top-features');
    featsEl.textContent = '';
    var feats = Array.isArray(a.top_features) ? a.top_features : [];
    if (!feats.length) {
      featsEl.appendChild(el('p', { className: 'text-[#64748B]', text: 'No feature explanation attached to this alert.' }));
    } else {
      feats.forEach(function (f) {
        featsEl.appendChild(el('div', { className: 'flex items-center justify-between p-2 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] nids-mono' }, [
          el('span', { text: (f.feature || 'feature') + ' = ' + (f.value != null ? f.value : '—') }),
          el('span', { className: 'font-semibold', text: String(f.contribution != null ? f.contribution : '') }),
        ]));
      });
    }

    renderNotes(a.notes || []);
    updateWorkflowButtons(a);

    var crBtn = document.getElementById('btn-case-report');
    if (crBtn) {
      if (a.case_report_id) {
        crBtn.href = 'case-report.html?reportId=' + encodeURIComponent(a.case_report_id);
        crBtn.textContent = 'View Case Report';
      } else {
        crBtn.href = 'case-report.html?id=' + encodeURIComponent(a.id);
        crBtn.textContent = 'Write Case Report';
      }
    }

    var autoRepBtn = document.getElementById('btn-auto-report');
    if (autoRepBtn) {
      if (a.report_id) {
        autoRepBtn.href = 'reports.html?reportId=' + encodeURIComponent(a.report_id);
        autoRepBtn.classList.remove('hidden');
      } else {
        autoRepBtn.classList.add('hidden');
      }
    }

    var cmpBtn = document.getElementById('btn-compliance-record');
    if (cmpBtn) {
      if (a.compliance_record_id) {
        cmpBtn.href = 'reports.html?complianceId=' + encodeURIComponent(a.compliance_record_id);
        cmpBtn.classList.remove('hidden');
      } else {
        cmpBtn.classList.add('hidden');
      }
    }
  }

  function loadAll() {
    Promise.all([
      window.NidsApi.getAlert(alertId),
      window.NidsApi.getAlertHistory(alertId),
    ]).then(function (results) {
      var res = results[0];
      var histRes = results[1];
      if (!res || !res.ok || !res.data) {
        if (notfoundHeading) notfoundHeading.textContent = (res && res.status === 403) ? 'Access Denied' : 'Alert not found';
        if (notfoundMsg) notfoundMsg.textContent = (res && res.error) || 'Alert not found.';
        showView('notfound');
        return;
      }
      renderAlert(res.data);
      if (histRes && histRes.ok && histRes.data) {
        renderHistory(histRes.data);
      }
      showView('default');
    }).catch(function () {
      if (notfoundMsg) notfoundMsg.textContent = 'Unable to reach backend server.';
      showView('notfound');
    });
  }

  function transitionTo(newStatus) {
    var note = noteInput ? noteInput.value.trim() : '';
    window.NidsApi.updateAlertStatus(alertId, newStatus, note).then(function (res) {
      if (!res || !res.ok) {
        window.NidsUI.showToast((res && res.error) || 'Status update failed.', 'error');
        return;
      }
      if (noteInput && note) noteInput.value = '';
      window.NidsUI.showToast('Alert status updated to ' + res.data.status + '.', 'success');
      loadAll();
    }).catch(function () {
      window.NidsUI.showToast('Backend unreachable. Status was not updated.', 'error');
    });
  }

  if (btnAck) btnAck.addEventListener('click', function () { transitionTo('Acknowledged'); });
  if (btnInv) btnInv.addEventListener('click', function () { transitionTo('Investigating'); });
  if (btnRes) btnRes.addEventListener('click', function () { transitionTo('Resolved'); });

  if (btnAddNote) {
    btnAddNote.addEventListener('click', function () {
      var note = noteInput ? noteInput.value.trim() : '';
      if (!note) {
        window.NidsUI.showToast('Please enter a note before submitting.', 'error');
        return;
      }
      window.NidsApi.addAlertNote(alertId, note).then(function (res) {
        if (!res || !res.ok) {
          window.NidsUI.showToast((res && res.error) || 'Could not save note.', 'error');
          return;
        }
        if (noteInput) noteInput.value = '';
        window.NidsUI.showToast('Investigation note added.', 'success');
        loadAll();
      }).catch(function () {
        window.NidsUI.showToast('Backend unreachable. Note was not saved.', 'error');
      });
    });
  }

  showView('loading');
  loadAll();
});

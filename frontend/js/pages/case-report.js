/**
 * Case Report page: create/submit a case report to close an alert,
 * or view a saved case report in the same layout.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var qs = new URLSearchParams(window.location.search);
  var alertIdParam = qs.get('id');
  var reportIdParam = qs.get('reportId');
  var initialClassification = qs.get('classification');

  var loadingEl = document.getElementById('cr-loading');
  var errorStateEl = document.getElementById('cr-error-state');
  var errorStateMsg = document.getElementById('cr-error-state-msg');
  var mainEl = document.getElementById('cr-main');

  var headingEl = document.getElementById('cr-heading');
  var breadcrumbId = document.getElementById('cr-breadcrumb-id');
  var formBanner = document.getElementById('cr-form-banner');
  var formBannerText = document.getElementById('cr-form-banner-text');
  var readonlyBanner = document.getElementById('cr-readonly-banner');
  var readonlyMeta = document.getElementById('cr-readonly-meta');
  var readonlyIncident = document.getElementById('cr-readonly-incident');
  var origTbody = document.getElementById('cr-original-alert-tbody');

  var rationaleEl = document.getElementById('cr-rationale');
  var templateHintEl = document.getElementById('cr-template-hint');
  var rteWrap = document.getElementById('cr-rte-wrap');
  var rteToolbar = document.getElementById('cr-rte-toolbar');
  var editorEl = document.getElementById('cr-editor');
  var readonlyHtmlEl = document.getElementById('cr-readonly-html');

  var detailsToggle = document.getElementById('cr-details-toggle');
  var detailsChevron = document.getElementById('cr-details-chevron');
  var detailsBody = document.getElementById('cr-details-body');
  var evidenceGrid = document.getElementById('cr-evidence-grid');
  var topFeaturesEl = document.getElementById('cr-top-features');

  var submitBar = document.getElementById('cr-submit-bar');
  var submitBtn = document.getElementById('cr-submit-btn');

  var currentAlert = null;
  var isReadOnly = false;
  var drafts = { 'True Positive': null, 'False Positive': null };
  var activeClassification = (initialClassification === 'False Positive') ? 'False Positive' : 'True Positive';

  function showView(name) {
    if (loadingEl) loadingEl.classList.toggle('hidden', name !== 'loading');
    if (errorStateEl) errorStateEl.classList.toggle('hidden', name !== 'error');
    if (mainEl) mainEl.classList.toggle('hidden', name !== 'main');
  }

  function showFormBanner(msg) {
    if (!formBanner || !formBannerText) return;
    formBannerText.textContent = msg;
    formBanner.classList.remove('hidden');
  }

  function hideFormBanner() {
    if (formBanner) formBanner.classList.add('hidden');
  }

  function formatDate(iso) {
    return (iso || '—').replace('T', ' ').slice(0, 19);
  }

  function prioBadge(p) {
    var cls = 'nids-badge nids-badge-low';
    if (p === 'High') cls = 'nids-badge nids-badge-high';
    else if (p === 'Medium') cls = 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: p || 'Low' });
  }

  function buildTemplateHtml(classification, alertObj) {
    var detectedAt = formatDate(alertObj && (alertObj.flow_start || alertObj.created_at));
    var src = (alertObj && alertObj.source_ip) ? alertObj.source_ip : 'Not recorded';
    var dst = (alertObj && alertObj.dest_ip) ? alertObj.dest_ip : 'Not recorded';

    if (classification === 'False Positive') {
      return (
        '<h3>1. Time of Activity</h3>' +
        '<p>Detected at ' + detectedAt + ' UTC</p>' +
        '<h3>2. List of Related Entities</h3>' +
        '<p>Source: ' + src + ' | Destination: ' + dst + '</p>' +
        '<h3>3. Reason for Classifying as False Positive</h3>' +
        '<p>Document why this activity is benign or expected...</p>'
      );
    }

    return (
      '<h3>1. Time of Activity</h3>' +
      '<p>Detected at ' + detectedAt + ' UTC</p>' +
      '<h3>2. List of Affected Entities</h3>' +
      '<p>Source: ' + src + ' | Destination: ' + dst + '</p>' +
      '<h3>3. Reason for Classifying as True Positive</h3>' +
      '<p>Document the confirmed indicators and observed behavior...</p>' +
      '<h3>4. Reason for Escalating the Alert</h3>' +
      '<p>Explain escalation criteria or state why escalation is not required...</p>' +
      '<h3>5. Recommended Remediation Actions</h3>' +
      '<p>List containment, blocking, or follow-up actions...</p>' +
      '<h3>6. List of Attack Indicators</h3>' +
      '<p>Include relevant IPs, ports, protocols, and observed patterns...</p>'
    );
  }

  function applyClassificationTemplate(classification) {
    if (isReadOnly || !editorEl) return;
    if (activeClassification && editorEl.innerHTML.trim()) {
      drafts[activeClassification] = editorEl.innerHTML;
    }
    activeClassification = classification;
    editorEl.innerHTML = drafts[classification] || buildTemplateHtml(classification, currentAlert);
    if (templateHintEl) {
      templateHintEl.textContent = classification + ' template active';
    }
  }

  function renderOriginalAlertTable(a) {
    if (!origTbody) return;
    origTbody.textContent = '';
    var ruleText = (a.attack_type || 'Alert') + ' (' + (a.protocol || 'TCP') + ')';
    var descText = 'Traffic from ' + (a.source_ip || '—') + ':' + (a.src_port || 0) + ' to ' + (a.dest_ip || '—') + ':' + (a.dst_port || 0) +
      ' (confidence ' + (Number(a.confidence || 0) * 100).toFixed(1) + '%)';

    origTbody.appendChild(el('tr', {}, [
      el('td', { className: 'nids-mono font-semibold text-[#101828]', text: '#' + a.id }),
      el('td', { className: 'font-medium text-[#101828]', text: ruleText }),
      el('td', { className: 'text-[#475467]', text: descText }),
      el('td', { className: 'font-semibold text-[#101828]', text: a.attack_type || '—' }),
      el('td', {}, [prioBadge(a.priority)]),
      el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: formatDate(a.created_at) }),
    ]));
  }

  function renderEvidence(a) {
    if (evidenceGrid) {
      evidenceGrid.textContent = '';
      var pairs = [
        ['Source IP & Port', (a.source_ip || '—') + ':' + (a.src_port != null ? a.src_port : '—')],
        ['Destination IP & Port', (a.dest_ip || '—') + ':' + (a.dst_port != null ? a.dst_port : '—')],
        ['Protocol', a.protocol || '—'],
        ['Flow Start', formatDate(a.flow_start)],
        ['Detector Confidence', a.confidence != null ? (Number(a.confidence) * 100).toFixed(1) + '%' : '—'],
        ['Priority Score', a.priority_score != null ? Number(a.priority_score).toFixed(4) : '—'],
        ['Severity Weight', a.severity_weight != null ? String(a.severity_weight) : '—'],
        ['Upload / Source Batch', a.upload_id || 'Live / Manual'],
        ['Row Number', a.row_number != null ? String(a.row_number) : '—'],
        ['Assigned Analyst', a.assigned_to_name || 'Unassigned'],
        ['Closed At', a.closed_at ? formatDate(a.closed_at) : 'Open'],
        ['Analyst Note', a.analyst_note || 'Not recorded'],
      ];
      pairs.forEach(function (pair) {
        evidenceGrid.appendChild(el('div', { className: 'p-2.5 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC]' }, [
          el('div', { className: 'text-[11px] uppercase font-semibold text-[#475467]', text: pair[0] }),
          el('div', { className: 'nids-mono text-[13px] text-[#101828] mt-0.5 break-all', text: pair[1] }),
        ]));
      });
    }

    if (topFeaturesEl) {
      topFeaturesEl.textContent = '';
      var feats = Array.isArray(a.top_features) ? a.top_features : [];
      if (!feats.length) {
        topFeaturesEl.appendChild(el('p', { className: 'text-[#475467]', text: 'No contributing feature evidence recorded for this event.' }));
      } else {
        feats.forEach(function (f) {
          topFeaturesEl.appendChild(el('div', { className: 'flex items-center justify-between p-2 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] nids-mono' }, [
            el('span', { text: (f.feature || 'feature') + ' = ' + (f.value != null ? f.value : '—') }),
            el('span', { className: 'font-semibold text-[#101828]', text: f.contribution != null ? String(f.contribution) : '' }),
          ]));
        });
      }
    }
  }

  function renderSavedReport(report) {
    isReadOnly = true;
    var a = report.alert || { id: report.alertId };
    currentAlert = a;

    document.title = 'NIDS - Case Report ' + report.id;
    if (headingEl) headingEl.textContent = 'Case report for event ID: ' + a.id;
    if (breadcrumbId) breadcrumbId.textContent = report.id;

    if (readonlyBanner) readonlyBanner.classList.remove('hidden');
    if (readonlyMeta) {
      readonlyMeta.textContent = 'Submitted by ' + (report.analystName || 'Analyst') + ' on ' + formatDate(report.createdAt) + ' · Classification: ' + report.classification;
    }
    if (readonlyIncident) {
      readonlyIncident.textContent = report.incidentCode ? ('Escalated Incident: ' + report.incidentCode) : ('Escalation: ' + (report.requiresEscalation || 'No'));
    }

    renderOriginalAlertTable(a);
    renderEvidence(a);

    document.querySelectorAll('input[name="cr-classification"]').forEach(function (r) {
      r.checked = (r.value === report.classification);
      r.disabled = true;
    });
    document.querySelectorAll('input[name="cr-escalation"]').forEach(function (r) {
      r.checked = (r.value === report.requiresEscalation);
      r.disabled = true;
    });

    if (rationaleEl) {
      rationaleEl.value = report.rationale || '';
      rationaleEl.disabled = true;
    }
    if (templateHintEl) templateHintEl.textContent = 'Saved report (' + report.classification + ')';
    if (rteWrap) rteWrap.classList.add('hidden');
    if (readonlyHtmlEl) {
      readonlyHtmlEl.classList.remove('hidden');
      readonlyHtmlEl.innerHTML = report.reportHtml || '';
    }
    if (submitBar) submitBar.classList.add('hidden');

    showView('main');
  }

  function renderEditableAlert(a) {
    if (a.case_report_id) {
      window.NidsApi.getCaseReport(a.case_report_id).then(function (rRes) {
        if (rRes && rRes.ok && rRes.data) {
          renderSavedReport(rRes.data);
        } else {
          if (errorStateMsg) errorStateMsg.textContent = 'This alert is already closed, and its case report could not be loaded.';
          showView('error');
        }
      });
      return;
    }

    isReadOnly = false;
    currentAlert = a;
    document.title = 'NIDS - Case Report #' + a.id;
    if (headingEl) headingEl.textContent = 'Case report for event ID: ' + a.id;
    if (breadcrumbId) breadcrumbId.textContent = 'Event #' + a.id;

    renderOriginalAlertTable(a);
    renderEvidence(a);

    document.querySelectorAll('input[name="cr-classification"]').forEach(function (r) {
      r.checked = (r.value === activeClassification);
    });
    if (editorEl) {
      editorEl.innerHTML = buildTemplateHtml(activeClassification, a);
    }
    if (templateHintEl) {
      templateHintEl.textContent = activeClassification + ' template active';
    }

    showView('main');
  }

  // Toolbar commands
  if (rteToolbar && editorEl) {
    rteToolbar.addEventListener('click', function (e) {
      var btn = e.target.closest('button[data-cmd]');
      if (!btn || isReadOnly) return;
      var cmd = btn.getAttribute('data-cmd');
      var val = btn.getAttribute('data-val') || null;
      editorEl.focus();
      document.execCommand(cmd, false, val);
    });
  }

  // Classification change
  document.querySelectorAll('input[name="cr-classification"]').forEach(function (radio) {
    radio.addEventListener('change', function () {
      if (this.checked) applyClassificationTemplate(this.value);
    });
  });

  // Expandable alert details
  if (detailsToggle && detailsBody) {
    detailsToggle.addEventListener('click', function () {
      var expanded = detailsToggle.getAttribute('aria-expanded') === 'true';
      detailsToggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
      detailsBody.classList.toggle('hidden', expanded);
      if (detailsChevron) {
        detailsChevron.style.transform = expanded ? 'rotate(0deg)' : 'rotate(180deg)';
      }
    });
  }

  // Submit and close alert
  if (submitBtn) {
    submitBtn.addEventListener('click', function () {
      if (!currentAlert || isReadOnly) return;
      hideFormBanner();

      var clsInput = document.querySelector('input[name="cr-classification"]:checked');
      var escInput = document.querySelector('input[name="cr-escalation"]:checked');
      var classification = clsInput ? clsInput.value : '';
      var requiresEscalation = escInput ? escInput.value : '';
      var rationale = rationaleEl ? rationaleEl.value.trim() : '';
      var reportHtml = editorEl ? editorEl.innerHTML.trim() : '';
      var plainText = editorEl ? (editorEl.textContent || '').trim() : '';

      if (classification !== 'True Positive' && classification !== 'False Positive') {
        showFormBanner('Please select True Positive or False Positive before submitting.');
        return;
      }
      if (plainText.length < 15) {
        showFormBanner('Please complete the case report details in the editor before submitting.');
        return;
      }
      if (requiresEscalation !== 'Yes' && requiresEscalation !== 'No') {
        showFormBanner('Please answer whether this alert requires escalation.');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Submitting...';

      window.NidsApi.submitCaseReport(currentAlert.id, {
        classification: classification,
        rationale: rationale,
        reportHtml: reportHtml,
        requiresEscalation: requiresEscalation,
      }).then(function (res) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Submit and close alert';

        if (!res || !res.ok || !res.data) {
          showFormBanner('Unable to save the case report and close this alert. Please review your entries and try again.');
          return;
        }

        if (window.NidsUI) {
          window.NidsUI.showToast('Case report saved and Alert #' + currentAlert.id + ' closed.', 'success');
        }
        renderSavedReport(res.data);
      });
    });
  }

  // Initial load
  showView('loading');
  if (reportIdParam) {
    window.NidsApi.getCaseReport(reportIdParam).then(function (res) {
      if (!res || !res.ok || !res.data) {
        if (errorStateMsg) errorStateMsg.textContent = 'The requested case report could not be found.';
        showView('error');
        return;
      }
      renderSavedReport(res.data);
    });
  } else if (alertIdParam) {
    window.NidsApi.getAlert(alertIdParam).then(function (res) {
      if (!res || !res.ok || !res.data) {
        if (errorStateMsg) errorStateMsg.textContent = 'The requested alert could not be found.';
        showView('error');
        return;
      }
      renderEditableAlert(res.data);
    });
  } else {
    if (errorStateMsg) errorStateMsg.textContent = 'No alert or case report ID was specified.';
    showView('error');
  }
});

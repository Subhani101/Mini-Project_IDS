/**
 * Alert Detail page interactions.
 * Loads strictly by ?id= (shows Not Found if missing).
 * Renders all 12 explainability sections using NidsUI.el / textContent only.
 * Saving an analyst note does NOT change review status.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var loadingView = document.getElementById('view-loading');
  var notfoundView = document.getElementById('view-notfound');
  var mainView = document.getElementById('view-main');
  var notfoundMsg = document.getElementById('notfound-msg');

  function showView(name) {
    if (loadingView) loadingView.classList.toggle('hidden', name !== 'loading');
    if (notfoundView) notfoundView.classList.toggle('hidden', name !== 'notfound');
    if (mainView) mainView.classList.toggle('hidden', name !== 'default');
  }

  var params = new URLSearchParams(window.location.search);
  var alertId = params.get('id');
  if (!alertId) {
    if (notfoundMsg) notfoundMsg.textContent = 'No alert ID was supplied in the URL (?id=...).';
    showView('notfound');
    return;
  }

  var RULE_DESCRIPTIONS = {
    burst_new_connections: 'Detects a high rate of new connections per 10 seconds with a high proportion of incomplete handshakes.',
    port_sweep: 'Detects one source host probing more distinct destination ports within 10 seconds than the configured threshold.',
    sensitive_port_probe: 'Detects repeated incomplete connection attempts to remote login/management ports (SSH, Telnet, FTP, RDP).',
    traffic_rate_spike: 'Detects completed traffic volume significantly above the learned or default baseline rate.',
  };

  function setText(id, val) {
    var node = document.getElementById(id);
    if (node) node.textContent = val;
  }

  function makeBadge(text, cls) {
    return el('span', { className: cls, text: text });
  }

  function prioBadge(p) {
    var cls = 'nids-badge nids-badge-medium';
    if (p === 'Critical') cls = 'nids-badge nids-badge-critical';
    else if (p === 'High') cls = 'nids-badge nids-badge-high';
    else if (p === 'Low') cls = 'nids-badge nids-badge-low';
    else if (p === 'Informational') cls = 'nids-badge nids-badge-info';
    return makeBadge(p || 'Medium', cls);
  }

  function sourceBadge(src) {
    var s = String(src || 'simulation').toLowerCase();
    if (s === 'live') return makeBadge('Live', 'nids-label-live');
    if (s === 'pcap') return makeBadge('PCAP', 'nids-label-pcap');
    return makeBadge('Simulation', 'nids-label-sim');
  }

  function renderStatusBadge(st) {
    var holder = document.getElementById('ad-status-badge');
    var pill = document.getElementById('ad-review-status-pill');
    var statusText = st || 'Unreviewed';
    if (pill) pill.textContent = statusText;
    if (!holder) return;
    holder.textContent = '';
    var cls = 'nids-badge nids-badge-info';
    if (statusText === 'Confirmed') cls = 'nids-badge nids-badge-high';
    else if (statusText === 'False Positive') cls = 'nids-badge nids-badge-low';
    else if (statusText === 'Needs more investigation' || statusText === 'Quarantined') cls = 'nids-badge nids-badge-medium';
    holder.appendChild(makeBadge(statusText, cls));
  }

  function renderAlert(a, expData) {
    document.title = 'NIDS - ' + a.id;
    setText('ad-breadcrumb-id', a.id);
    setText('ad-title', a.id + ' · ' + (a.category || a.attack_type || 'Suspicious activity'));
    setText('ad-detected-time', 'Detected ' + ((a.timestamp || '').replace('T', ' ').slice(0, 19) || '—'));

    var prioHolder = document.getElementById('ad-priority-badge');
    if (prioHolder) {
      prioHolder.textContent = '';
      prioHolder.appendChild(prioBadge(a.priority || a.priority_label));
    }

    var sevHolder = document.getElementById('ad-severity-badge');
    if (sevHolder) {
      sevHolder.textContent = '';
      var sev = a.severity || 'Medium';
      var sevCls = sev === 'High' ? 'nids-badge nids-badge-high' : (sev === 'Low' ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-medium');
      sevHolder.appendChild(makeBadge('Severity: ' + sev, sevCls));
    }

    renderStatusBadge(a.review_status || a.status);

    var methodHolder = document.getElementById('ad-method-badge');
    if (methodHolder) {
      methodHolder.textContent = '';
      methodHolder.appendChild(
        a.detection_method === 'rule'
          ? makeBadge('Rule-based', 'nids-label-rule')
          : makeBadge('Future ML', 'nids-label-future-ml')
      );
    }

    var srcHolder = document.getElementById('ad-source-badge');
    if (srcHolder) {
      srcHolder.textContent = '';
      srcHolder.appendChild(sourceBadge(a.source));
    }

    // 7. Three separate scores
    setText('ad-score-confidence', ((Number(a.confidence || 0) * 100).toFixed(0)) + '%');
    setText('ad-score-severity', a.severity || 'Medium');
    setText('ad-score-priority', (a.priority || a.priority_label || 'Medium') + (a.priority_score ? (' (' + a.priority_score + ' pts)') : ''));

    // 2. Why this alert was generated (no "attack confirmed" unless confirmed by analyst)
    var revSt = a.review_status || a.status || 'Unreviewed';
    var whyPrefix = revSt === 'Confirmed'
      ? 'This alert was confirmed by an analyst. '
      : 'Rule matched — marked as suspicious / needs investigation (not confirmed as an attack unless verified by an analyst). ';
    setText('ad-why-paragraph', whyPrefix + (a.evidence || 'Observed flow counters exceeded configured rule thresholds.'));

    // 3. Rule that triggered
    var ruleKey = a.rule || a.subtype || 'rule_matched';
    setText('ad-rule-name', ruleKey);
    setText('ad-rule-version', 'v' + (a.rule_version || '1.0'));
    setText('ad-rule-category', a.category || a.attack_type || 'Suspicious pattern');
    setText('ad-rule-desc', RULE_DESCRIPTIONS[ruleKey] || 'Header and flow-rate threshold rule evaluated over rolling 10-second windows.');

    // 4. Evidence table
    var evTbody = document.getElementById('ad-evidence-tbody');
    if (evTbody) {
      evTbody.textContent = '';
      var items = (a.evidence_items && a.evidence_items.length)
        ? a.evidence_items
        : ((expData && expData.evidence_items && expData.evidence_items.length)
          ? expData.evidence_items
          : [{ metric: 'rule_evidence', observed: a.evidence || 'Threshold matched', threshold: 'Configured rule limit', baseline: 'Normal traffic' }]);
      items.forEach(function (item) {
        evTbody.appendChild(el('tr', {}, [
          el('td', { className: 'nids-mono font-medium', text: item.metric }),
          el('td', { className: 'text-right nids-kpi-num font-semibold text-[#B42318]', text: String(item.observed) }),
          el('td', { className: 'text-right nids-kpi-num', text: String(item.threshold) }),
          el('td', { className: 'text-right nids-kpi-num text-[#64748B]', text: String(item.baseline) }),
        ]));
      });
    }

    // 5. Source & destination
    setText('ad-src', (a.src_ip || '—') + ' : ' + (a.src_port != null ? a.src_port : '0'));
    setText('ad-dst', (a.dst_ip || '—') + ' : ' + (a.dst_port != null ? a.dst_port : '0'));
    setText('ad-proto', String(a.protocol || a.protocol_type || 'TCP').toUpperCase());
    setText('ad-first-seen', (a.first_seen || a.timestamp || '—').replace('T', ' ').slice(0, 19));
    setText('ad-last-seen', (a.last_seen || a.timestamp || '—').replace('T', ' ').slice(0, 19));
    setText('ad-times-seen', String(a.times_seen || 1));

    // 6. Traffic stats
    var st = a.traffic_stats || {};
    setText('ad-stat-packets', Number(st.packets != null ? st.packets : (a.count || 1)).toLocaleString('en-US'));
    setText('ad-stat-bytes', Number(st.bytes != null ? st.bytes : ((a.src_bytes || 0) + (a.dst_bytes || 0))).toLocaleString('en-US'));
    setText('ad-stat-duration', Number(st.duration_s != null ? st.duration_s : (a.duration || 0)).toFixed(1) + ' s');
    setText('ad-stat-rate', Number(st.rate_bps || 0).toLocaleString('en-US') + ' B/s');
    var flagsObj = st.tcp_flags || (a.flag ? { flag: a.flag } : {});
    var flagParts = Object.keys(flagsObj).map(function (k) { return k + '=' + flagsObj[k]; });
    setText('ad-stat-flags', flagParts.length ? flagParts.join(', ') : 'None recorded');

    // 8. Priority breakdown
    var reasonsList = document.getElementById('ad-prio-reasons');
    var reasons = (a.priority_reasons && a.priority_reasons.length) ? a.priority_reasons : [
      { factor: 'Severity weight', points: a.severity_weight || 2 },
      { factor: 'Evidence strength', points: Number((Number(a.confidence || 0.7) * 3).toFixed(1)) },
      { factor: 'Repeat occurrences', points: Number(a.times_seen || 1) > 1 ? 1.0 : 0.0 },
      { factor: 'Destination importance', points: 1.0 },
      { factor: 'Correlated events', points: 0.0 },
    ];
    if (reasonsList) {
      reasonsList.textContent = '';
      var sum = 0;
      reasons.forEach(function (r) {
        sum += Number(r.points || 0);
        reasonsList.appendChild(el('li', { className: 'flex items-center justify-between py-1 border-b border-[#F2F4F7] last:border-b-0' }, [
          el('span', { className: 'text-[#475467]', text: r.factor }),
          el('span', { className: 'nids-kpi-num font-semibold text-[#101828]', text: '+' + Number(r.points || 0).toFixed(1) }),
        ]));
      });
      setText('ad-prio-total', (a.priority || a.priority_label || 'Medium') + ' (' + sum.toFixed(1) + ' pts)');
    }

    // 9. Recommended steps
    var stepsEl = document.getElementById('ad-steps-list');
    if (stepsEl) {
      stepsEl.textContent = '';
      var steps = (a.recommended_steps && a.recommended_steps.length) ? a.recommended_steps : [
        'Verify whether the source host belongs to an authorized test or workstation.',
        'Check recent flows between ' + (a.src_ip || 'source') + ' and ' + (a.dst_ip || 'destination') + '.',
        'Record an analyst note and mark the alert Confirmed, False Positive, or Needs more investigation.',
      ];
      steps.forEach(function (step) {
        stepsEl.appendChild(el('li', { text: step }));
      });
    }

    // 10. Related alerts
    var relEl = document.getElementById('ad-related-list');
    if (relEl) {
      relEl.textContent = '';
      var related = a.related_alerts || [];
      if (!related.length) {
        relEl.appendChild(el('p', { className: 'text-[#64748B]', text: 'No related alerts found for these hosts.' }));
      } else {
        related.forEach(function (rel) {
          relEl.appendChild(el('a', {
            href: 'alert-detail.html?id=' + encodeURIComponent(rel.id),
            className: 'flex items-center justify-between p-2 rounded-[4px] border border-[#E4E7EC] hover:bg-[#F8FAFC] text-[#101828]',
          }, [
            el('span', { className: 'nids-mono font-medium text-[#1D4ED8]', text: rel.id }),
            el('span', { className: 'text-[#475467]', text: rel.category || rel.attack_type || 'Alert' }),
            el('span', { className: 'text-[12px] text-[#64748B]', text: rel.priority || '' }),
          ]));
        });
      }
    }

    // 11. Note field
    var noteArea = document.getElementById('analyst-note');
    if (noteArea && a.analyst_note) noteArea.value = a.analyst_note;

    // 12. Reserved Future ML block
    var mlText = document.getElementById('ad-future-ml-text');
    var mlList = document.getElementById('ad-sample-ml-list');
    var expFeatures = (a.explanation && a.explanation.length) ? a.explanation : ((expData && expData.features) || []);
    if (a.detection_method !== 'rule' && expFeatures.length && mlList && mlText) {
      mlText.textContent = 'ML analysis: sample dataset prototype feature weights (' + (a.explanation_method || 'TreeSHAP') + '). Live ML scoring is reserved for Future ML.';
      mlList.textContent = '';
      mlList.classList.remove('hidden');
      expFeatures.slice(0, 5).forEach(function (f) {
        mlList.appendChild(el('div', { className: 'flex justify-between text-[12px] nids-mono' }, [
          el('span', { text: f.feature + ' = ' + f.value }),
          el('span', { text: (Number(f.contribution) >= 0 ? '+' : '') + f.contribution }),
        ]));
      });
    }
  }

  showView('loading');
  Promise.all([
    window.NidsApi.getAlert(alertId),
    window.NidsApi.getExplanation(alertId),
  ]).then(function (results) {
    var alertRes = results[0];
    var expRes = results[1];
    if (!alertRes || !alertRes.ok || !alertRes.data) {
      if (notfoundMsg) notfoundMsg.textContent = 'Alert "' + alertId + '" was not found.';
      showView('notfound');
      return;
    }
    renderAlert(alertRes.data, expRes && expRes.ok ? expRes.data : null);
    showView('default');
  }).catch(function () {
    showView('notfound');
  });

  function sendReview(decision, toastMsg) {
    var noteArea = document.getElementById('analyst-note');
    var note = noteArea ? noteArea.value.trim() : '';
    window.NidsApi.reviewAlert(alertId, decision, note).then(function (res) {
      if (!res || !res.ok || !res.data) {
        window.NidsUI.showToast((res && res.error) || 'Failed to save review.', 'error');
        return;
      }
      renderStatusBadge(res.data.review_status || res.data.status);
      window.NidsUI.showToast(toastMsg, 'success');
    });
  }

  var btnSaveNote = document.getElementById('btn-save-note');
  var btnConfirm = document.getElementById('btn-confirm-attack');
  var btnFalsePos = document.getElementById('btn-false-positive');
  var btnInvestigate = document.getElementById('btn-needs-investigation');

  // Saving a note MUST NOT change the review status
  if (btnSaveNote) btnSaveNote.addEventListener('click', function () {
    var noteArea = document.getElementById('analyst-note');
    if (!noteArea || !noteArea.value.trim()) {
      window.NidsUI.showToast('Enter a note before saving.', 'error');
      return;
    }
    sendReview('note_only', 'Analyst note saved (review status unchanged).');
  });
  if (btnConfirm) btnConfirm.addEventListener('click', function () {
    sendReview('Confirmed', 'Alert confirmed by analyst.');
  });
  if (btnFalsePos) btnFalsePos.addEventListener('click', function () {
    sendReview('False Positive', 'Marked as False Positive.');
  });
  if (btnInvestigate) btnInvestigate.addEventListener('click', function () {
    sendReview('Needs more investigation', 'Marked as Needs more investigation.');
  });
});

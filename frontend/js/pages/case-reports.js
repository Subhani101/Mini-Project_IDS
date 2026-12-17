/**
 * Case Reports history page: lists saved case reports with linked alert details.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var tbody = document.getElementById('crs-tbody');
  var tableWrap = document.getElementById('crs-table-wrap');
  var loadingEl = document.getElementById('crs-loading');
  var emptyEl = document.getElementById('crs-empty');
  var totalBadge = document.getElementById('crs-total-badge');
  var errBanner = document.getElementById('crs-error-banner');

  function showState(st) {
    if (tableWrap) tableWrap.classList.toggle('hidden', st !== 'default');
    if (loadingEl) loadingEl.classList.toggle('hidden', st !== 'loading');
    if (emptyEl) emptyEl.classList.toggle('hidden', st !== 'empty');
  }

  function prioBadge(p) {
    var cls = 'nids-badge nids-badge-low';
    if (p === 'High') cls = 'nids-badge nids-badge-high';
    else if (p === 'Medium') cls = 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: p || 'Low' });
  }

  function classBadge(c) {
    var cls = c === 'True Positive' ? 'nids-badge nids-badge-high' : 'nids-badge nids-badge-low';
    return el('span', { className: cls, text: c || '—' });
  }

  function formatDate(iso) {
    return (iso || '—').replace('T', ' ').slice(0, 19);
  }

  showState('loading');
  window.NidsApi.getCaseReports().then(function (res) {
    if (!res || !res.ok || !res.data) {
      if (errBanner) errBanner.classList.remove('hidden');
      if (totalBadge) totalBadge.textContent = '0 reports';
      showState('empty');
      return;
    }

    var reports = Array.isArray(res.data.reports) ? res.data.reports : [];
    if (totalBadge) {
      totalBadge.textContent = reports.length + ' report' + (reports.length === 1 ? '' : 's');
    }

    if (!reports.length) {
      showState('empty');
      return;
    }

    tbody.textContent = '';
    reports.forEach(function (r) {
      var sum = r.alertSummary || {};
      var linkedText = (sum.attack_type || 'Alert') + ' · ' + (sum.source_ip || '—') + ' -> ' + (sum.dest_ip || '—');
      var escText = r.requiresEscalation === 'Yes'
        ? ('Yes' + (r.incidentCode ? ' (' + r.incidentCode + ')' : ''))
        : 'No';
      var viewUrl = 'case-report.html?reportId=' + encodeURIComponent(r.id);

      tbody.appendChild(el('tr', {
        className: 'hover:bg-[#F9FAFB] cursor-pointer',
        onClick: function () { window.location.href = viewUrl; },
      }, [
        el('td', { className: 'nids-mono font-semibold text-[#101828]', text: r.id }),
        el('td', { className: 'nids-mono text-[#101828]', text: '#' + r.alertId }),
        el('td', { className: 'text-[#101828]', text: linkedText }),
        el('td', {}, [prioBadge(sum.priority)]),
        el('td', {}, [classBadge(r.classification)]),
        el('td', { className: 'nids-mono text-[12px] text-[#475467]', text: escText }),
        el('td', { className: 'text-[#475467]', text: r.analystName || '—' }),
        el('td', { className: 'nids-mono text-[#475467] whitespace-nowrap', text: formatDate(r.createdAt) }),
        el('td', { className: 'text-right' }, [
          el('a', {
            href: viewUrl,
            className: 'nids-btn-secondary nids-btn-sm no-underline',
            text: 'Open report',
            onClick: function (e) { e.stopPropagation(); },
          }),
        ]),
      ]));
    });

    showState('default');
  });
});

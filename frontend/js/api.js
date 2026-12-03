/**
 * NIDS Data Access Layer (js/api.js)
 *
 * ALL pages get data ONLY through window.NidsApi.
 * Flip USE_MOCK to false and set API_BASE_URL in config.js (or here) to switch
 * from js/mock/*.json to the Flask backend.
 *
 * Every method returns Promise<{ ok: true, data } | { ok: false, error }>.
 */
(function () {
  'use strict';

  var USE_MOCK = true;
  var API_BASE_URL = '/api/v1';
  var MOCK_DELAY_MS = 180;
  var STORE_KEY = 'nids_mock_state_v2';

  function getConfig() {
    var c = window.NidsConfig || {};
    return {
      USE_MOCK: typeof c.USE_MOCK === 'boolean' ? c.USE_MOCK : USE_MOCK,
      API_BASE_URL: c.API_BASE_URL || API_BASE_URL,
    };
  }

  function ok(data) { return { ok: true, data: data }; }
  function fail(msg) { return { ok: false, error: msg || 'Request failed.' }; }

  function wait(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms || MOCK_DELAY_MS); });
  }

  function authHeaders() {
    var tok = window.NidsAuth ? window.NidsAuth.getToken() : sessionStorage.getItem('nids_token');
    var h = { 'Content-Type': 'application/json' };
    if (tok) h['Authorization'] = 'Bearer ' + tok;
    return h;
  }

  function realFetch(method, path, body, isFormData) {
    var url = getConfig().API_BASE_URL + path;
    var opts = { method: method, headers: authHeaders() };
    if (isFormData) {
      delete opts.headers['Content-Type'];
      opts.body = body;
    } else if (body !== undefined) {
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts)
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (payload) {
          if (!r.ok) return fail(payload.error || payload.message || ('HTTP ' + r.status));
          return ok(payload.data !== undefined ? payload.data : payload);
        });
      })
      .catch(function (err) {
        return fail(err && err.message ? err.message : 'Network error');
      });
  }

  /* ── Mock JSON loader with sessionStorage state persistence ── */
  var memoryStore = null;

  function getMockPath(filename) {
    var p = (window.location && window.location.pathname) || '';
    return p.indexOf('/pages/') !== -1 ? ('../js/mock/' + filename) : ('js/mock/' + filename);
  }

  function loadJson(filename) {
    return fetch(getMockPath(filename))
      .then(function (r) {
        if (!r.ok) throw new Error('Failed to load ' + filename);
        return r.json();
      })
      .catch(function () {
        // Fallback when opened via file:// where browser blocks fetch()
        var m = window.NidsMock || {};
        if (filename === 'users.json') return { mockOtp: '123456', users: m.users || [] };
        if (filename === 'alerts.json') return { alerts: m.alerts || [] };
        if (filename === 'models.json') return m.modelsData || { activeModelId: 'ensemble', models: m.models || [], confusionMatrix5Class: { labels: [], matrix: [] } };
        if (filename === 'sensors.json') return { sensors: (m.systemData && m.systemData.sensors) || [] };
        if (filename === 'incidents.json') return { incidents: (m.systemData && m.systemData.incidents) || [] };
        if (filename === 'rules.json') return { rules: (m.systemData && m.systemData.rules) || [] };
        if (filename === 'audit.json') return { audit: (m.systemData && m.systemData.audit) || [] };
        if (filename === 'reports.json') return { reports: (m.systemData && m.systemData.reports) || [] };
        if (filename === 'tokens.json') return { tokens: [] };
        if (filename === 'sessions.json') return { sessions: [] };
        if (filename === 'monitor.json') return defaultMonitorDoc();
        if (filename === 'system.json') return m.systemData || { sensors: [], incidents: [], rules: [], audit: [], reports: [] };
        return {};
      });
  }

  function defaultMonitorDoc() {
    return {
      interfaces: [
        { name: 'Ethernet', friendly_name: 'Ethernet – Lab Monitor', ip: '192.168.1.40', state: 'Up' },
        { name: 'eth0', friendly_name: 'Campus Border (eth0)', ip: '10.0.1.40', state: 'Up' },
        { name: 'Loopback', friendly_name: 'Loopback (Local)', ip: '127.0.0.1', state: 'Up' },
      ],
      settings: {
        interface: 'Ethernet',
        interface_ip: '192.168.1.40',
        mode: 'simulation',
        pcap_file: '',
        placement: 'mirror',
        thresholds: {
          new_connections_10s: 20,
          distinct_ports_10s: 10,
          incomplete_ratio: 70,
          baseline_multiple: 4,
          repeat_windows: 2,
        },
        baseline: {
          status: 'Not learned',
          learning_minutes: 5,
          started_at: null,
          normal_connections_10s: 3,
          normal_bytes_per_sec: 12500,
        },
        retention: { flow_days: 7, alert_days: 30 },
        known_hosts: [
          { id: 'HOST-01', label: 'Test Source (System A)', ip: '192.168.1.10', role: 'Other', allowed_ports: '80, 443', is_monitor: false, last_seen: null, packets_seen: 0 },
          { id: 'HOST-02', label: 'Web Server (System B)', ip: '192.168.1.20', role: 'Web server', allowed_ports: '80, 443, 22', is_monitor: false, last_seen: null, packets_seen: 0 },
          { id: 'HOST-03', label: 'Normal User (System C)', ip: '192.168.1.30', role: 'Normal user', allowed_ports: '80, 443, 53', is_monitor: false, last_seen: null, packets_seen: 0 },
          { id: 'HOST-04', label: 'Monitor Node (System D)', ip: '192.168.1.40', role: 'Monitor', allowed_ports: '5000', is_monitor: true, last_seen: null, packets_seen: 0 },
        ],
      },
      gaps: [
        {
          id: 'GAP-001',
          started_at: new Date().toISOString(),
          ended_at: null,
          reason: 'Initial startup',
          expected_flow: 'Lab subnet traffic',
          explanation: 'Monitoring starts in Stopped state until an administrator clicks Start Monitoring.',
        },
      ],
    };
  }

  function normalizeAlert(a) {
    if (!a) return a;
    var copy = Object.assign({}, a);
    copy.priority = copy.priority_label || (typeof copy.priority === 'string' ? copy.priority : 'Medium');
    copy.priority_label = copy.priority;
    copy.review_status = copy.review_status || copy.status || 'Unreviewed';
    copy.status = copy.review_status;
    copy.protocol = String(copy.protocol || copy.protocol_type || 'TCP').toUpperCase();
    copy.protocol_type = copy.protocol.toLowerCase();
    copy.detection_method = copy.detection_method || (copy.model ? 'future_ml' : 'rule');
    copy.category = copy.category || copy.attack_type || copy.attackType || 'Suspicious activity';
    copy.attack_type = copy.attack_type || copy.category;
    copy.source = copy.source || 'simulation';
    copy.evidence = copy.evidence || (copy.attack_type ? (copy.attack_type + ' pattern matched (' + (copy.rule || copy.subtype || 'rule') + ')') : 'Rule threshold exceeded');
    copy.severity = copy.severity || (copy.priority === 'Critical' || copy.priority === 'High' ? 'High' : (copy.priority === 'Low' ? 'Low' : 'Medium'));
    copy.times_seen = Number(copy.times_seen || 1);
    copy.first_seen = copy.first_seen || copy.timestamp;
    copy.last_seen = copy.last_seen || copy.timestamp;
    return copy;
  }

  function ensureMonitorBucket(s) {
    if (!s.monitor) {
      var def = defaultMonitorDoc();
      s.monitor = {
        interfaces: def.interfaces,
        settings: def.settings,
        gaps: def.gaps,
        status: {
          state: 'stopped',
          interface: def.settings.interface,
          interface_ip: def.settings.interface_ip,
          mode: 'simulation',
          pcap_file: '',
          started_at: null,
          uptime_s: 0,
          packets: 0,
          flows: 0,
          normal_flows: 0,
          needs_investigation: 0,
          suspicious_flows: 0,
          alerts: 0,
          dropped: 0,
          last_heartbeat: null,
          last_error: null,
          source: 'simulation',
        },
        flows: [],
        flowSeq: 9000,
        alertSeq: 1,
        tickCount: 0,
        aConnAccum: 0,
      };
    }
    return s.monitor;
  }

  function ensureMockState() {
    if (memoryStore) return Promise.resolve(memoryStore);
    try {
      var saved = sessionStorage.getItem(STORE_KEY);
      if (saved) {
        memoryStore = JSON.parse(saved);
        return Promise.resolve(memoryStore);
      }
    } catch (e) {}

    return Promise.all([
      loadJson('users.json'),
      loadJson('alerts.json'),
      loadJson('models.json'),
      loadJson('sensors.json'),
      loadJson('incidents.json'),
      loadJson('rules.json'),
      loadJson('audit.json'),
      loadJson('reports.json'),
      loadJson('tokens.json'),
      loadJson('sessions.json'),
      loadJson('monitor.json'),
    ]).then(function (parts) {
      var usersDoc = parts[0] || {};
      var alertsDoc = parts[1] || {};
      var modelsDoc = parts[2] || {};
      var sensorsDoc = parts[3] || {};
      var incidentsDoc = parts[4] || {};
      var rulesDoc = parts[5] || {};
      var auditDoc = parts[6] || {};
      var reportsDoc = parts[7] || {};
      var tokensDoc = parts[8] || {};
      var sessionsDoc = parts[9] || {};
      var monitorDoc = parts[10] && parts[10].settings ? parts[10] : defaultMonitorDoc();

      memoryStore = {
        mockOtp: usersDoc.mockOtp || '123456',
        users: usersDoc.users || [],
        alerts: alertsDoc.alerts || [],
        modelsData: modelsDoc,
        sensors: sensorsDoc.sensors || [],
        incidents: incidentsDoc.incidents || [],
        rules: rulesDoc.rules || [],
        audit: auditDoc.audit || [],
        reports: reportsDoc.reports || [],
        tokens: tokensDoc.tokens || [],
        resetTokens: {},
        monitor: {
          interfaces: monitorDoc.interfaces || defaultMonitorDoc().interfaces,
          settings: monitorDoc.settings || defaultMonitorDoc().settings,
          gaps: monitorDoc.gaps || defaultMonitorDoc().gaps,
          status: {
            state: 'stopped',
            interface: (monitorDoc.settings && monitorDoc.settings.interface) || 'Ethernet',
            interface_ip: (monitorDoc.settings && monitorDoc.settings.interface_ip) || '192.168.1.40',
            mode: 'simulation',
            pcap_file: '',
            started_at: null,
            uptime_s: 0,
            packets: 0,
            flows: 0,
            normal_flows: 0,
            needs_investigation: 0,
            suspicious_flows: 0,
            alerts: 0,
            dropped: 0,
            last_heartbeat: null,
            last_error: null,
            source: 'simulation',
          },
          flows: [],
          flowSeq: 9000,
          alertSeq: 1,
          tickCount: 0,
          aConnAccum: 0,
        },
        settings: {
          gatewayName: 'Campus Border Gateway',
          interfaceName: 'eth0',
          autoQuarantineHigh: false,
          retentionDays: 30,
          alertThreshold: 0.75,
        },
        sessions: sessionsDoc.sessions || [
          { id: 'SES-01', device: 'Windows · Edge Browser', ip: '10.0.2.14', started: 'Today', current: true, lastActive: 'Active now' },
        ],
      };
      saveMockState();
      return memoryStore;
    });
  }

  function saveMockState() {
    if (!memoryStore) return;
    try { sessionStorage.setItem(STORE_KEY, JSON.stringify(memoryStore)); } catch (e) {}
  }

  function addAuditEntry(state, action, target, details) {
    var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
    state.audit.unshift({
      id: 'AUD-' + (900 + state.audit.length + 1),
      timestamp: new Date().toISOString(),
      actor: u ? u.name : 'System',
      role: u ? u.role : 'System',
      action: action,
      target: target,
      details: details || '',
    });
  }

  function dispatchAlertUpdate() {
    window.dispatchEvent(new CustomEvent('nids:alerts-updated'));
  }

  function sanitizeUser(u) {
    if (!u) return null;
    var copy = Object.assign({}, u);
    delete copy.password;
    return copy;
  }

  window.NidsApi = {
    endpoints: {
      login: '/auth/login',
      verifyOtp: '/auth/otp/verify',
      forgotPassword: '/auth/forgot-password',
      resetPassword: '/auth/reset-password',
      logout: '/auth/logout',
      me: '/auth/me',
      alerts: '/alerts',
      statsSummary: '/stats/summary',
      analyseFile: '/analyse/file',
      models: '/models',
      sensors: '/sensors',
      incidents: '/incidents',
      rules: '/rules',
      reports: '/reports',
      users: '/admin/users',
      audit: '/admin/audit',
      settings: '/settings',
      monitorInterfaces: '/monitor/interfaces',
      monitorStart: '/monitor/start',
      monitorStop: '/monitor/stop',
      monitorStatus: '/monitor/status',
      monitorFlows: '/monitor/flows',
      monitorCoverage: '/monitor/coverage',
      monitorStream: '/monitor/stream',
      monitorSettings: '/monitor/settings',
      monitorBaseline: '/monitor/baseline',
    },

    /* ── Auth & Recovery ── */
    login: function (email, password) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/login', { email: email, password: password });
      return wait().then(ensureMockState).then(function (s) {
        var q = String(email || '').trim().toLowerCase();
        var user = s.users.find(function (u) {
          var prefix = u.email.split('@')[0].toLowerCase();
          return (u.email.toLowerCase() === q || prefix === q) && u.password === password;
        });
        if (!user) return fail('Incorrect email or password.');
        if (user.status === 'Disabled') return fail('This account has been disabled. Contact an administrator.');
        return ok({ otpRequired: true, tempToken: 'otp-tmp-' + Date.now(), user: sanitizeUser(user) });
      });
    },

    verifyOtp: function (tempToken, code) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/otp/verify', { tempToken: tempToken, code: code });
      return wait().then(ensureMockState).then(function (s) {
        if (!tempToken) return fail('Session expired. Please sign in again.');
        if (String(code || '').trim() !== String(s.mockOtp)) {
          return fail('Invalid 6-digit verification code.');
        }
        var pending = window.NidsAuth ? window.NidsAuth.getPendingOtp() : null;
        var user = pending && pending.user ? pending.user : null;
        if (!user) return fail('Login session not found. Please sign in again.');
        // Update lastLogin on stored user
        var stored = s.users.find(function (u) { return u.id === user.id; });
        if (stored) {
          stored.lastLogin = new Date().toISOString();
          user = sanitizeUser(stored);
          saveMockState();
        }
        return ok({
          token: 'mock-jwt-' + Date.now(),
          expiresAt: Date.now() + ((window.NidsConfig && window.NidsConfig.SESSION_TTL_MS) || 1800000),
          user: user,
        });
      });
    },

    forgotPassword: function (email) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/forgot-password', { email: email });
      return wait().then(ensureMockState).then(function (s) {
        var q = String(email || '').trim().toLowerCase();
        s.resetTokens = s.resetTokens || {};
        Object.keys(s.resetTokens).forEach(function (token) {
          if (s.resetTokens[token].email === q) delete s.resetTokens[token];
        });
        var token = 'rst-' + Math.random().toString(36).slice(2, 10);
        s.resetTokens[token] = { email: q, expiresAt: Date.now() + 15 * 60 * 1000 };
        saveMockState();
        return ok({
          message: 'If an account exists for this email, a reset link has been sent.',
          resetUrl: 'reset-password.html?token=' + encodeURIComponent(token),
        });
      });
    },

    validateResetToken: function (token) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/auth/reset-password/validate?token=' + encodeURIComponent(token));
      return wait(100).then(ensureMockState).then(function (s) {
        if (!token) return fail('Missing reset token.');
        s.resetTokens = s.resetTokens || {};
        var rec = s.resetTokens[token];
        if (!rec) return fail('This reset link is invalid or has expired.');
        if (Date.now() >= rec.expiresAt) {
          delete s.resetTokens[token];
          saveMockState();
          return fail('This reset link has expired.');
        }
        return ok({ valid: true });
      });
    },

    resetPassword: function (token, newPassword) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/reset-password', { token: token, newPassword: newPassword });
      return wait().then(ensureMockState).then(function (s) {
        s.resetTokens = s.resetTokens || {};
        var rec = s.resetTokens[token];
        if (!rec) return fail('This reset link is invalid or has expired.');
        if (Date.now() >= rec.expiresAt) {
          delete s.resetTokens[token];
          saveMockState();
          return fail('This reset link has expired.');
        }
        var user = s.users.find(function (u) { return u.email.toLowerCase() === rec.email; });
        if (user) user.password = newPassword;
        delete s.resetTokens[token];
        saveMockState();
        return ok({ message: 'Password updated successfully.' });
      });
    },

    getBadgeCounts: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/stats/badges');
      return this.getAlertSummary().then(function (res) {
        if (!res || !res.ok) return res;
        return ok({ alertsCount: res.data.unreviewed, notificationsCount: res.data.unreviewed });
      });
    },

    getAlertSummary: function (range) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/stats/summary?range=' + encodeURIComponent(range || '24h'));
      return wait(120).then(ensureMockState).then(function (s) {
        var all = s.alerts || [];
        var unreviewed = all.filter(function (a) { return a.status === 'Unreviewed'; }).length;

        var scoped = all;
        var rangeMs = {
          '15m': 15 * 60 * 1000,
          '1h': 60 * 60 * 1000,
          '24h': 24 * 60 * 60 * 1000,
          '7d': 7 * 24 * 60 * 60 * 1000,
        }[range];
        if (rangeMs && all.length) {
          var maxTs = all.reduce(function (m, a) {
            var t = Date.parse(a.timestamp || '') || 0;
            return t > m ? t : m;
          }, 0);
          if (maxTs) {
            scoped = all.filter(function (a) {
              var t = Date.parse(a.timestamp || '') || 0;
              return t > 0 && (maxTs - t) <= rangeMs;
            });
          }
        }

        var attacks = scoped.filter(function (a) {
          return (a.attack_type || a.attackType) !== 'Normal';
        }).length;
        var highPriority = scoped.filter(function (a) {
          return (a.priority_label || a.priority) === 'High';
        }).length;
        var avgConf = scoped.length
          ? scoped.reduce(function (acc, a) { return acc + Number(a.confidence || 0); }, 0) / scoped.length
          : 0;
        var byClass = { Normal: 0, DoS: 0, Probe: 0, R2L: 0, U2R: 0 };
        scoped.forEach(function (a) {
          var type = a.attack_type || a.attackType;
          if (byClass[type] !== undefined) byClass[type] += 1;
        });

        var sensors = s.sensors || [];
        var sensorsOnline = sensors.filter(function (x) { return x.status === 'Online'; }).length;
        var users = s.users || [];
        var activeUsers = users.filter(function (u) { return u.status === 'Active'; }).length;

        return ok({
          isSampleData: true,
          unreviewed: unreviewed,
          highPriority: highPriority,
          attacks: attacks,
          total: scoped.length,
          avgConfidence: Number(avgConf.toFixed(4)),
          totalFlows: scoped.length,
          byClass: byClass,
          sensorsOnline: sensorsOnline,
          sensorsTotal: sensors.length,
          activeUsers: activeUsers,
          recentAudit: (s.audit || []).slice(0, 6),
        });
      });
    },

    /* ── Overview ── */
    getOverview: function (range) {
      return this.getAlertSummary(range);
    },

    /* ── Alerts ── */
    getAlerts: function (filters) {
      if (!getConfig().USE_MOCK) {
        var qs = filters ? '?' + new URLSearchParams(filters).toString() : '';
        return realFetch('GET', '/alerts' + qs).then(function (res) {
          if (res && res.ok && Array.isArray(res.data)) {
            res.data = res.data.map(normalizeAlert);
          }
          return res;
        });
      }
      return wait().then(ensureMockState).then(function (s) {
        var list = s.alerts.map(normalizeAlert).filter(function (a) {
          return String(a.attack_type || '').toLowerCase() !== 'normal';
        });
        var fPrio = filters && filters.priority ? filters.priority : 'all';
        var includeInfo = filters && (filters.includeInformational === true || filters.includeInformational === 'true');
        if (fPrio !== 'Informational' && !includeInfo) {
          list = list.filter(function (a) { return a.priority !== 'Informational'; });
        }
        if (filters) {
          var fType = filters.type || filters.attackType;
          if (fType && fType !== 'all') {
            list = list.filter(function (a) {
              return String(a.attack_type || '').toLowerCase() === fType.toLowerCase() || String(a.category || '').toLowerCase() === fType.toLowerCase();
            });
          }
          if (fPrio && fPrio !== 'all') {
            list = list.filter(function (a) { return String(a.priority || '').toLowerCase() === fPrio.toLowerCase(); });
          }
          if (filters.status && filters.status !== 'all') {
            list = list.filter(function (a) { return String(a.review_status || '').toLowerCase() === filters.status.toLowerCase(); });
          }
          if (filters.method && filters.method !== 'all') {
            list = list.filter(function (a) { return String(a.detection_method || '').toLowerCase() === filters.method.toLowerCase(); });
          }
          if (filters.source && filters.source !== 'all') {
            list = list.filter(function (a) { return String(a.source || '').toLowerCase() === filters.source.toLowerCase(); });
          }
          if (filters.search) {
            var q = filters.search.toLowerCase();
            list = list.filter(function (a) {
              return String(a.id || '').toLowerCase().includes(q)
                || String(a.src_ip || '').toLowerCase().includes(q)
                || String(a.dst_ip || '').toLowerCase().includes(q)
                || String(a.attack_type || '').toLowerCase().includes(q)
                || String(a.category || '').toLowerCase().includes(q)
                || String(a.evidence || '').toLowerCase().includes(q);
            });
          }
        }
        return ok(list);
      });
    },

    getAlert: function (id) {
      if (!getConfig().USE_MOCK) {
        return realFetch('GET', '/alerts/' + encodeURIComponent(id)).then(function (res) {
          if (res && res.ok && res.data) res.data = normalizeAlert(res.data);
          return res;
        });
      }
      return wait().then(ensureMockState).then(function (s) {
        if (!id) return fail('Alert not found.');
        var found = s.alerts.find(function (a) { return a.id === id; });
        if (!found) return fail('Alert not found.');
        var norm = normalizeAlert(found);
        norm.related_alerts = s.alerts
          .filter(function (x) { return x.id !== id && (x.src_ip === norm.src_ip || x.dst_ip === norm.dst_ip); })
          .slice(0, 5)
          .map(normalizeAlert);
        return ok(norm);
      });
    },

    getExplanation: function (alertId) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/alerts/' + encodeURIComponent(alertId) + '/explanation');
      return wait(120).then(ensureMockState).then(function (s) {
        var found = s.alerts.find(function (a) { return a.id === alertId; });
        if (!found) return fail('Alert not found.');
        return ok({ method: found.explanation_method || 'Rule-based', features: found.explanation || [], evidence_items: found.evidence_items || [] });
      });
    },

    reviewAlert: function (id, decision, reason) {
      if (!getConfig().USE_MOCK) {
        return realFetch('POST', '/alerts/' + encodeURIComponent(id) + '/review', { decision: decision, reason: reason })
          .then(function (res) {
            if (res && res.ok) {
              if (res.data) res.data = normalizeAlert(res.data);
              dispatchAlertUpdate();
            }
            return res;
          });
      }
      return wait().then(ensureMockState).then(function (s) {
        var found = s.alerts.find(function (a) { return a.id === id; });
        if (!found) return fail('Alert not found.');
        var auditAction = 'ALERT_NOTE_SAVED';
        if (decision === 'confirm' || decision === 'Confirmed Attack' || decision === 'Confirmed') {
          found.status = 'Confirmed';
          found.review_status = 'Confirmed';
          auditAction = 'ALERT_CONFIRM';
        } else if (decision === 'false_positive' || decision === 'False Positive' || decision === 'False positive') {
          found.status = 'False Positive';
          found.review_status = 'False Positive';
          auditAction = 'ALERT_FALSE_POSITIVE';
        } else if (decision === 'needs_investigation' || decision === 'Needs more investigation' || decision === 'Needs investigation') {
          found.status = 'Needs more investigation';
          found.review_status = 'Needs more investigation';
          auditAction = 'ALERT_NEEDS_INVESTIGATION';
        }
        if (reason !== undefined && reason !== null && String(reason).trim() !== '') {
          found.analyst_note = String(reason).trim();
        }
        addAuditEntry(s, auditAction, id, reason || ('Status: ' + (found.review_status || found.status)));
        saveMockState();
        dispatchAlertUpdate();
        return ok(normalizeAlert(found));
      });
    },

    quarantineAlert: function (id, reason) {
      if (!getConfig().USE_MOCK) {
        return realFetch('POST', '/alerts/' + encodeURIComponent(id) + '/quarantine', { reason: reason })
          .then(function (res) {
            if (res && res.ok) dispatchAlertUpdate();
            return res;
          });
      }
      return wait().then(ensureMockState).then(function (s) {
        if (!reason || !String(reason).trim()) return fail('A reason is required for Emergency Quarantine.');
        var found = s.alerts.find(function (a) { return a.id === id; });
        if (!found) return fail('Alert not found.');
        found.status = 'Quarantined';
        addAuditEntry(s, 'EMERGENCY_QUARANTINE', id, reason.trim());
        saveMockState();
        dispatchAlertUpdate();
        return ok(Object.assign({}, found));
      });
    },

    revokeAlert: function (id, reason) {
      if (!getConfig().USE_MOCK) {
        return realFetch('DELETE', '/alerts/' + encodeURIComponent(id), { reason: reason })
          .then(function (res) {
            if (res && res.ok) dispatchAlertUpdate();
            return res;
          });
      }
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        if (!reason || !String(reason).trim()) return fail('A reason is required to revoke an event.');
        var idx = s.alerts.findIndex(function (a) { return a.id === id; });
        if (idx === -1) return fail('Alert not found.');
        s.alerts.splice(idx, 1);
        addAuditEntry(s, 'ALERT_REVOKE', id, reason.trim());
        saveMockState();
        dispatchAlertUpdate();
        return ok({ revoked: id });
      });
    },

    /* ── Mitigation Rules ── */
    getRules: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/rules');
      return wait().then(ensureMockState).then(function (s) { return ok(s.rules.slice()); });
    },

    createRule: function (rule) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/rules', rule);
      return wait().then(ensureMockState).then(function (s) {
        var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        var item = {
          id: 'RULE-' + String(s.rules.length + 1).padStart(2, '0'),
          name: rule.name,
          pattern: rule.pattern,
          action: rule.action,
          createdBy: u ? u.name : 'Unknown',
          createdAt: new Date().toISOString(),
        };
        s.rules.unshift(item);
        addAuditEntry(s, 'RULE_CREATE', item.id, item.name);
        saveMockState();
        return ok(item);
      });
    },

    updateRule: function (id, patch) {
      if (!getConfig().USE_MOCK) return realFetch('PATCH', '/rules/' + encodeURIComponent(id), patch);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var r = s.rules.find(function (x) { return x.id === id; });
        if (!r) return fail('Rule not found.');
        Object.assign(r, patch);
        addAuditEntry(s, 'RULE_UPDATE', id, r.name);
        saveMockState();
        return ok(Object.assign({}, r));
      });
    },

    deleteRule: function (id) {
      if (!getConfig().USE_MOCK) return realFetch('DELETE', '/rules/' + encodeURIComponent(id));
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var idx = s.rules.findIndex(function (x) { return x.id === id; });
        if (idx === -1) return fail('Rule not found.');
        s.rules.splice(idx, 1);
        addAuditEntry(s, 'RULE_DELETE', id, 'Deleted mitigation rule');
        saveMockState();
        return ok({ deleted: id });
      });
    },

    /* ── Incidents ── */
    getIncidents: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/incidents');
      return wait().then(ensureMockState).then(function (s) { return ok(s.incidents.slice()); });
    },

    updateIncident: function (id, status, note) {
      if (!getConfig().USE_MOCK) return realFetch('PATCH', '/incidents/' + encodeURIComponent(id), { status: status, note: note });
      return wait().then(ensureMockState).then(function (s) {
        var inc = s.incidents.find(function (x) { return x.id === id; });
        if (!inc) return fail('Incident not found.');
        var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        if (status) inc.status = status;
        inc.timeline.push({
          time: new Date().toISOString().slice(11, 19),
          actor: u ? u.name : 'Analyst',
          note: note || ('Moved to ' + inc.status),
        });
        addAuditEntry(s, 'INCIDENT_UPDATE', id, 'Status: ' + inc.status);
        saveMockState();
        return ok(Object.assign({}, inc));
      });
    },

    /* ── Analyse File ── */
    analyseFile: function (file, task, model, withExplanations) {
      if (!getConfig().USE_MOCK) {
        var fd = new FormData();
        fd.append('file', file);
        fd.append('task', task);
        fd.append('model', model);
        fd.append('explanations', String(!!withExplanations));
        return realFetch('POST', '/analyse/file', fd, true);
      }
      return wait(450).then(function () {
        var rows = [
          { row: 1, protocol: 'tcp', service: 'http', src_bytes: 1032, predicted: task === 'binary' ? 'Attack' : 'DoS', confidence: 0.97, topFeature: 'src_bytes (+0.34)' },
          { row: 2, protocol: 'tcp', service: 'http', src_bytes: 215, predicted: 'Normal', confidence: 0.99, topFeature: 'dst_bytes (-0.12)' },
          { row: 3, protocol: 'icmp', service: 'eco_i', src_bytes: 18, predicted: task === 'binary' ? 'Attack' : 'Probe', confidence: 0.94, topFeature: 'dst_host_count (+0.31)' },
          { row: 4, protocol: 'tcp', service: 'telnet', src_bytes: 412, predicted: task === 'binary' ? 'Attack' : 'R2L', confidence: 0.90, topFeature: 'num_failed_logins (+0.29)' },
          { row: 5, protocol: 'tcp', service: 'smtp', src_bytes: 1480, predicted: task === 'binary' ? 'Attack' : 'U2R', confidence: 0.79, topFeature: 'root_shell (+0.42)' },
        ];
        var counts = {};
        rows.forEach(function (r) { counts[r.predicted] = (counts[r.predicted] || 0) + 1; });
        return ok({
          isSampleData: true,
          filename: file.name,
          task: task,
          model: model,
          withExplanations: !!withExplanations,
          totalRows: rows.length,
          counts: counts,
          predictions: rows,
        });
      });
    },

    /* ── Models ── */
    getModels: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/models');
      return wait().then(ensureMockState).then(function (s) { return ok(Object.assign({}, s.modelsData)); });
    },

    setActiveModel: function (modelId) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/models/active', { modelId: modelId });
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        s.modelsData.activeModelId = modelId;
        addAuditEntry(s, 'MODEL_SWITCH', modelId, 'Activated model ' + modelId);
        saveMockState();
        return ok({ activeModelId: modelId });
      });
    },

    /* ── Sensors & Capture ── */
    getSensors: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/sensors');
      return wait().then(ensureMockState).then(function (s) { return ok(s.sensors.slice()); });
    },

    toggleCapture: function (sensorId, start) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/capture/' + (start ? 'start' : 'stop'), { sensorId: sensorId });
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        addAuditEntry(s, start ? 'CAPTURE_START' : 'CAPTURE_STOP', sensorId || 'eth0', (start ? 'Started' : 'Stopped') + ' packet capture');
        saveMockState();
        return ok({ running: !!start, sensorId: sensorId });
      });
    },

    /* ── Reports & Compliance ── */
    getReports: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/reports');
      return wait().then(ensureMockState).then(function (s) { return ok(s.reports.slice()); });
    },

    generateReport: function (params) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/reports', params);
      return wait().then(ensureMockState).then(function (s) {
        var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        var rpt = {
          id: 'RPT-' + (300 + s.reports.length + 1),
          title: params.title || (params.type + ' (' + params.range + ')'),
          type: params.type || 'Threat Summary',
          range: params.range || 'Last 30 days',
          createdAt: new Date().toISOString(),
          createdBy: u ? u.name : 'Analyst',
        };
        s.reports.unshift(rpt);
        addAuditEntry(s, 'REPORT_GENERATE', rpt.id, rpt.title);
        saveMockState();
        return ok(rpt);
      });
    },

    downloadReport: function (reportId, format) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/reports/' + encodeURIComponent(reportId) + '/download?format=' + encodeURIComponent(format));
      return wait(120).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.canDownloadReports()) {
          return fail('Not authorised: report download access has not been granted for your account.');
        }
        addAuditEntry(s, 'REPORT_DOWNLOAD', reportId, 'Exported ' + (format || 'CSV'));
        saveMockState();
        return ok({ filename: reportId + '.' + (format || 'csv').toLowerCase(), content: 'id,timestamp,attack_type,src_ip,dst_ip,confidence\nALT-1042,2026-11-27T11:38:22Z,DoS,192.168.14.82,10.0.1.5,0.97\n' });
      });
    },

    /* ── Users & Audit (Admin only) ── */
    getUsers: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/admin/users');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        return ok(s.users.map(sanitizeUser));
      });
    },

    createUser: function (payload) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/admin/users', payload);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        if (s.users.some(function (u) { return u.email.toLowerCase() === String(payload.email).toLowerCase(); })) {
          return fail('A user with this email already exists.');
        }
        var u = {
          id: 'usr-' + String(s.users.length + 1).padStart(3, '0'),
          name: payload.name,
          email: payload.email,
          password: payload.password || 'NidsTemp2026!',
          role: payload.role === 'Admin' ? 'Admin' : 'Analyst',
          jobTitle: payload.jobTitle || (payload.role === 'Admin' ? 'NIDS Administrator' : 'SOC Security Analyst'),
          shift: payload.shift || 'Day Shift (08:00–16:00 UTC)',
          station: payload.station || 'SOC-WORKSTATION',
          gateway: 'Campus Border Gateway (eth0)',
          status: 'Active',
          mfaEnabled: true,
          canDownloadReports: payload.role === 'Admin' ? true : !!payload.canDownloadReports,
          lastLogin: null,
        };
        s.users.push(u);
        addAuditEntry(s, 'USER_CREATE', u.email, 'Role: ' + u.role);
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    /* Public self-registration (prototype onboarding; creates Analyst account in mock mode) */
    registerAccount: function (payload) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/register', payload);
      return wait().then(ensureMockState).then(function (s) {
        var email = String((payload && payload.email) || '').trim().toLowerCase();
        var name = String((payload && payload.name) || '').trim();
        var password = String((payload && payload.password) || '');
        if (!name || !email || !password) return fail('All required fields must be filled.');
        if (s.users.some(function (u) { return u.email.toLowerCase() === email; })) {
          return fail('An account with this email already exists.');
        }
        var u = {
          id: 'usr-' + String(s.users.length + 1).padStart(3, '0'),
          name: name,
          username: email.split('@')[0],
          email: email,
          password: password,
          role: 'Analyst',
          jobTitle: payload.jobTitle || 'SOC Security Analyst',
          shift: payload.shift || 'Day Shift (08:00–16:00 UTC)',
          station: 'SOC-ANALYST-' + String(s.users.length + 1).padStart(2, '0'),
          gateway: 'Campus Border Gateway (eth0)',
          status: 'Active',
          mfaEnabled: true,
          mfa: 'OTP',
          canDownloadReports: false,
          lastLogin: null,
        };
        s.users.push(u);
        addAuditEntry(s, 'USER_REGISTER', u.email, 'Self-registered Analyst onboarding');
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    updateUser: function (id, patch) {
      if (!getConfig().USE_MOCK) return realFetch('PATCH', '/admin/users/' + encodeURIComponent(id), patch);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var u = s.users.find(function (x) { return x.id === id; });
        if (!u) return fail('User not found.');
        Object.assign(u, patch);
        addAuditEntry(s, 'USER_UPDATE', u.email, JSON.stringify(patch));
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    resetUserPassword: function (id) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/admin/users/' + encodeURIComponent(id) + '/reset-password');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var u = s.users.find(function (x) { return x.id === id; });
        if (!u) return fail('User not found.');
        addAuditEntry(s, 'USER_PASSWORD_RESET', u.email, 'Admin triggered password reset');
        saveMockState();
        return ok({ message: 'Password reset link issued for ' + u.email });
      });
    },

    resetUserMfa: function (id) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/admin/users/' + encodeURIComponent(id) + '/reset-mfa');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var u = s.users.find(function (x) { return x.id === id; });
        if (!u) return fail('User not found.');
        u.mfaEnabled = false;
        addAuditEntry(s, 'USER_MFA_RESET', u.email, 'Admin reset authenticator MFA');
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    getAuditLogs: function (filters) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/admin/audit');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var list = s.audit.slice();
        if (filters && filters.search) {
          var q = filters.search.toLowerCase();
          list = list.filter(function (a) {
            return a.actor.toLowerCase().includes(q) || a.action.toLowerCase().includes(q) || a.target.toLowerCase().includes(q) || a.details.toLowerCase().includes(q);
          });
        }
        if (filters && filters.action && filters.action !== 'all' && filters.action !== 'ALL') {
          list = list.filter(function (a) { return a.action === filters.action; });
        }
        if (filters && filters.user && filters.user !== 'all' && filters.user !== 'ALL') {
          list = list.filter(function (a) { return a.actor === filters.user || a.user === filters.user; });
        }
        return ok(list);
      });
    },

    getTokens: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/auth/tokens');
      return wait(100).then(ensureMockState).then(function (s) { return ok((s.tokens || []).slice()); });
    },

    /* ── Settings (Admin only) ── */
    getSettings: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/settings');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        return ok(Object.assign({}, s.settings));
      });
    },

    saveSettings: function (patch) {
      if (!getConfig().USE_MOCK) return realFetch('PUT', '/settings', patch);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        Object.assign(s.settings, patch);
        addAuditEntry(s, 'SETTINGS_UPDATE', 'system', 'Updated system settings');
        saveMockState();
        return ok(Object.assign({}, s.settings));
      });
    },

    /* ── Profile & Security ── */
    changePassword: function (currentPassword, newPassword) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/change-password', { currentPassword: currentPassword, newPassword: newPassword });
      return wait().then(ensureMockState).then(function (s) {
        var cur = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        if (!cur) return fail('Not authenticated.');
        var u = s.users.find(function (x) { return x.id === cur.id; });
        if (!u || u.password !== currentPassword) return fail('Current password is incorrect.');
        u.password = newPassword;
        addAuditEntry(s, 'PASSWORD_CHANGE', u.email, 'User changed own password');
        saveMockState();
        return ok({ message: 'Password updated.' });
      });
    },

    reenrollOtp: function () {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/otp/reenroll');
      return wait().then(ensureMockState).then(function (s) {
        var cur = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        if (!cur) return fail('Not authenticated.');
        var u = s.users.find(function (x) { return x.id === cur.id; });
        if (u) u.mfaEnabled = true;
        if (window.NidsAuth) window.NidsAuth.updateCurrentUser({ mfaEnabled: true });
        addAuditEntry(s, 'OTP_REENROLL', cur.email, 'Re-enrolled authenticator app');
        saveMockState();
        return ok({ mfaEnabled: true, otpUri: 'otpauth://totp/NIDS:' + cur.email + '?secret=JBSWY3DPEHPK3PXP&issuer=NIDS' });
      });
    },

    getSessions: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/auth/sessions');
      return wait(100).then(ensureMockState).then(function (s) { return ok(s.sessions.slice()); });
    },

    signOutOtherSessions: function () {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/sessions/revoke-others');
      return wait().then(ensureMockState).then(function (s) {
        s.sessions = s.sessions.filter(function (x) { return x.current; });
        addAuditEntry(s, 'SESSIONS_REVOKED', 'self', 'Signed out all other active sessions');
        saveMockState();
        return ok(s.sessions.slice());
      });
    },

    /* ── Live Network Monitoring ── */
    getMonitorInterfaces: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/monitor/interfaces');
      return wait(100).then(ensureMockState).then(function (s) {
        var m = ensureMonitorBucket(s);
        return ok(m.interfaces.slice());
      });
    },

    startMonitoring: function (opts) {
      var payload = opts || {};
      if (!getConfig().USE_MOCK) {
        return realFetch('POST', '/monitor/start', payload).then(function (res) {
          if (res && res.ok) window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: res.data }));
          return res;
        });
      }
      return wait(220).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        var mode = (payload.mode || m.settings.mode || 'simulation').toLowerCase();
        if (mode === 'pcap' && !String(payload.pcap || m.settings.pcap_file || '').trim()) {
          return fail('PCAP replay requires a capture file name.');
        }
        var ifaceName = payload.interface || m.settings.interface || 'Ethernet';
        var ifaceObj = m.interfaces.find(function (i) { return i.name === ifaceName; });
        var nowIso = new Date().toISOString();
        m.status = {
          state: 'monitoring',
          interface: ifaceName,
          interface_ip: ifaceObj ? ifaceObj.ip : (m.settings.interface_ip || '192.168.1.40'),
          mode: mode,
          pcap_file: payload.pcap || m.settings.pcap_file || '',
          started_at: nowIso,
          uptime_s: 0,
          packets: 0,
          flows: 0,
          normal_flows: 0,
          needs_investigation: 0,
          suspicious_flows: 0,
          alerts: 0,
          dropped: 0,
          last_heartbeat: nowIso,
          last_error: null,
          source: 'simulation',
        };
        m.flows = [];
        m.tickCount = 0;
        m.aConnAccum = 0;
        addAuditEntry(s, 'MONITOR_START', ifaceName, 'Started monitoring (Simulation mode)');
        saveMockState();
        window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: Object.assign({}, m.status) }));
        return ok(Object.assign({}, m.status));
      });
    },

    stopMonitoring: function () {
      if (!getConfig().USE_MOCK) {
        return realFetch('POST', '/monitor/stop', {}).then(function (res) {
          if (res && res.ok) window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: res.data }));
          return res;
        });
      }
      return wait(180).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        m.status.state = 'stopped';
        m.status.last_heartbeat = new Date().toISOString();
        addAuditEntry(s, 'MONITOR_STOP', m.status.interface, 'Stopped monitoring');
        saveMockState();
        window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: Object.assign({}, m.status) }));
        return ok(Object.assign({}, m.status));
      });
    },

    getMonitorStatus: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/monitor/status');
      return wait(60).then(ensureMockState).then(function (s) {
        var m = ensureMonitorBucket(s);
        if (m.status.state === 'monitoring' && m.status.started_at) {
          m.status.uptime_s = Math.max(0, Math.floor((Date.now() - Date.parse(m.status.started_at)) / 1000));
        }
        return ok(Object.assign({}, m.status));
      });
    },

    getMonitorFlows: function (opts) {
      var limit = (opts && opts.limit) || 100;
      if (!getConfig().USE_MOCK) return realFetch('GET', '/monitor/flows?limit=' + encodeURIComponent(limit));
      return wait(60).then(ensureMockState).then(function (s) {
        var m = ensureMonitorBucket(s);
        return ok(m.flows.slice(0, limit));
      });
    },

    getMonitorCoverage: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/monitor/coverage');
      return wait(120).then(ensureMockState).then(function (s) {
        var m = ensureMonitorBucket(s);
        var hosts = (m.settings.known_hosts || []).map(function (h) {
          var vis = h.packets_seen > 0 ? 'Visible' : (h.last_seen ? 'Not seen recently' : 'Not visible');
          return Object.assign({}, h, { visibility: vis });
        });
        var visibleIps = hosts.filter(function (h) { return h.visibility === 'Visible'; }).map(function (h) { return h.ip; });
        var hbAge = m.status.last_heartbeat ? Math.max(0, Math.round((Date.now() - Date.parse(m.status.last_heartbeat)) / 1000)) : null;
        return ok({
          service: {
            state: m.status.state,
            mode: m.status.mode,
            interface: m.status.interface,
            interface_ip: m.status.interface_ip,
            uptime_s: m.status.uptime_s || 0,
            last_heartbeat: m.status.last_heartbeat,
            heartbeat_age_s: hbAge,
            packets_seen: m.status.packets,
            packets_dropped: m.status.dropped,
            open_flows: m.status.state === 'monitoring' ? 6 : 0,
            queue_length: 0,
            database_ok: true,
            last_error: m.status.last_error,
          },
          placement: m.settings.placement || 'mirror',
          visibility_summary: visibleIps.length
            ? ('The monitor can see traffic involving: ' + visibleIps.join(', '))
            : 'No host traffic has been observed yet in this simulation session.',
          visible_ips: visibleIps,
          hosts: hosts,
          gaps: m.gaps || [],
          note: 'If traffic is not visible, the system does not guess the source.',
        });
      });
    },

    monitorStreamUrl: function () {
      var base = (getConfig().API_BASE_URL || '/api/v1').replace(/\/$/, '');
      var tok = window.NidsAuth ? window.NidsAuth.getToken() : sessionStorage.getItem('nids_token');
      return base + '/monitor/stream' + (tok ? ('?token=' + encodeURIComponent(tok)) : '');
    },

    /**
     * Opens a real-time monitor stream:
     * - Real mode: uses EventSource on monitorStreamUrl() and falls back to 2s polling on error.
     * - Mock mode: runs an internal timer that generates simulated lab flows & alerts (source: "simulation").
     */
    openMonitorStream: function (handlers) {
      var cb = handlers || {};
      var closed = false;
      var pollTimer = null;
      var mockTimer = null;
      var es = null;

      function emitConn(modeLabel) {
        if (cb.onConnectionChange) cb.onConnectionChange(modeLabel);
      }

      if (!getConfig().USE_MOCK) {
        function startPolling() {
          if (closed || pollTimer) return;
          emitConn('polling');
          var pollMs = (window.NidsConfig && window.NidsConfig.MONITOR_POLL_MS) || 2000;
          pollTimer = setInterval(function () {
            if (closed) return;
            window.NidsApi.getMonitorStatus().then(function (r) {
              if (r && r.ok && cb.onStatus) cb.onStatus(r.data);
            });
            window.NidsApi.getMonitorFlows({ limit: 100 }).then(function (r) {
              if (r && r.ok && cb.onFlows) cb.onFlows(r.data, true);
            });
            if (cb.onHeartbeat) cb.onHeartbeat({ timestamp: new Date().toISOString() });
          }, pollMs);
        }

        if (typeof window.EventSource === 'function') {
          try {
            es = new EventSource(this.monitorStreamUrl());
            es.addEventListener('open', function () { emitConn('sse'); });
            es.addEventListener('status', function (ev) {
              emitConn('sse');
              try { if (cb.onStatus) cb.onStatus(JSON.parse(ev.data)); } catch (e) {}
            });
            es.addEventListener('flows', function (ev) {
              try { if (cb.onFlows) cb.onFlows(JSON.parse(ev.data), false); } catch (e) {}
            });
            es.addEventListener('alert', function (ev) {
              try { if (cb.onAlert) cb.onAlert(JSON.parse(ev.data)); } catch (e) {}
            });
            es.addEventListener('heartbeat', function (ev) {
              try { if (cb.onHeartbeat) cb.onHeartbeat(JSON.parse(ev.data)); } catch (e) {}
            });
            es.onerror = function () {
              if (es) { es.close(); es = null; }
              startPolling();
            };
          } catch (e) {
            startPolling();
          }
        } else {
          startPolling();
        }

        return {
          close: function () {
            closed = true;
            if (es) { es.close(); es = null; }
            if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
          },
        };
      }

      // Mock simulation stream generator
      emitConn('sse');
      mockTimer = setInterval(function () {
        if (closed) return;
        ensureMockState().then(function (s) {
          var m = ensureMonitorBucket(s);
          var nowIso = new Date().toISOString();
          if (m.status.state !== 'monitoring') {
            if (cb.onStatus) cb.onStatus(Object.assign({}, m.status));
            return;
          }

          m.tickCount += 1;
          m.status.uptime_s = m.status.started_at
            ? Math.max(0, Math.floor((Date.now() - Date.parse(m.status.started_at)) / 1000))
            : (m.status.uptime_s + 2);
          m.status.last_heartbeat = nowIso;

          // Never mark System D (monitor IP) as source; System C (192.168.1.30) completed HTTP stays Normal.
          var batch = [];
          m.flowSeq += 1;
          batch.push({
            id: 'F-' + m.flowSeq,
            time: nowIso,
            src_ip: '192.168.1.30',
            src_port: 51000 + (m.tickCount * 17) % 10000,
            dst_ip: '192.168.1.20',
            dst_port: 80,
            protocol: 'TCP',
            packets: 12 + (m.tickCount % 9),
            bytes: 2800 + (m.tickCount % 5) * 640,
            duration_s: 0.6,
            status: 'normal',
            alert_id: null,
            source: 'simulation',
          });
          m.flowSeq += 1;
          batch.push({
            id: 'F-' + m.flowSeq,
            time: nowIso,
            src_ip: '192.168.1.30',
            src_port: 52000 + (m.tickCount * 13) % 9000,
            dst_ip: '192.168.1.20',
            dst_port: 443,
            protocol: 'TCP',
            packets: 18,
            bytes: 5400,
            duration_s: 1.1,
            status: 'normal',
            alert_id: null,
            source: 'simulation',
          });

          // Mark host visibility on C & B
          (m.settings.known_hosts || []).forEach(function (h) {
            if (h.ip === '192.168.1.30' || h.ip === '192.168.1.20') {
              h.last_seen = nowIso;
              h.packets_seen = (h.packets_seen || 0) + 15;
            }
          });

          var generatedAlert = null;
          // System A (192.168.1.10) triggers rule threshold every 3rd tick
          if (m.tickCount % 3 === 0) {
            var thresh = Number((m.settings.thresholds && m.settings.thresholds.new_connections_10s) || 20);
            var obsConns = Math.max(thresh + 14, 34);
            var incConns = Math.max(10, obsConns - 4);
            var existingAlert = s.alerts.find(function (a) {
              return a.rule === 'burst_new_connections' && a.src_ip === '192.168.1.10' && (a.review_status || a.status) === 'Unreviewed';
            });

            if (existingAlert) {
              existingAlert.times_seen = Number(existingAlert.times_seen || 1) + 1;
              existingAlert.last_seen = nowIso;
              existingAlert.timestamp = nowIso;
              existingAlert.evidence = obsConns + ' new connections in 10 s, ' + incConns + ' incomplete';
              generatedAlert = normalizeAlert(existingAlert);
            } else {
              var newId = 'MON-' + String(m.alertSeq++).padStart(4, '0');
              var newAlert = {
                id: newId,
                timestamp: nowIso,
                src_ip: '192.168.1.10',
                src_port: 51322,
                dst_ip: '192.168.1.20',
                dst_port: 80,
                protocol: 'TCP',
                protocol_type: 'tcp',
                service: 'http',
                flag: 'S0',
                category: 'Connection burst',
                attack_type: 'DoS',
                rule: 'burst_new_connections',
                rule_version: '1.0',
                detection_method: 'rule',
                evidence: obsConns + ' new connections in 10 s, ' + incConns + ' incomplete',
                evidence_items: [
                  { metric: 'new_connections_10s', observed: obsConns, threshold: thresh, baseline: 3 },
                  { metric: 'incomplete_ratio', observed: 0.89, threshold: 0.70, baseline: 0.05 },
                ],
                traffic_stats: { packets: 42, bytes: 2520, duration_s: 1.2, rate_bps: 2100, tcp_flags: { SYN: 38, ACK: 4, RST: 2 } },
                confidence: 0.82,
                severity: 'Medium',
                priority: 'High',
                priority_label: 'High',
                priority_reasons: [
                  { factor: 'Severity weight', points: 2.0 },
                  { factor: 'Evidence strength', points: 2.9 },
                  { factor: 'Repeat occurrences', points: 0.5 },
                  { factor: 'Destination importance', points: 1.5 },
                  { factor: 'Correlated events', points: 0.0 },
                ],
                recommended_steps: [
                  'Verify if 192.168.1.10 is running an authorized lab test.',
                  'Inspect incomplete SYN handshakes towards 192.168.1.20:80.',
                  'Confirm or mark as false positive after checking host activity.',
                ],
                times_seen: 1,
                first_seen: nowIso,
                last_seen: nowIso,
                review_status: 'Unreviewed',
                status: 'Unreviewed',
                source: 'simulation',
              };
              s.alerts.unshift(newAlert);
              m.status.alerts += 1;
              generatedAlert = normalizeAlert(newAlert);
              dispatchAlertUpdate();
            }

            m.flowSeq += 1;
            batch.unshift({
              id: 'F-' + m.flowSeq,
              time: nowIso,
              src_ip: '192.168.1.10',
              src_port: 51322,
              dst_ip: '192.168.1.20',
              dst_port: 80,
              protocol: 'TCP',
              packets: 42,
              bytes: 2520,
              duration_s: 1.2,
              status: 'suspicious',
              alert_id: generatedAlert.id,
              priority: generatedAlert.priority,
              source: 'simulation',
            });
            m.status.suspicious_flows += 1;
            (m.settings.known_hosts || []).forEach(function (h) {
              if (h.ip === '192.168.1.10' || h.ip === '192.168.1.20') {
                h.last_seen = nowIso;
                h.packets_seen = (h.packets_seen || 0) + 42;
              }
            });
          }

          batch.forEach(function (fl) {
            m.status.packets += fl.packets;
            m.status.flows += 1;
            if (fl.status === 'normal') m.status.normal_flows += 1;
            else if (fl.status === 'needs_investigation') m.status.needs_investigation += 1;
            m.flows.unshift(fl);
          });
          if (m.flows.length > 100) m.flows = m.flows.slice(0, 100);
          saveMockState();

          if (cb.onFlows) cb.onFlows(batch, false);
          if (generatedAlert && cb.onAlert) cb.onAlert(generatedAlert);
          if (cb.onStatus) cb.onStatus(Object.assign({}, m.status));
          if (cb.onHeartbeat) cb.onHeartbeat({ timestamp: nowIso, state: m.status.state });
        });
      }, 2000);

      return {
        close: function () {
          closed = true;
          if (mockTimer) { clearInterval(mockTimer); mockTimer = null; }
        },
      };
    },

    getMonitorSettings: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/monitor/settings');
      return wait(120).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        return ok(JSON.parse(JSON.stringify(m.settings)));
      });
    },

    saveMonitorSettings: function (patch) {
      if (!getConfig().USE_MOCK) return realFetch('PUT', '/monitor/settings', patch);
      return wait(150).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        if (m.status.state === 'monitoring' && !(patch && patch.applies_immediately)) {
          return fail('Stop monitoring before changing capture interface, mode, or detection thresholds.');
        }
        if (patch.thresholds) m.settings.thresholds = Object.assign({}, m.settings.thresholds, patch.thresholds);
        if (patch.retention) m.settings.retention = Object.assign({}, m.settings.retention, patch.retention);
        ['interface', 'interface_ip', 'mode', 'pcap_file', 'placement'].forEach(function (k) {
          if (patch[k] !== undefined) m.settings[k] = patch[k];
        });
        if (Array.isArray(patch.known_hosts)) {
          m.settings.known_hosts = patch.known_hosts.map(function (h) {
            return Object.assign({}, h, { is_monitor: !!(h.is_monitor || String(h.role || '').toLowerCase() === 'monitor') });
          });
        }
        addAuditEntry(s, 'MONITOR_SETTINGS_UPDATE', 'monitor_settings', 'Updated live monitoring configuration');
        saveMockState();
        return ok(JSON.parse(JSON.stringify(m.settings)));
      });
    },

    startBaseline: function (minutes) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/monitor/baseline', { action: 'start', minutes: minutes });
      return wait(120).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        m.settings.baseline = Object.assign({}, m.settings.baseline, {
          status: 'Learning',
          learning_minutes: Math.max(1, Number(minutes || 5)),
          started_at: new Date().toISOString(),
        });
        addAuditEntry(s, 'BASELINE_START', 'baseline', 'Started normal traffic baseline learning (' + m.settings.baseline.learning_minutes + ' min)');
        saveMockState();
        return ok(JSON.parse(JSON.stringify(m.settings)));
      });
    },

    resetBaseline: function () {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/monitor/baseline', { action: 'reset' });
      return wait(120).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        m.settings.baseline = {
          status: 'Not learned',
          learning_minutes: 5,
          started_at: null,
          normal_connections_10s: 3,
          normal_bytes_per_sec: 12500,
        };
        addAuditEntry(s, 'BASELINE_RESET', 'baseline', 'Reset learned baseline');
        saveMockState();
        return ok(JSON.parse(JSON.stringify(m.settings)));
      });
    },

    runDemoScenario: function (id) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/demo/scenarios/' + encodeURIComponent(id) + '/run', {});
      return wait(220).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var m = ensureMonitorBucket(s);
        var sid = String(id);
        var nowIso = new Date().toISOString();

        function makeDemoAlert(opts) {
          var aid = 'MON-DEMO-' + String(m.alertSeq++).padStart(3, '0');
          var al = {
            id: aid,
            timestamp: nowIso,
            src_ip: opts.src_ip,
            src_port: opts.src_port || 52400,
            dst_ip: opts.dst_ip,
            dst_port: opts.dst_port || 80,
            protocol: opts.protocol || 'TCP',
            protocol_type: (opts.protocol || 'TCP').toLowerCase(),
            service: opts.service || 'http',
            flag: opts.flag || 'S0',
            category: opts.category,
            attack_type: opts.attack_type || 'DoS',
            rule: opts.rule,
            rule_version: '1.0',
            detection_method: 'rule',
            evidence: opts.evidence,
            evidence_items: opts.evidence_items || [],
            traffic_stats: opts.traffic_stats || { packets: 42, bytes: 3200, duration_s: 1.4, rate_bps: 2280, tcp_flags: { SYN: 38, ACK: 4 } },
            confidence: opts.confidence || 0.78,
            severity: opts.severity || 'Medium',
            priority: opts.priority || 'Medium',
            priority_label: opts.priority || 'Medium',
            priority_reasons: opts.priority_reasons || [
              { factor: 'Severity weight', points: 2.0 },
              { factor: 'Evidence strength', points: 2.5 },
              { factor: 'Repeat occurrences', points: 0.5 },
              { factor: 'Destination importance', points: 1.5 },
              { factor: 'Correlated events', points: 0.0 },
            ],
            recommended_steps: opts.steps || [
              'Verify source host identity in the lab network.',
              'Review evidence thresholds vs baseline.',
            ],
            times_seen: 1,
            first_seen: nowIso,
            last_seen: nowIso,
            review_status: 'Unreviewed',
            status: 'Unreviewed',
            source: 'simulation',
            is_demo: true,
          };
          s.alerts.unshift(al);
          return normalizeAlert(al);
        }

        var result = null;
        if (sid === '1') {
          result = {
            scenario_id: '1',
            name: 'Normal traffic (System C -> System B)',
            source: 'simulation',
            alerts: [],
            alert_id: null,
            priority: 'None',
            explanation: 'Completed HTTP traffic from System C (192.168.1.30) to System B (192.168.1.20) stayed below thresholds; zero alerts created.',
          };
        } else if (sid === '2') {
          var a2 = makeDemoAlert({
            src_ip: '192.168.1.10',
            dst_ip: '192.168.1.20',
            category: 'Connection burst',
            attack_type: 'DoS',
            rule: 'burst_new_connections',
            evidence: '42 new connections in 10 s, 38 incomplete',
            evidence_items: [{ metric: 'new_connections_10s', observed: 42, threshold: 20, baseline: 3 }],
            severity: 'Medium',
            priority: 'High',
          });
          result = {
            scenario_id: '2',
            name: 'Suspicious pattern (System A -> System B)',
            source: 'simulation',
            alerts: [a2],
            alert_id: a2.id,
            priority: a2.priority,
            explanation: a2.evidence,
          };
        } else if (sid === '3') {
          var a3 = makeDemoAlert({
            src_ip: '192.168.1.30',
            dst_ip: '192.168.1.20',
            dst_port: 443,
            service: 'https',
            flag: 'SF',
            category: 'Elevated traffic volume',
            attack_type: 'Anomaly',
            rule: 'traffic_rate_spike',
            evidence: 'Traffic rate 4.5x over baseline with 28 completed handshakes (0 incomplete)',
            evidence_items: [
              { metric: 'baseline_rate_multiple', observed: 4.5, threshold: 4, baseline: 1 },
              { metric: 'incomplete_ratio', observed: 0.0, threshold: 0.7, baseline: 0.05 },
            ],
            confidence: 0.54,
            severity: 'Low',
            priority: 'Informational',
            steps: ['Connections completed cleanly; review if bulk transfer was expected and mark False Positive if benign.'],
          });
          result = {
            scenario_id: '3',
            name: 'False-positive check (heavy completed requests)',
            source: 'simulation',
            alerts: [a3],
            alert_id: a3.id,
            priority: a3.priority,
            explanation: 'All 28 requests completed cleanly; flagged as Informational / Needs investigation only, never marked malicious.',
          };
        } else if (sid === '4') {
          var alLow = makeDemoAlert({
            src_ip: '192.168.1.10', dst_ip: '192.168.1.20', category: 'Rate spike', attack_type: 'Anomaly',
            rule: 'traffic_rate_spike', evidence: 'Traffic rate 4.2x baseline', severity: 'Low', priority: 'Low',
          });
          var alMed = makeDemoAlert({
            src_ip: '192.168.1.10', dst_ip: '192.168.1.20', dst_port: 8080, category: 'Port scan', attack_type: 'Probe',
            rule: 'port_sweep', evidence: '12 distinct destination ports in 10 s', severity: 'Medium', priority: 'Medium',
          });
          var alHigh = makeDemoAlert({
            src_ip: '192.168.1.10', dst_ip: '192.168.1.20', category: 'Connection burst', attack_type: 'DoS',
            rule: 'burst_new_connections', evidence: '42 new connections in 10 s, 38 incomplete', severity: 'Medium', priority: 'High',
          });
          var alCrit = makeDemoAlert({
            src_ip: '192.168.1.10', dst_ip: '192.168.1.20', dst_port: 22, service: 'ssh', category: 'Repeated failed remote login', attack_type: 'R2L',
            rule: 'sensitive_port_probe', evidence: '30 failed SSH attempts on port 22 in 10 s', severity: 'High', priority: 'Critical',
          });
          result = {
            scenario_id: '4',
            name: 'Priority demonstration',
            source: 'simulation',
            alerts: [alLow, alMed, alHigh, alCrit],
            alert_id: alCrit.id,
            priority: 'Low, Medium, High, Critical',
            explanation: 'Four simulated rule events generated distinct priorities based on severity weight, evidence strength, and destination role.',
          };
        } else if (sid === '5') {
          m.gaps.unshift({
            id: 'GAP-' + String(m.gaps.length + 1).padStart(3, '0'),
            started_at: nowIso,
            ended_at: nowIso,
            reason: 'Switch forwarding / visibility limitation',
            expected_flow: '192.168.1.10 -> 192.168.1.30 (unmirrored port)',
            explanation: 'Traffic not visible to System D on an unmirrored switch port; no source IP was guessed.',
          });
          result = {
            scenario_id: '5',
            name: 'Visibility limitation',
            source: 'simulation',
            alerts: [],
            alert_id: null,
            priority: 'N/A',
            explanation: 'Traffic not visible: recorded an observation gap on Monitor Coverage without inventing a source IP.',
          };
        } else {
          return fail('Unknown demo scenario.');
        }

        addAuditEntry(s, 'DEMO_SCENARIO_RUN', 'Scenario ' + sid, result.name);
        saveMockState();
        dispatchAlertUpdate();
        return ok(result);
      });
    },

    resetDemoData: function () {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/demo/reset', {});
      return wait(150).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var before = s.alerts.length;
        s.alerts = s.alerts.filter(function (a) { return !a.is_demo && String(a.id || '').indexOf('MON-DEMO-') !== 0; });
        var m = ensureMonitorBucket(s);
        m.gaps = (m.gaps || []).filter(function (g) { return g.id === 'GAP-001'; });
        addAuditEntry(s, 'DEMO_RESET', 'demo', 'Cleared simulated demo alerts and observation gaps');
        saveMockState();
        dispatchAlertUpdate();
        return ok({ cleared_demo_alerts: before - s.alerts.length });
      });
    },
  };
})();

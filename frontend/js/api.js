/**
 * Central API client module for NIDS.
 * All future backend requests live in this single file so URLs and payload contracts
 * stay consistent across pages. Currently no backend server exists in this workspace.
 */
window.NidsApi = {
  baseUrl: '/api/v1',
  endpoints: {
    login: '/auth/login',
    logout: '/auth/logout',
    me: '/auth/me',
    alerts: '/alerts',
    alertDetail: (id) => `/alerts/${id}`,
    alertReview: (id) => `/alerts/${id}/review`,
    statsSummary: '/stats/summary',
    statsTimeseries: '/stats/timeseries',
    analyseFile: '/analyse/file',
    models: '/models',
    streamAlerts: '/stream/alerts',
    replayStart: '/replay/start',
    replayStop: '/replay/stop',
    adminUsers: '/admin/users',
    adminAudit: '/admin/audit',
    incidentResponse: '/incidents',
    sensors: '/sensors',
    reports: '/reports',
    profile: '/auth/profile',
    settings: '/settings',
  },
};

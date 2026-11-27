/**
 * Runtime configuration for NIDS frontend.
 * Flip USE_MOCK to false and set API_BASE_URL when connecting the Flask backend.
 */
window.NidsConfig = {
  SITE_NAME: 'NIDS',
  SITE_FULL_NAME: 'Network Intrusion Detection and Traffic Analysis',
  GATEWAY_NAME: 'Campus Border Gateway',
  GATEWAY_INTERFACE: 'eth0',
  USE_MOCK: true,
  API_BASE_URL: '/api/v1',
  SESSION_TTL_MS: 30 * 60 * 1000, // 30 minutes
};

/**
 * Runtime configuration for NIDS frontend.
 * Flip USE_MOCK to false when the Flask backend is running at API_BASE_URL.
 */
window.NidsConfig = {
  USE_MOCK: true,
  API_BASE_URL: '/api/v1',
};

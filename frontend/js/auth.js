/**
 * NIDS Auth - session management, route guards, and navigation.
 * Stores a mock JWT token and role in sessionStorage.
 */
(function () {
  'use strict';

  var TOKEN_KEY = 'nids_token';
  var ROLE_KEY = 'nids_role';
  var USER_KEY = 'nids_user';

  window.NidsAuth = {

    isLoggedIn: function () {
      return !!sessionStorage.getItem(TOKEN_KEY);
    },

    getToken: function () {
      return sessionStorage.getItem(TOKEN_KEY);
    },

    getRole: function () {
      return sessionStorage.getItem(ROLE_KEY) || 'Viewer';
    },

    getUserName: function () {
      return sessionStorage.getItem(USER_KEY) || '';
    },

    setSession: function (token, role, name) {
      sessionStorage.setItem(TOKEN_KEY, token);
      sessionStorage.setItem(ROLE_KEY, role || 'Analyst');
      sessionStorage.setItem(USER_KEY, name || '');
    },

    clearSession: function () {
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(ROLE_KEY);
      sessionStorage.removeItem(USER_KEY);
    },

    goToLogin: function () {
      window.location.href = 'login.html';
    },

    goToOverview: function () {
      window.location.href = 'overview.html';
    },

    /**
     * Guard: call at the top of every logged-in page script.
     * Redirects to login.html if no session. Returns true if OK.
     */
    requireAuth: function () {
      if (!this.isLoggedIn()) {
        this.goToLogin();
        return false;
      }
      return true;
    },

    /**
     * Guard: call on admin-only pages (admin.html, settings.html).
     * Redirects to access-denied.html if role is not Admin.
     */
    requireAdmin: function () {
      if (!this.requireAuth()) return false;
      if (this.getRole() !== 'Admin') {
        window.location.href = 'access-denied.html';
        return false;
      }
      return true;
    },

    logout: function () {
      this.clearSession();
      this.goToLogin();
    },
  };
})();

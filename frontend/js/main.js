/**
 * Shared shell startup: responsive mobile drawer, active navigation, logout, and back actions.
 */
document.addEventListener('DOMContentLoaded', () => {
  const sidebar = document.getElementById('nids-sidebar');
  const backdrop = document.getElementById('nids-sidebar-backdrop');
  const menuToggle = document.getElementById('mobile-menu-toggle');

  function closeSidebar() {
    if (sidebar) sidebar.classList.remove('is-open');
    if (backdrop) backdrop.classList.remove('is-visible');
  }

  if (menuToggle && sidebar) {
    menuToggle.addEventListener('click', () => {
      const opening = !sidebar.classList.contains('is-open');
      sidebar.classList.toggle('is-open', opening);
      if (backdrop) backdrop.classList.toggle('is-visible', opening);
    });
  }

  if (backdrop) {
    backdrop.addEventListener('click', closeSidebar);
  }

  // Highlight active sidebar item from body[data-page]
  const currentPage = document.body.dataset.page;
  if (currentPage) {
    document.querySelectorAll('[data-nav-page]').forEach((link) => {
      const isMatch = link.dataset.navPage === currentPage;
      link.classList.toggle('is-active', isMatch);
      if (isMatch) {
        link.setAttribute('aria-current', 'page');
      } else {
        link.removeAttribute('aria-current');
      }
    });
  }

  // Shared logout buttons
  document.querySelectorAll('[data-logout-btn]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (window.NidsAuth) {
        window.NidsAuth.goToLogin();
      } else {
        window.location.href = 'login.html';
      }
    });
  });

  // Shared history back buttons (e.g. 404 Not Found)
  document.querySelectorAll('[data-history-back]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.history.back();
    });
  });

  // Notification button feedback
  document.querySelectorAll('[data-notifications-btn]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (window.NidsUI) {
        window.NidsUI.showToast('3 unread high-priority alerts require review.');
      }
    });
  });

  if (window.NidsCharts) {
    window.NidsCharts.init();
  }
});

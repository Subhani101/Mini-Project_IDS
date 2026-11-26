/**
 * Compliance & Governance page interactions.
 * Simulates Merkle root chain verification on the audit ledger.
 */
(function () {
  var verifyButton = document.getElementById('verify-button');
  var hashInput = document.getElementById('hash-input');
  var verificationBox = document.getElementById('verification-box');

  if (verifyButton && hashInput && verificationBox) {
    verifyButton.addEventListener('click', function () {
      var originalText = verifyButton.innerHTML;
      verifyButton.innerHTML =
        '${window.NidsUI ? window.NidsUI.icon("refresh", "16px") : ""} Checking dataset status...';
      verifyButton.disabled = true;

      setTimeout(function () {
        verifyButton.innerHTML = originalText;
        verifyButton.disabled = false;
        verificationBox.innerHTML =
          '<div class="flex items-center justify-between text-primary font-semibold">' +
          '<span>STATUS: CERTIFIED AUTHENTIC</span>' +
          '${window.NidsUI ? window.NidsUI.icon("verified", "16px") : ""}' +
          '</div>' +
          '<div class="text-on-surface-variant">Verified Hash: ' +
          (hashInput.value.trim() || '0x8F9B-CAMPUS-NODE-EAST-42') +
          '</div>' +
          '<div class="text-on-surface-variant">Dataset: NSL-KDD Test+ (Offline Prototype)</div>' +
          '<div class="text-on-surface-variant">Timestamp: ' +
          new Date().toISOString() +
          '</div>';
      }, 650);
    });
  }
})();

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
        '<span class="material-symbols-outlined text-[16px] animate-spin">refresh</span> Verifying Root Chain...';
      verifyButton.disabled = true;

      setTimeout(function () {
        verifyButton.innerHTML = originalText;
        verifyButton.disabled = false;
        verificationBox.innerHTML =
          '<div class="flex items-center justify-between text-primary font-semibold">' +
          '<span>STATUS: CERTIFIED AUTHENTIC</span>' +
          '<span class="material-symbols-outlined text-[16px]">verified</span>' +
          '</div>' +
          '<div class="text-on-surface-variant">Verified Hash: ' +
          (hashInput.value.trim() || '0x8F9B-CAMPUS-NODE-EAST-42') +
          '</div>' +
          '<div class="text-on-surface-variant">Kernel Module: xdp_scrub_v4.2.o (Checksum OK)</div>' +
          '<div class="text-on-surface-variant">Timestamp: ' +
          new Date().toISOString() +
          '</div>';
      }, 650);
    });
  }
})();

(function() {
  'use strict';

  const PENDING = {};

  window.addEventListener('bloxflare-relay-request', function(e) {
    const detail = e.detail;
    if (!detail || !detail.id || !detail.msg) return;

    chrome.runtime.sendMessage(detail.msg, function(response) {
      PENDING[detail.id] = response || { ok: false, error: 'No response from background' };
      window.dispatchEvent(new CustomEvent('bloxflare-relay-response', {
        detail: { id: detail.id, response: PENDING[detail.id] }
      }));
      delete PENDING[detail.id];
    });
  });

  window.addEventListener('bloxflare-get-url', function(e) {
    const detail = e.detail;
    if (!detail || !detail.id || !detail.path) return;
    const url = chrome.runtime.getURL(detail.path);
    window.dispatchEvent(new CustomEvent('bloxflare-url-response', {
      detail: { id: detail.id, url: url }
    }));
  });
})();

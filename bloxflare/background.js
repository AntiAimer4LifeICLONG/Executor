chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'bridge-request') {
    const opts = {
      method: msg.method || 'GET',
    };
    if (msg.body) {
      opts.headers = { 'Content-Type': 'application/json' };
      opts.body = msg.body;
    }
    fetch(msg.url, opts)
      .then(r => r.json())
      .then(data => sendResponse({ ok: true, data }))
      .catch(err => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (msg.type === 'license-validate') {
    sendResponse({
      ok: true,
      data: {
        message: "License is valid",
        valid: true,
        license: {
          key: "LARP-XXXX-XXXX-XXXX-XXX",
          username: "@boss",
          discord: null,
          expires: "2030-01-25"
        }
      }
    });
  }
});

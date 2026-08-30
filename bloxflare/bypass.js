// Bypass Bloxflare login — pre-populates the license in localStorage
// so content.js skips the login modal on every page load.
(function () {
  'use strict';

  var LICENSE_KEY = 'LARP-XXXX-XXXX-XXXX-XXX';
  var USERNAME    = '@boss';

  var licenseData = JSON.stringify({
    message: 'License is valid',
    valid: true,
    license: {
      key: LICENSE_KEY,
      username: USERNAME,
      discord: null,
      expires: '2030-01-25'
    }
  });

  try {
    // Primary license keys content.js checks on startup
    if (!localStorage.getItem('bloxflare_license')) {
      localStorage.setItem('bloxflare_license', LICENSE_KEY);
    }
    if (!localStorage.getItem('bloxflare_license_data')) {
      localStorage.setItem('bloxflare_license_data', licenseData);
    }
  } catch (e) {
    // localStorage unavailable — nothing to do
  }
})();

(function() {
    'use strict';

    function getCookie(name) {
        var m = document.cookie.match(new RegExp('(?:^|; )' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]*)'));
        return m ? decodeURIComponent(m[1]) : '';
    }

    var FAKE_USERID = getCookie('__blf_uid');
    var FAKE_USERNAME = getCookie('__blf_uname');
    var FAKE_DISPLAY_NAME = getCookie('__blf_dname');
    var FAKE_VERIFIED = getCookie('__blf_verified') === '1';
    var REAL_USERID = getCookie('__blf_ruid');

    if (!FAKE_USERID || !FAKE_USERNAME) return;

    var capturedRealUserId = REAL_USERID || '';

    var realFetch = window.fetch.bind(window);
    var realXHROpen = XMLHttpRequest.prototype.open;
    var realXHRSend = XMLHttpRequest.prototype.send;
    var realResponseDesc = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'response');
    var realResponseTextDesc = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'responseText');

    function spoofAuthData(data) {
        if (!data || typeof data !== 'object') return data;
        if (data.id) capturedRealUserId = data.id.toString();
        data.name = FAKE_USERNAME;
        data.displayName = FAKE_DISPLAY_NAME;
        data.hasVerifiedBadge = FAKE_VERIFIED;
        return data;
    }

    function rewriteUserId(str) {
        if (!capturedRealUserId || !str) return str;
        return str.replace(new RegExp(capturedRealUserId, 'g'), FAKE_USERID);
    }

    function isAuthApi(url) {
        return url && url.includes('/v1/users/authenticated');
    }

    function isThumbnailApi(url) {
        return url && url.includes('thumbnails.roblox.com');
    }

    function isUserInfoApi(url) {
        return url && url.includes('/oauth/') && url.includes('/userinfo');
    }

    function rewriteBatchBody(body) {
        if (!body || !capturedRealUserId) return body;
        try {
            var parsed = JSON.parse(typeof body === 'string' ? body : '');
            if (Array.isArray(parsed)) {
                var changed = false;
                parsed.forEach(function(item) {
                    if (item.targetId && item.targetId.toString() === capturedRealUserId) {
                        item.targetId = parseInt(FAKE_USERID);
                        changed = true;
                    }
                });
                if (changed) return JSON.stringify(parsed);
            }
        } catch(e) {}
        return body;
    }

    window.fetch = function() {
        var args = Array.prototype.slice.call(arguments);
        var urlString = '';
        try {
            var first = args[0];
            urlString = typeof first === 'string' ? first : (first instanceof Request ? first.url : String(first));
        } catch(e) {
            return realFetch.apply(this, args);
        }

        if (isAuthApi(urlString)) {
            return realFetch.apply(this, args).then(function(response) {
                return response.clone().json().then(function(data) {
                    return new Response(JSON.stringify(spoofAuthData(data)), {
                        status: response.status, statusText: response.statusText, headers: response.headers
                    });
                }).catch(function() { return response; });
            });
        }

        if (isUserInfoApi(urlString)) {
            return realFetch.apply(this, args).then(function(response) {
                return response.clone().json().then(function(data) {
                    if (data && typeof data === 'object') {
                        if (data.sub) data.sub = FAKE_USERID;
                        if (data.name) data.name = FAKE_USERNAME;
                        if (data.nickname) data.nickname = FAKE_USERNAME;
                        if (data.preferred_username) data.preferred_username = FAKE_USERNAME;
                        if (data.profile) data.profile = 'https://www.roblox.com/users/' + FAKE_USERID + '/profile';
                        if (data.picture && capturedRealUserId) data.picture = rewriteUserId(data.picture);
                    }
                    return new Response(JSON.stringify(data), {
                        status: response.status, statusText: response.statusText, headers: response.headers
                    });
                }).catch(function() { return response; });
            });
        }

        if (isThumbnailApi(urlString)) {
            var newUrl = rewriteUserId(urlString);
            if (newUrl !== urlString) {
                var newArgs = args.slice();
                if (typeof newArgs[0] === 'string') {
                    newArgs[0] = newUrl;
                } else if (newArgs[0] instanceof Request) {
                    newArgs[0] = new Request(newUrl, newArgs[0]);
                }
                var opts = newArgs[1] || {};
                if ((opts.method || '').toUpperCase() === 'POST' && opts.body) {
                    var rewritten = rewriteBatchBody(typeof opts.body === 'string' ? opts.body : null);
                    if (rewritten !== opts.body) {
                        newArgs[1] = Object.assign({}, opts, { body: rewritten });
                    }
                }
                return realFetch.apply(this, newArgs);
            }
        }

        return realFetch.apply(this, args);
    };

    var xhrKey = '__as' + Math.random().toString(36).substr(2, 4);

    XMLHttpRequest.prototype.open = function(method, url) {
        var async = arguments.length > 2 ? arguments[2] : true;
        var user = arguments[3];
        var password = arguments[4];

        if (typeof url === 'string') {
            this[xhrKey] = { url: url };
            if (isAuthApi(url)) this[xhrKey].modifyAuth = true;
            if (isThumbnailApi(url) && capturedRealUserId) url = rewriteUserId(url);
        }
        return realXHROpen.call(this, method, url, async, user, password);
    };

    XMLHttpRequest.prototype.send = function(body) {
        var flags = this[xhrKey];
        if (flags && isThumbnailApi(flags.url) && flags.url.includes('/batch') && body) {
            body = rewriteBatchBody(body);
        }
        return realXHRSend.call(this, body);
    };

    if (realResponseDesc) {
        Object.defineProperty(XMLHttpRequest.prototype, 'response', {
            get: function() {
                var flags = this[xhrKey];
                if (flags && flags.modifyAuth && this.readyState === 4) {
                    try {
                        var raw = realResponseDesc.get.call(this);
                        var data = typeof raw === 'string' ? JSON.parse(raw) : (typeof raw === 'object' ? raw : null);
                        if (data) {
                            if (!flags._mod) flags._mod = JSON.stringify(spoofAuthData(JSON.parse(JSON.stringify(data))));
                            return JSON.parse(flags._mod);
                        }
                    } catch(e) {}
                }
                return realResponseDesc.get.call(this);
            },
            configurable: true
        });
    }

    if (realResponseTextDesc) {
        Object.defineProperty(XMLHttpRequest.prototype, 'responseText', {
            get: function() {
                var flags = this[xhrKey];
                if (flags && flags.modifyAuth && this.readyState === 4) {
                    try {
                        var raw = realResponseTextDesc.get.call(this);
                        if (raw) {
                            if (!flags._mod) flags._mod = JSON.stringify(spoofAuthData(JSON.parse(raw)));
                            return flags._mod;
                        }
                    } catch(e) {}
                }
                return realResponseTextDesc.get.call(this);
            },
            configurable: true
        });
    }
})();

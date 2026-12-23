// Auth0 redirects the sign-in pop-up here. Hand the result (authorization code and state, or
// an error) back to the demo page that opened it, on this same origin only, and close.
'use strict';
const params = new URLSearchParams(location.search);
if (window.opener) {
    window.opener.postMessage({
        type: 'aegis-auth0',
        state: params.get('state'),
        code: params.get('code'),
        error: params.get('error_description') || params.get('error'),
    }, location.origin);
    window.close();
} else {
    document.getElementById('status').textContent = 'Signed in. You can close this window.';
}

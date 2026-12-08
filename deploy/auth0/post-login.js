/**
 * Auth0 post-login Action for Aegis-JIT. scripts/auth0_setup.py deploys it and binds it to
 * the Login flow.
 *
 * Aegis maps a token to a person by its `email` claim, and Auth0 access tokens don't carry
 * one, so this adds it, only for verified addresses.
 *
 * Step-up (RFC 9470): when Aegis answers "insufficient_user_authentication", the dashboard
 * signs in again with acr_values=urn:aegis:acr:mfa. That request turns on MFA for this login,
 * and the token records it. Auth0 reserves `amr` in access tokens, so it goes under a
 * namespaced claim (AEGIS_OIDC_AMR_CLAIM). The claim is only ever set alongside
 * api.multifactor.enable: Auth0 issues no token at all unless the second factor succeeds.
 */
const MFA_ACR = "urn:aegis:acr:mfa";
const AMR_CLAIM = "https://aegis-jit/amr";

exports.onExecutePostLogin = async (event, api) => {
  if (event.user.email && event.user.email_verified) {
    api.accessToken.setCustomClaim("email", event.user.email);
  }
  if ((event.transaction?.acr_values || []).includes(MFA_ACR)) {
    api.multifactor.enable("any", { allowRememberBrowser: false });
    api.accessToken.setCustomClaim(AMR_CLAIM, ["pwd", "otp", "mfa"]);
  }
};

/** Single sign-on on the login page: the start link and what a refusal means. Pure. */

/** Where the sign-in button goes; the server sends the browser on to the provider. */
export function startUrl(base: string, next: string | null): string {
  return next ? `${base}?next=${encodeURIComponent(next)}` : base
}

const MESSAGES: Record<string, string> = {
  provider_unavailable:
    'The sign-in provider cannot be reached. Try again later, or use a break-glass account.',
  provider_invalid:
    'The sign-in provider answered in a way Probeward cannot use. Tell an administrator.',
  provider_refused: 'The sign-in provider refused the login. Tell an administrator.',
  not_configured: 'Single sign-on is not set up.',
  not_provisioned:
    'You signed in at the provider, but you have no Probeward account yet. Ask an administrator to link or create one.',
  user_disabled: 'Your Probeward account is disabled.',
  provisioning_failed: 'Your account could not be created. Tell an administrator.',
  state_unknown: 'That sign-in link was already used or is not known. Start again.',
  state_missing: 'That sign-in link was already used or is not known. Start again.',
  browser_mismatch: 'The sign-in was started in another browser or window. Start again here.',
  login_expired: 'The sign-in took too long. Start again.',
  code_missing: 'The provider sent you back without a sign-in. Start again.',
}

/**
 * The sentence for a refusal code from `/login?oidc_error=`. Codes about the token itself are
 * all the same to the person signing in: the provider and Probeward disagree, and the audit
 * record has the detail.
 */
export function ssoErrorMessage(code: string): string {
  return (
    MESSAGES[code] ??
    'The sign-in provider sent a token Probeward could not accept. Tell an administrator; the audit record has the reason.'
  )
}

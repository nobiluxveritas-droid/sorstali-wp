(() => {
  const panel = document.querySelector('.cookieadmin_cookie_modal');
  if (!panel) return;

  panel.querySelector('.cookieadmin_close_pref[aria-label="Close"]')?.setAttribute('aria-label', 'Bezárás');
  const provider = panel.querySelector('a[href^="https://cookieadmin.net/"] span');
  if (provider?.textContent.trim() === 'Powered by') provider.textContent = 'Szolgáltató';

  const reConsent = document.querySelector('.cookieadmin_re_consent');
  reConsent?.setAttribute('aria-label', 'Süti beállítások megnyitása');
  reConsent?.querySelector('img')?.setAttribute('alt', '');

  const details = panel.querySelector('.cookieadmin_preference_details');
  if (details && !details.querySelector('a[href="/suti-tajekoztato"]')) {
    const link = document.createElement('a');
    link.href = '/suti-tajekoztato';
    link.textContent = 'Részletes sütitájékoztató';
    link.style.textDecoration = 'underline';
    details.append(link);
  }
})();

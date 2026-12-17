(() => {
  const page = document.querySelector('.sorstali-security-page');
  const labels = window.sorstaliSecurityLabels;
  if (!page || !labels) return;

  const selectors = 'h1,h2,h3,h4,p,button,a,span,.wp2fa-profile__summary-value,#wp2fa-backup-codes-status,#wp2fa-profile-backup-codes-status,div[role="status"],div[role="alert"],input[type="button"],input[type="submit"]';
  const translate = (value) => {
    const key = value.trim().replace(/’/g, "'");
    if (!Object.prototype.hasOwnProperty.call(labels, key)) return value;
    return value.replace(value.trim(), labels[key]);
  };

  const refresh = () => {
    for (const container of page.querySelectorAll('.sorstali-security-card, [role="dialog"], .wp2fa-setup-wizard-modal')) {
      for (const element of container.querySelectorAll(selectors)) {
        for (const node of element.childNodes) {
          if (node.nodeType !== Node.TEXT_NODE) continue;
          const translated = translate(node.data);
          if (translated !== node.data) node.data = translated;
        }
        for (const attribute of element.matches('input:not([name])') ? ['aria-label', 'title', 'value'] : ['aria-label', 'title']) {
          if (!element.hasAttribute(attribute)) continue;
          const original = element.getAttribute(attribute);
          const translated = translate(original);
          if (translated !== original) element.setAttribute(attribute, translated);
        }
      }
    }
  };

  refresh();
  new MutationObserver(refresh).observe(page, { childList: true, subtree: true, characterData: true });
})();

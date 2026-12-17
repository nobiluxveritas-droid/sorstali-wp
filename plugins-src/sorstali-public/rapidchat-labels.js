(() => {
  const widget = document.getElementById('rapidchat-widget');
  if (!widget) return;

  const labels = new Map([
    ['Homepage Welcome Greeting', 'SorsTali segítség'],
    ['👋 Hello! Have questions about our services? Our team is live and ready to help.', '👋 Kérdésed van a jelentkezésről vagy a SorsTali működéséről? Írj nekünk!'],
    ['Exit Intent Cart / Order Helper', 'Kérdésed van?'],
    ['⚡ Need any assistance before completing your order? Ask us anything!', 'Kérdésed van a SorsTaliról? Írj nekünk!'],
    ['Pricing & Plans Assistant', 'SorsTali segítség'],
    ['💡 Exploring our plans? Chat with a specialist for custom pricing & discounts!', 'Tudj meg többet a SorsTali működéséről. Írj nekünk!'],
    ['Frequently Asked Questions', 'Gyakori kérdések'],
    ['No results found', 'Nincs találat'],
    ['No conversations yet', 'Még nincs beszélgetés'],
    ['Start a new conversation', 'Új beszélgetés indítása'],
  ]);
  const scope = '#rapidchat-teaser, .rc-section-heading, .rc-tab-help';

  function translate(element) {
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      const translated = labels.get(node.textContent.trim());
      if (translated) node.textContent = translated;
    }
  }
  widget.querySelectorAll(scope).forEach(translate);
  const observer = new MutationObserver((changes) => {
    for (const { target, addedNodes } of changes) {
      const element = target.nodeType === Node.TEXT_NODE ? target.parentElement : target;
      const region = element?.closest(scope);
      if (region) translate(region);
      else for (const node of addedNodes) {
        if (node.nodeType !== Node.ELEMENT_NODE) continue;
        if (node.matches(scope)) translate(node);
        else node.querySelectorAll(scope).forEach(translate);
      }
    }
  });
  observer.observe(widget, { subtree: true, childList: true, characterData: true });
})();

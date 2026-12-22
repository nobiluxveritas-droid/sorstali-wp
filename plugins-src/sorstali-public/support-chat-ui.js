import { requestErrorMessage, SorsTaliRequestError } from './request-errors.js';

function showPresence(element, active, labels) {
  if (!element) return;
  if (element.dataset.active !== String(active)) element.dataset.active = String(active);
  const label = active ? labels.active : labels.inactive;
  if (element.textContent !== label) element.textContent = label;
}

const dateFormat = new Intl.DateTimeFormat('hu-HU', { dateStyle: 'long', timeZone: 'Europe/Budapest' });
const timeFormat = new Intl.DateTimeFormat('hu-HU', { hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Budapest' });
const chatError = 'A chat átmenetileg nem érhető el. Próbáld újra.';

export function mountSupportChat(root) {
  const { endpoint, nonce, person } = root.dataset;
  if (!endpoint || !nonce) return undefined;

  const log = root.querySelector('.st-chat-log');
  const status = root.querySelector('.st-chat-status');
  const form = root.querySelector('form');
  const input = form.elements.message;
  const button = form.querySelector('button');
  const counter = form.querySelector('.st-chat-count');
  const presence = root.querySelector('[data-chat-presence]');
  const jump = root.querySelector('.st-chat-jump');
  const memberLabels = { active: 'Ananké aktív', inactive: 'Ananké jelenleg inaktív · üzenetet hagyhatsz' };
  const controller = new AbortController();
  let lastId;
  let reading = false;
  let sending = false;
  const atBottom = () => log.scrollHeight - log.scrollTop - log.clientHeight < 60;
  function syncJump() { if (jump) jump.hidden = atBottom(); }
  function goToBottom() { log.scrollTop = log.scrollHeight; syncJump(); }
  function syncInput() {
    if (counter) counter.value = input.value.length + ' / ' + input.maxLength;
    button.disabled = sending || !input.value.trim();
  }

  async function request(payload) {
    const response = await fetch(endpoint, {
      method: payload ? 'POST' : 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'X-WP-Nonce': nonce, 'Content-Type': 'application/json' },
      body: payload ? JSON.stringify(payload) : undefined,
      signal: controller.signal,
    });
    const data = await response.json();
    if (!response.ok) {
      throw new SorsTaliRequestError(response, data, chatError);
    }
    return data;
  }

  function render(messages) {
    const nextId = messages.at(-1)?.id ?? 0;
    if (nextId === lastId) return;
    const follow = lastId === undefined || atBottom();
    const previousScroll = log.scrollTop;
    let day = '';
    lastId = nextId;
    const items = messages.flatMap((message) => {
      const item = document.createElement('li');
      const author = document.createElement('strong');
      const content = document.createElement('p');
      item.className = message.mine ? 'st-chat-mine' : 'st-chat-other';
      author.textContent = message.mine ? 'Te' : person;
      content.textContent = message.text;
      item.append(author, content);
      if (message.time) {
        const date = new Date(message.time);
        const time = document.createElement('time');
        time.dateTime = message.time;
        time.textContent = timeFormat.format(date);
        item.append(time);
        const messageDay = dateFormat.format(date);
        if (day !== messageDay) {
          day = messageDay;
          const marker = document.createElement('li');
          marker.className = 'st-chat-date';
          marker.textContent = day;
          return [marker, item];
        }
      }
      return [item];
    });
    log.replaceChildren(...items);
    status.textContent = items.length ? '' : 'Itt kezdődik a beszélgetés.';
    if (follow) goToBottom(); else log.scrollTop = previousScroll;
    syncJump();
  }

  async function refresh() {
    if (reading || sending || document.hidden || controller.signal.aborted) return;
    reading = true;
    try {
      const data = await request();
      render(data.messages);
      showPresence(presence, data.moderator_active, memberLabels);
      if (lastId !== 0) status.textContent = '';
      form.hidden = false;
    } catch (error) {
      if (controller.signal.aborted) return;
      showPresence(presence, false, { inactive: 'A jelenlét most nem ellenőrizhető' });
      status.textContent = requestErrorMessage(error, chatError);
      if (error.status === 401 || error.status === 403) {
        form.hidden = true;
        log.replaceChildren();
        lastId = undefined;
      }
    } finally {
      reading = false;
    }
  }

  async function send(event) {
    event.preventDefault();
    const message = input.value.trim();
    if (!message || sending) return;
    sending = true;
    button.disabled = true;
    input.readOnly = true;
    try {
      await request({ message });
      input.value = '';
    } catch (error) {
      if (!controller.signal.aborted) status.textContent = requestErrorMessage(error, 'Az üzenetküldés most nem sikerült. Próbáld újra.');
      return;
    } finally {
      sending = false;
      syncInput();
      input.readOnly = false;
    }
    log.scrollTop = log.scrollHeight;
    input.focus();
    refresh();
  }

  form.addEventListener('submit', send);
  input.addEventListener('input', syncInput);
  log.addEventListener('scroll', syncJump);
  jump?.addEventListener('click', goToBottom);
  syncInput();
  document.addEventListener('visibilitychange', refresh);
  const timer = window.setInterval(refresh, 4000);
  refresh();
  return () => {
    controller.abort();
    window.clearInterval(timer);
    form.removeEventListener('submit', send);
    input.removeEventListener('input', syncInput);
    log.removeEventListener('scroll', syncJump);
    jump?.removeEventListener('click', goToBottom);
    document.removeEventListener('visibilitychange', refresh);
  };
}

document.querySelectorAll('[data-sorstali-admin-chat]').forEach(mountSupportChat);


const inbox = document.querySelector('[data-sorstali-presence]');
if (inbox) {
  const badge = inbox.querySelector('[data-chat-presence]');
  const labels = { active: 'Aktív a chatben', inactive: 'A jelenlét most nem ellenőrizhető' };
  let checking = false;
  async function publishPresence() {
    if (document.hidden || checking) return;
    checking = true;
    try {
      const response = await fetch(inbox.dataset.sorstaliPresence, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'X-WP-Nonce': inbox.dataset.nonce },
      });
      showPresence(badge, response.ok, labels);
    } catch {
      showPresence(badge, false, labels);
    } finally {
      checking = false;
    }
  }
  document.addEventListener('visibilitychange', publishPresence);
  window.setInterval(publishPresence, 20000);
  publishPresence();
}

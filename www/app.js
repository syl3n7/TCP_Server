let ws = null;
let currentUser = '';
const MAX_LINES = 2000;
const tabsEl        = document.getElementById('tabs');
const logsEl        = document.getElementById('logs');
const dot           = document.getElementById('dot');
const statusText    = document.getElementById('statusText');
const disconnectBtn = document.getElementById('disconnectBtn');

/* ---------- typing state ---------- */
const typingByRoom = new Map();      // roomKey -> Map<username, timeoutId>
let lastTypingSent = 0;
const TYPING_SEND_INTERVAL = 3000;   // ms between typing sends from this client
const TYPING_DISPLAY_MS = 4000;      // ms before a typing indicator auto-clears

function setTyping(room, user) {
  const key = roomKey(room);
  if (!typingByRoom.has(key)) typingByRoom.set(key, new Map());
  const users = typingByRoom.get(key);
  const existing = users.get(user);
  if (existing) clearTimeout(existing);
  const tid = setTimeout(() => {
    users.delete(user);
    updateTypingDisplay();
  }, TYPING_DISPLAY_MS);
  users.set(user, tid);
  updateTypingDisplay();
}

function clearTyping(room, user) {
  const key = roomKey(room);
  const users = typingByRoom.get(key);
  if (!users) return;
  const tid = users.get(user);
  if (tid) { clearTimeout(tid); users.delete(user); updateTypingDisplay(); }
}

function updateTypingDisplay() {
  const el = document.getElementById('typingIndicator');
  if (!el) return;
  const tab = activeTab();
  if (!tab || tab.kind !== 'room') { el.textContent = ''; return; }
  const users = typingByRoom.get(roomKey(tab.room));
  if (!users || users.size === 0) { el.textContent = ''; return; }
  const names = [...users.keys()];
  if (names.length === 1)      el.textContent = `${names[0]} is typing…`;
  else if (names.length === 2) el.textContent = `${names[0]} and ${names[1]} are typing…`;
  else                          el.textContent = `${names.length} people are typing…`;
}

function formatTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function setStatus(online) {
  dot.classList.toggle('online', online);
  statusText.textContent = online ? 'Connected' : 'Disconnected';
  disconnectBtn.disabled = !online;
}

/* ---------- tabs: one per conversation, all sharing the one WebSocket ---------- */
const tabs = new Map();          // key -> { key, kind, room, title, tabEl, badgeEl, logEl, unread }
let activeKey = 'system';

const roomKey = room => 'room:' + room.toLowerCase();
const activeTab = () => tabs.get(activeKey);

function makeTab(key, kind, title, room) {
  const tabEl = document.createElement('div');
  tabEl.className = 'tab';
  tabEl.setAttribute('role', 'tab');
  tabEl.tabIndex = 0;

  const label = document.createElement('span');
  label.textContent = title;
  const badgeEl = document.createElement('span');
  badgeEl.className = 'badge';
  badgeEl.hidden = true;
  tabEl.append(label, badgeEl);

  if (kind === 'room') {
    const x = document.createElement('span');
    x.className = 'x';
    x.textContent = '×';
    x.title = 'Leave room';
    x.addEventListener('click', e => { e.stopPropagation(); sendJson({ t: 'leave', room }); });
    tabEl.append(x);
  }

  const logEl = document.createElement('div');
  logEl.className = 'tablog';

  const tab = { key, kind, room, title, tabEl, badgeEl, logEl, unread: 0 };
  tabEl.addEventListener('click', () => activate(key));
  tabEl.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') activate(key); });
  tabsEl.append(tabEl);
  logsEl.append(logEl);
  tabs.set(key, tab);
  return tab;
}

function roomTab(room) {
  return tabs.get(roomKey(room)) || makeTab(roomKey(room), 'room', room, room);
}

function activate(key) {
  const tab = tabs.get(key);
  if (!tab) return;
  activeKey = key;
  for (const t of tabs.values()) {
    const on = t === tab;
    t.tabEl.classList.toggle('active', on);
    t.tabEl.setAttribute('aria-selected', on);
    t.logEl.classList.toggle('active', on);
  }
  tab.unread = 0;
  tab.badgeEl.hidden = true;
  tab.logEl.scrollTop = tab.logEl.scrollHeight;
  lastTypingSent = 0;     
  updateTypingDisplay(); 
  document.getElementById('msg').focus();
}

function removeRoomTab(room) {
  const tab = tabs.get(roomKey(room));
  if (!tab) return;
  const wasActive = activeKey === tab.key;
  tab.tabEl.remove();
  tab.logEl.remove();
  tabs.delete(tab.key);
  if (wasActive) {
    const next = [...tabs.values()].filter(t => t.kind === 'room').pop() || tabs.get('system');
    activate(next.key);
  }
}

function resetTabs() {
  for (const t of tabs.values()) { t.tabEl.remove(); t.logEl.remove(); }
  tabs.clear();
  makeTab('system', 'system', 'system');
  activate('system');
}

/* ---------- rendering ---------- */
function addToLog(div, tab = activeTab()) {
  const el = tab.logEl;
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  el.appendChild(div);
  while (el.childElementCount > MAX_LINES) el.firstChild.remove();
  if (atBottom || tab === activeTab()) el.scrollTop = el.scrollHeight;
}

function appendLine(text, cls, tab = activeTab()) {
  const div = document.createElement('div');
  div.className = 'line ' + (cls || '');
  div.textContent = text;
  addToLog(div, tab);
}

function renderChat(room, who, body, ts) 
{
   if (!room)
    {
      const prefix = formatTime(ts) ? `[${formatTime(ts)}] ` : '';
      appendLine(prefix + (who === 'Server' ? body : `${who}: ${body}`), 'sys', activeTab());
      return;
    }
  const tab = roomTab(room);
  const div = document.createElement('div');
  div.className = 'line msg';
  const timeStr = formatTime(ts);
  if (who === 'Server') {
    div.classList.add('sys');
    div.textContent = timeStr ? `[${timeStr}] ${body}` : body;
  } else {
    clearTyping(room, who);
    if (timeStr) {
      const t = document.createElement('span');
      t.className = 'msg-time';
      t.textContent = timeStr + ' ';
      div.append(t);
    }
    const u = document.createElement('span'); u.className = 'msg-user'; u.textContent = who + ': ';
    const b = document.createElement('span'); b.textContent = body;
    div.append(u, b);
    if (who === currentUser || who === 'You') div.classList.add('self');
    if (tab !== activeTab()) {
      tab.unread++;
      tab.badgeEl.textContent = tab.unread > 99 ? '99+' : tab.unread;
      tab.badgeEl.hidden = false;
    }
  }
  addToLog(div, tab);
}

function renderJson(m) {
  switch (m.t) {
    case 'joined': return activate(roomTab(m.room).key);
    case 'left':   return removeRoomTab(m.room);
    case 'msg':    return renderChat(m.room, m.from, m.body, m.ts);
    case 'sys': 
    {
      if (m.room) return renderChat(m.room, 'Server', m.body, m.ts);
      // room-less sys: append to whatever tab the user is looking at
      const prefix = m.ts ? `[${formatTime(m.ts)}] ` : '';
      return appendLine(prefix + (m.body || ''), 'sys', activeTab());
    }
    case 'typing': return setTyping(m.room, m.from);
    case 'ok':     return appendLine('✓ ' + (m.body || 'ok'), 'ok', activeTab());
    case 'err': {
      const tab = m.room && tabs.get(roomKey(m.room));
      return appendLine('* ' + (m.body ?? 'error'), 'err', tab || activeTab());
    }
    default:       return appendLine(JSON.stringify(m), 'sys');
  }
}

function renderLine(raw) {
  raw = raw.replace(/\r/g, '');
  if (!raw.trim()) return;
  if (raw.startsWith('{')) {
    let m = null;
    try { m = JSON.parse(raw); } catch {}
    if (m) return renderJson(m);
  }
  // Text protocol retired — anything else is stale or a client-side message
  if (raw.startsWith('*')) appendLine(raw, 'err');
  // ignore everything else
}

const pendingLines = [];
let flushScheduled = false;
let batchRendering = false;
let rxBuf = '';

function scheduleFlush() {
  if (flushScheduled) return;
  flushScheduled = true;
  requestAnimationFrame(flushPending);
}

function flushPending() {
  flushScheduled = false;
  if (pendingLines.length === 0) return;
  const batch = pendingLines.splice(0, pendingLines.length);
  const active = activeTab();
  const wasAtBottom = active
    ? (active.logEl.scrollHeight - active.logEl.scrollTop - active.logEl.clientHeight < 40)
    : false;
  batchRendering = true;
  try { for (const line of batch) renderLine(line); }
  finally { batchRendering = false; }
  const activeNow = activeTab();
  if (activeNow && wasAtBottom && activeNow === active && activeNow.logEl) {
    activeNow.logEl.scrollTop = activeNow.logEl.scrollHeight;
  }
}

function appendMessage(chunk) {
  rxBuf += chunk;
  const parts = rxBuf.split('\n');
  rxBuf = parts.pop();
  for (const line of parts) if (line.trim()) pendingLines.push(line);
  scheduleFlush();
}

function addToLog(div, tab = activeTab()) {
  const el = tab.logEl;
  el.appendChild(div);
  while (el.childElementCount > MAX_LINES) el.firstChild.remove();
  if (!batchRendering) {
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    if (atBottom || tab === activeTab()) el.scrollTop = el.scrollHeight;
  }
}

/* ---------- connection ---------- */
function connect(mode) {
  // Cleanly close any previous connection first.
  if (ws) {
    ws.onclose = null;   // detach so it can't fire stale state changes
    ws.onmessage = null;
    ws.onerror = null;
    ws.close();
    ws = null;
  }
  resetTabs();
  rxBuf = '';

  const user = document.getElementById('user').value.trim();
  const pass = document.getElementById('pass').value.trim();
  if (!user || !pass) return appendLine('* username and password required', 'err');
  if (user.includes(':') || pass.includes(':')) return appendLine("* ':' is not allowed", 'err');

  currentUser = user;
  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  const thisWs = new WebSocket(proto + location.host + '/ws');
  ws = thisWs;

  thisWs.onopen = () => {
    if (ws !== thisWs) return;   // stale, a newer connect replaced us
    setStatus(true);
    thisWs.send(JSON.stringify({ t: mode, user, pass }));
  };

  thisWs.onmessage = e => {
    if (ws !== thisWs) return;
    appendMessage(e.data);
  };

  thisWs.onclose = () => {
    if (ws !== thisWs) return;   // ← the critical guard
    flushRxBuf();
    setStatus(false);
    appendLine('* disconnected', 'sys', tabs.get('system'));
    ws = null;
  };

  thisWs.onerror = () => {
    if (ws !== thisWs) return;
    appendLine('* websocket error', 'err');
  };
}

function disconnect() {
  if (!ws) return;
  ws.onclose = null;
  ws.close();
  ws = null;
  flushRxBuf();
  setStatus(false);
  appendLine('* disconnected', 'sys', tabs.get('system'));
}

function send(text) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return appendLine('* not connected', 'err');
  ws.send(text);
}

function sendJson(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return appendLine('* not connected', 'err');
  ws.send(JSON.stringify(obj));
}

function sendMsg() {
  const inp = document.getElementById('msg');
  const t = inp.value.trim();
  if (!t) return;
  const tab = activeTab();
  if (!tab || tab.kind !== 'room') return appendLine('* open a room tab first', 'err');
  // Every command AND every chat goes through the same JSON envelope.
  // The server's TranslateJson sees body starting with '/' and routes to the command dispatcher.
  sendJson({ t: 'msg', room: tab.room, body: t });
  inp.value = '';
  inp.focus();
}

/* ---------- rooms ---------- */
function roomInput() {
  const name = document.getElementById('roomName').value.trim();
  if (!name) { appendLine('* enter a room name', 'err'); return null; }
  if (/\s/.test(name)) { appendLine('* room names cannot contain spaces', 'err'); return null; }
  return name;
}

function joinRoom() {
  const name = roomInput();
  if (name) { sendJson({ t: 'join', room: name }); document.getElementById('roomName').value = ''; }
}

function createRoom() {
  const name = roomInput();
  if (!name) return;
  // create-room is a top-level command; no room context needed
  sendJson({ t: 'msg', body: '/create-room ' + name });
  sendJson({ t: 'join', room: name });
  document.getElementById('roomName').value = '';
}

document.getElementById('msg').addEventListener('input', () => {
  const tab = activeTab();
  if (!tab || tab.kind !== 'room') return;
  const now = Date.now();
  if (now - lastTypingSent < TYPING_SEND_INTERVAL) return;
  lastTypingSent = now;
  sendJson({ t: 'typing', room: tab.room });
});
document.getElementById('msg').addEventListener('keydown', e => { if (e.key === 'Enter') sendMsg(); });
document.getElementById('pass').addEventListener('keydown', e => { if (e.key === 'Enter') connect('login'); });
document.getElementById('roomName').addEventListener('keydown', e => { if (e.key === 'Enter') joinRoom(); });

resetTabs();
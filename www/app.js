let ws = null;
let currentUser = '';
let isAuthed = false;
let autoResumeAttempt = false;
let systemRefreshTimer = null;
const MAX_LINES = 2000;
const SESSION_KEY = 'tcpchat_session';

const tabsEl = document.getElementById('tabs');
const dmListEl = document.getElementById('dmList');
const logsEl = document.getElementById('logs');
const dot = document.getElementById('dot');
const statusText = document.getElementById('statusText');
const loginScreen = document.getElementById('loginScreen');
const appScreen = document.getElementById('appScreen');
const loginStatus = document.getElementById('loginStatus');
let isAdmin = false;
let setupRequired = false;

const roomConvKey = room => 'room:' + room.toLowerCase();
const dmConvKey = (a, b) => {
  const [x, y] = [a.toLowerCase(), b.toLowerCase()].sort();
  return `dm:${x}|${y}`;
};

function loadHistory(tab) {
  if (tab.historyLoading) return;
  tab.historyLoading = true;
  tab.buffered = [];
  const conv = tab.kind === 'dm'
    ? dmConvKey(currentUser, tab.peer)
    : roomConvKey(tab.room);
  sendJson({ t: 'history', conv });
}

/* ---------- session storage (token only, never password) ---------- */
function saveSession(user, token) {
  try { localStorage.setItem(SESSION_KEY, JSON.stringify({ user, token })); } catch { }
}
function loadSession() {
  try { return JSON.parse(localStorage.getItem(SESSION_KEY) || 'null'); } catch { return null; }
}
function clearSession() {
  try { localStorage.removeItem(SESSION_KEY); } catch { }
}

/* ---------- command metadata + autocomplete ---------- */
const COMMANDS = [
  { cmd: '/help', desc: 'Show available commands', noArg: true },
  { cmd: '/list-rooms', desc: 'List all rooms', noArg: true },
  { cmd: '/users', desc: 'List users in current room', noArg: true },
  { cmd: '/who', desc: 'List online users', noArg: true },
  { cmd: '/join', desc: 'Join a room (keeps others)', args: '<room>' },
  { cmd: '/leave', desc: 'Leave a room', args: '<room>' },
  { cmd: '/create-room', desc: 'Create a new room', args: '<room>' },
  { cmd: '/join-room', desc: 'Switch to a room (leaves current)', args: '<room>' },
  { cmd: '/dm', desc: 'Send a direct message', args: '<user> <msg>' },
  // admin-only
  { cmd: '/server-status', desc: 'Show server stats', admin: true, noArg: true },
  { cmd: '/kick', desc: 'Kick a user', admin: true, args: '<user>' },
  { cmd: '/ban', desc: 'Ban a user', admin: true, args: '<user> <minutes>' },
  { cmd: '/delete-room', desc: 'Delete a room', admin: true, args: '<room>' },
  { cmd: '/broadcast', desc: 'Broadcast to all', admin: true, args: '<msg>' },
  { cmd: '/synth-test', desc: 'Run synthetic load test', admin: true, args: '[clients] [rooms] [msgs]' },
  { cmd: '/system',        desc: 'Show system dashboard',     admin: true, noArg: true },
];

let suggestIndex = 0;

function visibleCommands() {
  return COMMANDS.filter(c => !c.admin || isAdmin);
}

function updateSuggest() {
  const inp = document.getElementById('msg');
  const el = document.getElementById('composerSuggest');
  const text = inp.value;
  if (!text.startsWith('/') || text.includes(' ')) { el.hidden = true; return; }
  const q = text.toLowerCase();
  const matches = visibleCommands().filter(c => c.cmd.startsWith(q));
  if (matches.length === 0) { el.hidden = true; return; }
  suggestIndex = 0;
  el.innerHTML = '';
  matches.forEach((c, i) => {
    const div = document.createElement('div');
    div.className = 'suggest-item' + (i === 0 ? ' selected' : '');
    const cmdEl = document.createElement('span'); cmdEl.className = 'suggest-cmd'; cmdEl.textContent = c.cmd;
    const descEl = document.createElement('span'); descEl.className = 'suggest-desc'; descEl.textContent = c.desc;
    div.append(cmdEl);
    if (c.args) {
      const argsEl = document.createElement('span'); argsEl.className = 'suggest-args'; argsEl.textContent = c.args;
      div.append(argsEl);
    }
    div.append(descEl);
    div.addEventListener('mousedown', e => { e.preventDefault(); applySuggest(c); });
    el.appendChild(div);
  });
  el.hidden = false;
}

function moveSuggest(delta) {
  const el = document.getElementById('composerSuggest');
  const items = el.querySelectorAll('.suggest-item');
  if (items.length === 0) return;
  suggestIndex = (suggestIndex + delta + items.length) % items.length;
  items.forEach((it, i) => it.classList.toggle('selected', i === suggestIndex));
  items[suggestIndex].scrollIntoView({ block: 'nearest' });
}

function applySuggest(c) {
  document.getElementById('composerSuggest').hidden = true;
  const inp = document.getElementById('msg');
  inp.value = c.args ? c.cmd + ' ' : c.cmd;
  inp.focus();
}

function openCommandModal() {
  const el = document.getElementById('commandList');
  el.innerHTML = '';
  const users = COMMANDS.filter(c => !c.admin);
  const admins = COMMANDS.filter(c => c.admin && isAdmin);
  addCommandGroup(el, 'User Commands', users);
  if (admins.length) addCommandGroup(el, 'Admin Commands', admins);
  document.getElementById('commandModal').hidden = false;
}

function addCommandGroup(parent, title, cmds) {
  const h = document.createElement('h3');
  h.textContent = title;
  parent.appendChild(h);
  for (const c of cmds) {
    const row = document.createElement('div');
    row.className = 'command-row';
    const cmdEl = document.createElement('span'); cmdEl.className = 'cmd'; cmdEl.textContent = c.cmd;
    const descEl = document.createElement('span'); descEl.className = 'desc'; descEl.textContent = c.desc;
    row.append(cmdEl);
    if (c.args) {
      const argsEl = document.createElement('span'); argsEl.className = 'args'; argsEl.textContent = c.args;
      row.append(argsEl);
    }
    row.append(descEl);
    row.addEventListener('click', () => { closeCommandModal(); applySuggest(c); });
    parent.appendChild(row);
  }
}

function closeCommandModal() {
  document.getElementById('commandModal').hidden = true;
}

/* ---------- login/app screen toggle ---------- */
function showLogin(message, isError) {
  loginScreen.hidden = false;
  appScreen.hidden = true;
  if (loginStatus) {
    loginStatus.textContent = message || '';
    loginStatus.className = 'login-status' + (isError ? ' error' : (message ? ' success' : ''));
  }
}
function showApp() {
  loginScreen.hidden = true;
  appScreen.hidden = false;
}

/* ---------- user chip ---------- */
function setUserChip(username) {
  const nameEl = document.getElementById('userChipName');
  const avEl = document.getElementById('userChipAvatar');
  if (nameEl) nameEl.textContent = username;
  if (avEl) {
    avEl.textContent = (username[0] || '?').toUpperCase();
    avEl.style.background = userColor(username);
  }
}
function toggleAccountMenu(e) {
  if (e) e.stopPropagation();
  const pop = document.getElementById('accountPopover');
  if (pop) pop.hidden = !pop.hidden;
}
document.addEventListener('click', e => {
  const pop = document.getElementById('accountPopover');
  const chip = document.getElementById('userChip');
  if (!pop || pop.hidden) return;
  if (pop.contains(e.target) || (chip && chip.contains(e.target))) return;
  pop.hidden = true;
});

/* ---------- auth transitions ---------- */
function onAuthSuccess(user) {
  if (user) currentUser = user;
  if (isAuthed) return;
  isAuthed = true;
  autoResumeAttempt = false;
  showApp();
  setUserChip(currentUser);
}
function onAuthError(msg) {
  isAuthed = false;
  if (autoResumeAttempt) { clearSession(); autoResumeAttempt = false; }
  showLogin(msg || 'Authentication failed', true);
}

/* ---------- color per user ---------- */
function userColor(name) {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) | 0;
  return `hsl(${((h % 360) + 360) % 360}, 55%, 55%)`;
}

/* ---------- typing ---------- */
const typingByRoom = new Map();
let lastTypingSent = 0;
const TYPING_SEND_INTERVAL = 3000;
const TYPING_DISPLAY_MS = 4000;

function setTyping(room, user) {
  const key = roomKey(room);
  if (!typingByRoom.has(key)) typingByRoom.set(key, new Map());
  const users = typingByRoom.get(key);
  const existing = users.get(user);
  if (existing) clearTimeout(existing);
  const tid = setTimeout(() => { users.delete(user); updateTypingDisplay(); }, TYPING_DISPLAY_MS);
  users.set(user, tid);
  updateTypingDisplay();
}
function clearTyping(room, user) {
  const users = typingByRoom.get(roomKey(room));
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
  if (names.length === 1) el.textContent = `${names[0]} is typing…`;
  else if (names.length === 2) el.textContent = `${names[0]} and ${names[1]} are typing…`;
  else el.textContent = `${names.length} people are typing…`;
}

/* ---------- members ---------- */
const membersByRoom = new Map();
const usersFetched = new Set();

function addMember(room, user) {
  const key = roomKey(room);
  if (!membersByRoom.has(key)) membersByRoom.set(key, new Set());
  const s = membersByRoom.get(key);
  if (s.has(user)) return;
  s.add(user);
  const active = activeTab();
  if (active && active.kind === 'room' && roomKey(active.room) === key) renderMemberList();
}
function removeMember(room, user) {
  const key = roomKey(room);
  const s = membersByRoom.get(key);
  if (!s || !s.has(user)) return;
  s.delete(user);
  const active = activeTab();
  if (active && active.kind === 'room' && roomKey(active.room) === key) renderMemberList();
}
function setRoomMembers(room, users) {
  membersByRoom.set(roomKey(room), new Set(users));
  const active = activeTab();
  if (active && active.kind === 'room' && roomKey(active.room) === roomKey(room)) renderMemberList();
}
function renderMemberList() {
  const el = document.getElementById('memberList');
  const countEl = document.getElementById('memberCount');
  if (!el) return;
  const tab = activeTab();
  if (!tab || tab.kind !== 'room') {
    el.innerHTML = '';
    if (countEl) countEl.textContent = '';
    return;
  }
  const members = membersByRoom.get(roomKey(tab.room)) || new Set();
  const sorted = [...members].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  if (countEl) countEl.textContent = sorted.length ? `— ${sorted.length}` : '';
  el.innerHTML = '';
  for (const user of sorted) {
    const div = document.createElement('div');
    div.className = 'member' + (user === currentUser ? ' self' : '');
    const av = document.createElement('div');
    av.className = 'member-avatar';
    av.style.background = userColor(user);
    av.textContent = (user[0] || '?').toUpperCase();
    const nm = document.createElement('span');
    nm.className = 'member-name';
    nm.textContent = user;
    div.append(av, nm);
    if (user !== currentUser) {
      div.classList.add('clickable');
      div.title = 'Send ' + user + ' a direct message';
      div.addEventListener('click', () => openDm(user));
    }
    el.appendChild(div);
  }
}

function parseUsersResponse(body) {
  const m = body.match(/^Users in room '([^']+)':\s*\n?([\s\S]*)$/);
  if (!m) return null;
  const users = (m[2] || '').split('\n').filter(l => l.startsWith('- ')).map(l => l.slice(2).trim()).filter(Boolean);
  return { room: m[1], users };
}
function parseSysJoinLeave(body) {
  const j = body.match(/^(.+?) has joined the room\.?\s*$/);
  if (j) return { type: 'join', user: j[1] };
  const l = body.match(/^(.+?) has left the room\.?\s*$/);
  if (l) return { type: 'leave', user: l[1] };
  return null;
}

/* ---------- helpers ---------- */
function formatTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
function setStatus(online) {
  dot.classList.toggle('online', online);
  statusText.textContent = online ? 'Connected' : 'Disconnected';
}

/* ---------- tabs ---------- */
const tabs = new Map();
let activeKey = 'system';
const roomKey = room => 'room:' + room.toLowerCase();
const activeTab = () => tabs.get(activeKey);

function makeTab(key, kind, title, room, peer) {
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
  if (kind === 'room' || kind === 'dm') {
    const x = document.createElement('span');
    x.className = 'x';
    x.textContent = '×';
    x.title = kind === 'room' ? 'Leave channel' : 'Close conversation';
    x.addEventListener('click', e => {
      e.stopPropagation();
      if (kind === 'room') sendJson({ t: 'leave', room });
      else removeDmTab(key);                       // DMs are not stored on the server: just close the tab
    });
    tabEl.append(x);
  }
  const logEl = document.createElement('div');
  logEl.className = 'tablog';
  const tab = { key, kind, room, peer, title, tabEl, badgeEl, logEl, unread: 0, seenIds: new Set(), historyLoading: false, buffered: [] };
  tabEl.addEventListener('click', () => activate(key));
  tabEl.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') activate(key); });
  (kind === 'dm' ? dmListEl : tabsEl).append(tabEl);
  logsEl.append(logEl);
  tabs.set(key, tab);
  return tab;
}

function roomTab(room) {
  const key = roomKey(room);
  let tab = tabs.get(key);
  if (!tab) {
    tab = makeTab(key, 'room', '# ' + room, room);
    loadHistory(tab);
  }
  return tab;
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
  renderMemberList();
  document.body.dataset.activeTab = key;

  if (key === 'system') {
    sendJson({ t: 'msg', body: '/system' });
    startSystemRefresh();
  } else {
    stopSystemRefresh();
  }

  const msgEl = document.getElementById('msg');
  if (msgEl && !appScreen.hidden) msgEl.focus();
}

const dmKey = user => 'dm:' + user.toLowerCase();
function dmTab(peer) {
  const key = dmKey(peer);
  let tab = tabs.get(key);
  if (!tab) {
    tab = makeTab(key, 'dm', '@ ' + peer, null, peer);
    loadHistory(tab);
  }
  return tab;
}

function removeDmTab(key) {
  const tab = tabs.get(key);
  if (!tab) return;
  const wasActive = activeKey === key;
  tab.tabEl.remove();
  tab.logEl.remove();
  tabs.delete(key);
  if (wasActive) {
    const next = [...tabs.values()].filter(t => t.kind === 'room').pop() || tabs.get('system');
    activate(next.key);
  }
}

function removeRoomTab(room) {
  const tab = tabs.get(roomKey(room));
  if (!tab) return;
  const wasActive = activeKey === tab.key;
  tab.tabEl.remove();
  tab.logEl.remove();
  tabs.delete(tab.key);
  membersByRoom.delete(roomKey(room));
  usersFetched.delete(roomKey(room));
  if (wasActive) {
    const next = [...tabs.values()].filter(t => t.kind === 'room').pop() || tabs.get('system');
    activate(next.key);
  }
}

function resetTabs() {
  for (const t of tabs.values()) { t.tabEl.remove(); t.logEl.remove(); }
  tabs.clear();
  membersByRoom.clear();
  usersFetched.clear();
  onlineUsers.clear();
  renderOnline();
  stopSystemRefresh();
  activeKey = '';
}

/* ---------- batching ---------- */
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
function flushPendingIfAny() {
  if (pendingLines.length) flushPending();
}

/* ---------- rendering ---------- */
function addToLog(div, tab = activeTab()) {
  const el = tab.logEl;
  el.appendChild(div);
  while (el.childElementCount > MAX_LINES) el.firstChild.remove();
  if (!batchRendering) {
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    if (atBottom || tab === activeTab()) el.scrollTop = el.scrollHeight;
  }
}
function appendLine(text, cls, tab = activeTab()) {
  const div = document.createElement('div');
  div.className = 'line ' + (cls || '');
  div.textContent = text;
  addToLog(div, tab);
}

/* ---------- reactions ---------- */
const reactionsByMsgId = new Map();   // long id -> Map<emoji, Set<username>>
const ALLOWED_EMOJIS = ['\u{1F44D}', '\u2764\uFE0F', '\u{1F602}', '\u{1F62E}', '\u{1F622}', '\u{1F389}'];

function getReactions(id) {
  if (!reactionsByMsgId.has(id)) reactionsByMsgId.set(id, new Map());
  return reactionsByMsgId.get(id);
}

function initReactions(id, reactionsArr) {
  if (reactionsByMsgId.has(id)) return;   // don't overwrite state built by earlier live events
  const map = new Map();
  if (Array.isArray(reactionsArr)) {
    for (const r of reactionsArr) {
      if (!map.has(r.emoji)) map.set(r.emoji, new Set());
      for (const u of (r.users || [])) map.get(r.emoji).add(u);
    }
  }
  reactionsByMsgId.set(id, map);
}

function toggleReactionLocal(id, username, emoji, added) {
  const map = getReactions(id);
  if (added) {
    if (!map.has(emoji)) map.set(emoji, new Set());
    map.get(emoji).add(username);
  } else {
    if (map.has(emoji)) {
      map.get(emoji).delete(username);
      if (map.get(emoji).size === 0) map.delete(emoji);
    }
  }
}

function renderReactionsDom(container, id) {
  container.innerHTML = '';
  const map = getReactions(id);
  for (const [emoji, users] of map) {
    const chip = document.createElement('button');
    chip.className = 'reaction-chip';
    if (users.has(currentUser)) chip.classList.add('mine');
    chip.textContent = `${emoji} ${users.size}`;
    chip.title = [...users].join(', ');
    chip.addEventListener('click', () => sendJson({ t: 'react', id, emoji }));
    container.appendChild(chip);
  }
}

function createReactionPicker(id) {
  const picker = document.createElement('div');
  picker.className = 'reaction-picker';
  for (const emoji of ALLOWED_EMOJIS) {
    const btn = document.createElement('button');
    btn.textContent = emoji;
    btn.addEventListener('click', e => {
      e.stopPropagation();
      sendJson({ t: 'react', id, emoji });
    });
    picker.appendChild(btn);
  }
  return picker;
}

// Core DOM build — no guards, assumes caller knows what to draw.
function drawMessage(tab, who, body, ts, id, reactionsArr) {
  if (who === 'Server') {
    const div = document.createElement('div');
    div.className = 'line msg sys';
    div.textContent = formatTime(ts) ? `[${formatTime(ts)}] ${body}` : body;
    addToLog(div, tab);
    return;
  }
  const timeStr = formatTime(ts);
  const last = tab.logEl.lastElementChild;
  let grouped = false;
  if (last && last.dataset.user === who && last.dataset.ts) {
    const lt = new Date(last.dataset.ts).getTime();
    const tt = ts ? new Date(ts).getTime() : Date.now();
    if (!isNaN(lt) && !isNaN(tt) && (tt - lt) < 5 * 60 * 1000) grouped = true;
  }
  const div = document.createElement('div');
  div.className = 'line msg' + (grouped ? ' grouped' : '') + (who === currentUser ? ' self' : '');
  div.dataset.user = who;
  div.dataset.ts = ts || new Date().toISOString();
  if (id != null) div.dataset.id = id;

  const av = document.createElement('div');
  av.className = 'msg-avatar';
  av.style.background = userColor(who);
  av.textContent = (who[0] || '?').toUpperCase();

  const bodyEl = document.createElement('div');
  bodyEl.className = 'msg-body';
  const meta = document.createElement('div');
  meta.className = 'msg-meta';
  const uEl = document.createElement('span');
  uEl.className = 'msg-user';
  uEl.textContent = who;
  meta.appendChild(uEl);
  if (timeStr) {
    const tEl = document.createElement('span');
    tEl.className = 'msg-time';
    tEl.textContent = timeStr;
    meta.appendChild(tEl);
  }

  const textEl = document.createElement('div');
  textEl.className = 'msg-text';
  textEl.textContent = body;

  const reactionsEl = document.createElement('div');
  reactionsEl.className = 'msg-reactions';
  if (id != null) {
    initReactions(id, reactionsArr);
    renderReactionsDom(reactionsEl, id);
  }

  bodyEl.append(meta, textEl, reactionsEl);
  if (id != null) bodyEl.append(createReactionPicker(id));

  div.append(av, bodyEl);

  if (tab !== activeTab()) {
    tab.unread++;
    tab.badgeEl.textContent = tab.unread > 99 ? '99+' : tab.unread;
    tab.badgeEl.hidden = false;
  }
  addToLog(div, tab);
}

// Public entry — guards + buffering + dedup, then delegates to drawMessage.
function renderChat(room, who, body, ts, dmTabOverride, id) {
  if (!room && !dmTabOverride) {
    const prefix = formatTime(ts) ? `[${formatTime(ts)}] ` : '';
    appendLine(prefix + (who === 'Server' ? body : `${who}: ${body}`), 'sys', activeTab());
    return;
  }
  const tab = dmTabOverride || roomTab(room);

  if (who !== 'Server') {
    // During history load, buffer live messages — they render after history arrives
    if (tab.historyLoading) {
      tab.buffered.push({ who, body, ts, id });
      return;
    }
    // Dedup by ID — a message that was in history + re-sent live shouldn't render twice
    if (id != null) {
      if (tab.seenIds.has(id)) return;
      tab.seenIds.add(id);
    }
    if (!dmTabOverride) { clearTyping(room, who); addMember(room, who); }
  }
  drawMessage(tab, who, body, ts, id);
}

/* ---------- direct messages + who is online ---------- */
const onlineUsers = new Map();      // lowercase -> display name

function renderOnline() {
  const el = document.getElementById('onlineList');
  const countEl = document.getElementById('onlineCount');
  if (!el) return;
  const others = [...onlineUsers.values()]
    .filter(u => u.toLowerCase() !== currentUser.toLowerCase())
    .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  if (countEl) countEl.textContent = others.length ? `— ${others.length}` : '';
  el.innerHTML = '';
  for (const user of others) {
    const div = document.createElement('div');
    div.className = 'member clickable';
    div.title = 'Send ' + user + ' a direct message';
    const av = document.createElement('div');
    av.className = 'member-avatar';
    av.style.background = userColor(user);
    av.textContent = (user[0] || '?').toUpperCase();
    const nm = document.createElement('span');
    nm.className = 'member-name';
    nm.textContent = user;
    div.append(av, nm);
    div.addEventListener('click', () => openDm(user));
    el.appendChild(div);
  }
}

function setOnline(users) {
  onlineUsers.clear();
  for (const u of users || []) onlineUsers.set(u.toLowerCase(), u);
  renderOnline();
}

function onPresence(m) {
  if (m.online) onlineUsers.set(m.user.toLowerCase(), m.user); else onlineUsers.delete(m.user.toLowerCase());
  renderOnline();
  const tab = tabs.get(dmKey(m.user));
  if (tab) appendLine(m.user + (m.online ? ' came online' : ' went offline'), 'sys', tab);
}

function openDm(user) { activate(dmTab(user).key); }

function renderDm(m) {
  const mine = m.from.toLowerCase() === currentUser.toLowerCase();
  renderChat(null, m.from, m.body, m.ts, dmTab(mine ? m.to : m.from), m.id);
}

/* ---------- system dashboard ---------- */
function formatUptime(seconds) {
  if (!seconds || seconds < 0) return '-';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function startSystemRefresh() {
  stopSystemRefresh();
  systemRefreshTimer = setInterval(() => {
    if (activeKey === 'system') {
      sendJson({ t: 'msg', body: '/system' });
    }
  }, 30000);
}

function stopSystemRefresh() {
  if (systemRefreshTimer) {
    clearInterval(systemRefreshTimer);
    systemRefreshTimer = null;
  }
}

function renderSystemInfo(m) {
  const tab = tabs.get('system');
  if (!tab) return;

  const escHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const sv = m.server || {};
  const cn = m.connections || {};
  const st = m.storage || {};
  const clients = cn.clients || [];
  const rooms = m.rooms || [];
  const topConvs = m.topConversations || [];
  const topEmojis = m.topReactions || [];

  const html = `
    <div class="sys-top">
      <div class="sys-title">⚙ System Dashboard</div>
      <div class="sys-actions">
        <span class="sys-ts">${new Date(m.ts).toLocaleTimeString()}</span>
        <button class="sys-refresh" data-action="refresh-system">Refresh</button>
      </div>
    </div>

    <div class="sys-grid">
      <div class="sys-card">
        <div class="sys-card-title">Server</div>
        <div class="sys-row"><span>Uptime</span><b>${formatUptime(sv.uptimeSeconds)}</b></div>
        <div class="sys-row"><span>Memory</span><b>${sv.memoryMB} MB</b></div>
        <div class="sys-row"><span>Port</span><b>${escHtml(sv.port)}</b></div>
        <div class="sys-row"><span>Synth test</span><b class="${sv.synthTestRunning ? 'sys-bad' : 'sys-ok'}">${sv.synthTestRunning ? 'RUNNING' : 'idle'}</b></div>
      </div>

      <div class="sys-card">
        <div class="sys-card-title">Connections</div>
        <div class="sys-row"><span>Active clients</span><b>${cn.activeClients}</b></div>
        <div class="sys-row"><span>Distinct users</span><b>${cn.distinctUsers}</b></div>
        <div class="sys-row"><span>Sessions</span><b>${st.sessions}</b></div>
      </div>

      <div class="sys-card">
        <div class="sys-card-title">Storage</div>
        <div class="sys-row"><span>Messages</span><b>${st.messages}</b></div>
        <div class="sys-row"><span>Reactions</span><b>${st.reactions}</b></div>
        <div class="sys-row"><span>Rooms</span><b>${rooms.length}</b></div>
      </div>
    </div>

    <div class="sys-section">
      <div class="sys-section-title">Connected clients (${clients.length})</div>
      <table class="sys-table">
        <thead><tr><th>User</th><th>IP</th><th>Room</th><th>Rooms</th></tr></thead>
        <tbody>
          ${clients.map(c => `<tr>
            <td class="sys-user">${escHtml(c.username)}</td>
            <td class="sys-mono">${escHtml(c.ip)}</td>
            <td>${escHtml(c.currentRoom)}</td>
            <td>${c.roomCount}</td>
          </tr>`).join('') || '<tr><td colspan="4" class="sys-empty">no clients</td></tr>'}
        </tbody>
      </table>
    </div>

    <div class="sys-section">
      <div class="sys-section-title">Rooms (${rooms.length})</div>
      <table class="sys-table">
        <thead><tr><th>Room</th><th>Members</th></tr></thead>
        <tbody>
          ${rooms.map(r => `<tr>
            <td class="sys-user">${escHtml(r.name)}</td>
            <td>${r.clients}</td>
          </tr>`).join('') || '<tr><td colspan="2" class="sys-empty">no rooms</td></tr>'}
        </tbody>
      </table>
    </div>

    <div class="sys-section">
      <div class="sys-section-title">Top conversations</div>
      <table class="sys-table">
        <thead><tr><th>Conversation</th><th>Messages</th></tr></thead>
        <tbody>
          ${topConvs.map(c => `<tr>
            <td class="sys-mono">${escHtml(c.conv)}</td>
            <td>${c.count}</td>
          </tr>`).join('') || '<tr><td colspan="2" class="sys-empty">no messages yet</td></tr>'}
        </tbody>
      </table>
    </div>

    <div class="sys-section">
      <div class="sys-section-title">Top reactions</div>
      <table class="sys-table">
        <thead><tr><th>Emoji</th><th>Count</th></tr></thead>
        <tbody>
          ${topEmojis.map(e => `<tr>
            <td class="sys-emoji">${escHtml(e.emoji)}</td>
            <td>${e.count}</td>
          </tr>`).join('') || '<tr><td colspan="2" class="sys-empty">no reactions yet</td></tr>'}
        </tbody>
      </table>
    </div>
  `;

  tab.logEl.innerHTML = html;
  bindActions(tab.logEl);
  tab.logEl.classList.add('sys-dashboard-wrap');
}

function onReaction(m) {
  toggleReactionLocal(m.id, m.from, m.emoji, m.added);
  const msgEl = document.querySelector(`.line.msg[data-id="${m.id}"]`);
  if (msgEl) {
    const reactionsEl = msgEl.querySelector('.msg-reactions');
    if (reactionsEl) renderReactionsDom(reactionsEl, m.id);
  }
}

function renderJson(m) {
  const body = m.body || '';
  switch (m.t) {
    case 'joined': {
      if (!isAuthed) onAuthSuccess(m.user);
      const isFirst = !tabs.has(roomKey(m.room));
      const tab = roomTab(m.room);
      activate(tab.key);
      if (isFirst && isAdmin && !tabs.has('system')) {
        makeTab('system', 'system', '⚙ System', null);
      }
      const key = roomKey(m.room);
      if (!usersFetched.has(key)) {
        usersFetched.add(key);
        sendJson({ t: 'msg', body: '/users' });
      }
      return;
    }
    case 'left': return removeRoomTab(m.room);
    case 'reaction': return onReaction(m);
    case 'msg': return renderChat(m.room, m.from, m.body, m.ts, undefined, m.id);
    case 'sys': {
      const parsedUsers = parseUsersResponse(body);
      if (parsedUsers) { setRoomMembers(parsedUsers.room, parsedUsers.users); return; }
      if (m.room) {
        const jl = parseSysJoinLeave(body);
        if (jl?.type === 'join') addMember(m.room, jl.user);
        else if (jl?.type === 'leave') removeMember(m.room, jl.user);
        return renderChat(m.room, 'Server', body, m.ts);
      }
      const prefix = m.ts ? `[${formatTime(m.ts)}] ` : '';
      return appendLine(prefix + body, 'sys', activeTab());
    }

    case 'password_ok': {
      const st = document.getElementById('pwStatus');
      st.textContent = 'Password changed. Other sessions have been logged out.';
      st.className = 'login-status success';
      setTimeout(closePasswordModal, 1500);
      return;
    }
    case 'password_err': {
      const st = document.getElementById('pwStatus');
      st.textContent = m.body || 'Password change failed.';
      st.className = 'login-status error';
      return;
    }
    case 'dm': return renderDm(m);
    case 'online': return setOnline(m.users);
    case 'presence': return onPresence(m);
    case 'typing': return setTyping(m.room, m.from);
    case 'sysinfo': return renderSystemInfo(m);
    case 'ok': {
      const what = m.body || '';
      if (what === 'login' || what === 'register' || what === 'resume') isAdmin = !!m.admin;
      if (what === 'login' || what === 'register') {
        setSetupMode(false);
        if (m.token && m.user) saveSession(m.user, m.token);
        onAuthSuccess(m.user);
        return;
      }
      if (what === 'resume') {
        restoreTabs();
        onAuthSuccess(m.user);
        return;
      }
      if (what === 'logout') {
        return;
      }
      return;
    }
    case 'slow': return slowDown(m.retry);
    case 'err': {
      if (body === 'invalid_token' || body === 'banned') {
        stopReconnect();
        clearSession();
        if (ws) { ws.onclose = null; ws.close(); ws = null; }
        autoResumeAttempt = false;
        setStatus(false);
        showLogin('Session expired. Please sign in.', true);
        return;
      }
      if (!isAuthed) { onAuthError(body); return; }
      const tab = (m.room && tabs.get(roomKey(m.room))) || (m.to && tabs.get(dmKey(m.to)));
      return appendLine('* ' + (body || 'error'), 'err', tab || activeTab());
    }
    case 'history': {
      let tab;
      if (m.conv.startsWith('room:')) {
        tab = tabs.get(roomKey(m.conv.slice(5)));
      } else if (m.conv.startsWith('dm:')) {
        const peers = m.conv.slice(3).split('|');
        const peer = peers.find(u => u.toLowerCase() !== currentUser.toLowerCase()) || '';
        tab = tabs.get(dmKey(peer));
      }
      if (!tab) return;
      tab.historyLoading = false;

      for (const msg of m.messages || []) {
        if (msg.id != null) {
          if (tab.seenIds.has(msg.id)) continue;
          tab.seenIds.add(msg.id);
        }
        drawMessage(tab, msg.sender, msg.body, msg.ts, msg.id, msg.reactions);
      }
      for (const b of tab.buffered) {
        if (b.id != null) {
          if (tab.seenIds.has(b.id)) continue;
          tab.seenIds.add(b.id);
        }
        drawMessage(tab, b.who, b.body, b.ts, b.id);
      }
      tab.buffered = [];
      return;
    }
    default: console.warn('unknown event type:', m.t, m); return;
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
  // Safety net: non-JSON line from server — visible sys + console warning
  console.warn('non-JSON line from server:', raw.slice(0, 100));
  appendLine(raw, 'sys', activeTab());
}

/* ---------- connection ---------- */
/* ---------- auto-reconnect ---------- */
let reconnectTimer = null;
let reconnectTries = 0;
let restore = null; // what was open when the connection dropped

function stopReconnect() {
  clearTimeout(reconnectTimer);
  reconnectTimer = null;
  reconnectTries = 0;
  restore = null;
}

function reconnectNow() {
  clearTimeout(reconnectTimer);
  reconnectTimer = null;
  const saved = loadSession();
  if (!saved || !saved.token) { stopReconnect(); return showLogin('Please sign in.', true); }
  currentUser = saved.user || currentUser;
  connect('resume', { token: saved.token, silent: true });
}

function scheduleReconnect() {
  if (!restore && tabs.size) {
    const all = [...tabs.values()];
    restore = {
      rooms: all.filter(t => t.kind === 'room').map(t => t.room),
      dms: all.filter(t => t.kind === 'dm').map(t => t.peer),
      active: activeKey,
    };
  }
  statusText.textContent = 'Reconnecting…';
  if (appScreen.hidden) showLogin('Server unreachable, retrying…', true);
  const delay = Math.min(30000, 1000 * 2 ** reconnectTries++) + Math.random() * 1000;
  clearTimeout(reconnectTimer);
  reconnectTimer = setTimeout(reconnectNow, delay);
}

function restoreTabs() {
  const r = restore;
  reconnectTries = 0;
  if (!r) return;
  restore = null;
  resetTabs(); // drop stale logs, history reloads from the server
  setTimeout(() => {
    r.rooms.filter(room => !tabs.has(roomKey(room))).forEach(room => sendJson({ t: 'join', room }));
    r.dms.forEach(dmTab);
    setTimeout(() => { if (tabs.has(r.active)) activate(r.active); }, 800);
  }, 300);
}

// Coming back to the tab or regaining network: retry right away
window.addEventListener('online', () => { if (reconnectTimer) reconnectNow(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && reconnectTimer) reconnectNow(); });

function connect(mode, opts = {}) {
  if (!opts.silent) stopReconnect();
  isAuthed = false;
  if (ws) {
    ws.onclose = null; ws.onmessage = null; ws.onerror = null;
    ws.close(); ws = null;
  }
  if (!opts.silent) resetTabs();
  rxBuf = '';

  const { user, pass, token } = opts;
  const actualUser = (user || (mode !== 'resume' ? document.getElementById('user').value.trim() : '')).trim();
  const actualPass = (pass || (mode !== 'resume' ? document.getElementById('pass').value.trim() : '')).trim();

  if (mode !== 'resume') {
    if (!actualUser || !actualPass) return showLogin('Username and password required', true);
    if (actualUser.includes(':') || actualPass.includes(':')) return showLogin("':' is not allowed", true);
  }

  currentUser = actualUser || '';
  autoResumeAttempt = mode === 'resume';
  if (!opts.silent) showLogin(mode === 'resume' ? 'Restoring session…' : 'Connecting…', false);

  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  const thisWs = new WebSocket(proto + location.host + '/ws');
  ws = thisWs;

  thisWs.onopen = () => {
    if (ws !== thisWs) return;
    setStatus(true);
    if (mode === 'resume') {
      thisWs.send(JSON.stringify({ t: 'resume', token }));
    } else {
      const code = document.getElementById('setupToken').value.trim();
      thisWs.send(JSON.stringify({ t: mode, user: actualUser, pass: actualPass, token: code }));
    }
  };
  thisWs.onmessage = e => { if (ws === thisWs) appendMessage(e.data); };
  thisWs.onclose = () => {
    if (ws !== thisWs) return;
    flushPendingIfAny();
    setStatus(false);
    const wasAuthed = isAuthed;
    isAuthed = false;
    ws = null;
    stopSystemRefresh();
    // A dropped connection never logs you out; only the server rejecting the token does
    const resumable = wasAuthed || autoResumeAttempt || restore;
    autoResumeAttempt = false;
    if (resumable && loadSession()) scheduleReconnect();
    else showLogin('Connection lost', true);
  };
  thisWs.onerror = () => { };
}

function openPasswordModal() {
  const pop = document.getElementById('accountPopover');
  if (pop) pop.hidden = true;
  document.getElementById('pwOld').value = '';
  document.getElementById('pwNew').value = '';
  document.getElementById('pwConfirm').value = '';
  const st = document.getElementById('pwStatus');
  st.textContent = '';
  st.className = 'login-status';
  checkNewPassword();
  document.getElementById('passwordModal').hidden = false;
  document.getElementById('pwOld').focus();
}

function closePasswordModal() {
  document.getElementById('passwordModal').hidden = true;
}

function submitPasswordChange() {
  const oldPw = document.getElementById('pwOld').value;
  const newPw = document.getElementById('pwNew').value;
  const confirm = document.getElementById('pwConfirm').value;
  const st = document.getElementById('pwStatus');

  st.className = 'login-status error';

  if (!oldPw || !newPw || !confirm) { st.textContent = 'All fields required.'; return; }
  if (newPw !== confirm) { st.textContent = 'New passwords do not match.'; return; }
  if (newPw.length < 8) { st.textContent = 'New password too short (min 8 chars).'; return; }
  if (newPw === oldPw) { st.textContent = 'New password must differ from current.'; return; }

  st.textContent = 'Sending…';
  st.className = 'login-status';
  sendJson({ t: 'password', old: oldPw, new: newPw });
}

function logout() {
  stopReconnect();
  clearSession();
  stopSystemRefresh();
  const pop = document.getElementById('accountPopover');
  if (pop) pop.hidden = true;
  if (ws && ws.readyState === WebSocket.OPEN) {
    try { ws.send(JSON.stringify({ t: 'logout' })); } catch { }
  }
  setTimeout(() => {
    if (ws) { ws.onclose = null; ws.close(); ws = null; }
    setStatus(false);
  }, 150);
  isAuthed = false;
  currentUser = '';
  showLogin('Signed out', false);
}

function sendJson(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return appendLine('* not connected', 'err');
  ws.send(JSON.stringify(obj));
}
function sendCommand(body) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return appendLine('* not connected', 'err');
  const tab = activeTab();
  // commands work from any tab; without a room the server uses your active channel
  sendJson({ t: 'msg', room: tab && tab.kind === 'room' ? tab.room : undefined, body });
}
/* ---------- slow down ---------- */
let slowUntil = 0;
let slowTimer = null;
let lastSent = { text: '', at: 0 };

function tickSlow() {
  const left = Math.ceil((slowUntil - Date.now()) / 1000);
  const notice = document.getElementById('slowNotice');
  notice.hidden = left <= 0;
  document.getElementById('sendBtn').disabled = left > 0;
  if (left > 0) notice.textContent = `🧊 Chill out! You're sending too fast. Wait ${left}s`;
  else { clearInterval(slowTimer); slowTimer = null; }
}

function slowDown(seconds) {
  slowUntil = Math.max(slowUntil, Date.now() + seconds * 1000);
  const inp = document.getElementById('msg');
  // give back the message the server just refused
  if (!inp.value && Date.now() - lastSent.at < 2000) inp.value = lastSent.text;
  if (!slowTimer) slowTimer = setInterval(tickSlow, 250);
  tickSlow();
}

function sendMsg() {
  if (Date.now() < slowUntil) return; // keep the draft
  const inp = document.getElementById('msg');
  const t = inp.value.trim();
  if (!t) return;
  const tab = activeTab();
  if (t.startsWith('/')) {
    sendJson({ t: 'msg', room: tab && tab.kind === 'room' ? tab.room : undefined, body: t });
  } else if (tab && tab.kind === 'dm') {
    sendJson({ t: 'dm', to: tab.peer, body: t });
  } else if (tab && tab.kind === 'room') {
    sendJson({ t: 'msg', room: tab.room, body: t });
  } else {
    return appendLine('* open a channel or a conversation first', 'err');
  }
  lastSent = { text: t, at: Date.now() };
  inp.value = '';
  inp.focus();
}

/* ---------- channels ---------- */
function roomInput() {
  const name = document.getElementById('roomName').value.trim();
  if (!name) { appendLine('* enter a channel name', 'err'); return null; }
  if (/\s/.test(name)) { appendLine('* channel names cannot contain spaces', 'err'); return null; }
  return name;
}
function joinRoom() {
  const name = roomInput();
  if (name) { sendJson({ t: 'join', room: name }); document.getElementById('roomName').value = ''; }
}
function createRoom() {
  const name = roomInput();
  if (!name) return;
  sendJson({ t: 'msg', body: '/create-room ' + name });
  sendJson({ t: 'join', room: name });
  document.getElementById('roomName').value = '';
}

/* ---------- events ---------- */
document.getElementById('msg').addEventListener('input', () => {
  updateSuggest();
  const tab = activeTab();
  if (!tab || tab.kind !== 'room') return;
  const now = Date.now();
  if (now - lastTypingSent < TYPING_SEND_INTERVAL) return;
  lastTypingSent = now;
  sendJson({ t: 'typing', room: tab.room });
});
document.getElementById('msg').addEventListener('keydown', e => {
  const suggestEl = document.getElementById('composerSuggest');
  if (!suggestEl.hidden) {
    if (e.key === 'ArrowDown') { e.preventDefault(); moveSuggest(1); return; }
    if (e.key === 'ArrowUp') { e.preventDefault(); moveSuggest(-1); return; }
    if (e.key === 'Tab' || e.key === 'Enter') {
      e.preventDefault();
      const sel = suggestEl.querySelector('.suggest-item.selected .suggest-cmd');
      if (sel) {
        const c = COMMANDS.find(x => x.cmd === sel.textContent);
        if (c) applySuggest(c);
      }
      return;
    }
    if (e.key === 'Escape') { suggestEl.hidden = true; return; }
  }
  if (e.key === 'Enter') sendMsg();
});

document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  if (!document.getElementById('commandModal').hidden) { closeCommandModal(); return; }
  if (!document.getElementById('passwordModal').hidden) { closePasswordModal(); return; }
});
document.getElementById('pass').addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    if (registerMode) return onRegisterClick();
    connect(setupRequired ? 'setup' : 'login', { user: document.getElementById('user').value, pass: document.getElementById('pass').value });
  }
});
document.getElementById('roomName').addEventListener('keydown', e => { if (e.key === 'Enter') joinRoom(); });
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !document.getElementById('passwordModal').hidden) closePasswordModal();
});

/* ---------- first-run setup, register mode, live checks ---------- */
// Mirrors TCPServer.Validation.cs; the server stays the authority
const usernameRules = [
  ['3-32 characters', v => v.length >= 3 && v.length <= 32],
  ["Only letters (no accents), digits, _ . -", v => /^[A-Za-z0-9_.-]+$/.test(v)],
];
const passwordRules = [
  ['8-128 characters', v => v.length >= 8 && v.length <= 128],
  ["No ':'", v => v.length > 0 && !v.includes(':')],
  ['No space at start or end', v => v.length > 0 && v === v.trim()],
];
let registerMode = false;

function showRules(id, rules, value) {
  const list = document.getElementById(id);
  list.replaceChildren(...rules.map(([label, test]) => {
    const li = document.createElement('li');
    li.textContent = label;
    li.className = test(value) ? 'ok' : (value ? 'bad' : '');
    return li;
  }));
  return rules.every(([, test]) => test(value));
}

function checkNewAccount() {
  const creating = registerMode || setupRequired;
  document.getElementById('userRules').hidden = !creating;
  document.getElementById('passRules').hidden = !creating;
  const userOk = showRules('userRules', usernameRules, document.getElementById('user').value.trim());
  const passOk = showRules('passRules', passwordRules, document.getElementById('pass').value);
  const valid = userOk && passOk;
  document.getElementById('registerBtn').disabled = registerMode && !valid;
  document.getElementById('setupBtn').disabled = !valid;
  return valid;
}

function updateLoginMode() {
  document.getElementById('setupField').hidden = !setupRequired;
  document.getElementById('setupBtn').hidden = !setupRequired;
  document.getElementById('loginBtn').hidden = setupRequired || registerMode;
  document.getElementById('registerBtn').hidden = setupRequired;
  document.getElementById('registerBtn').textContent = registerMode ? 'Create account' : 'Register';
  document.getElementById('registerBtn').classList.toggle('primary', registerMode);
  document.getElementById('backBtn').hidden = setupRequired || !registerMode;
  checkNewAccount();
}

function setSetupMode(on) { setupRequired = on; registerMode = false; updateLoginMode(); }
function setRegisterMode(on) { registerMode = on; updateLoginMode(); }
function onRegisterClick() {
  if (!registerMode) return setRegisterMode(true);
  if (checkNewAccount()) connect('register');
}

function checkNewPassword() {
  const pw = document.getElementById('pwNew').value;
  showRules('pwNewRules', passwordRules, pw);
  showRules('pwConfirmRules', [['Passwords match', v => v.length > 0 && v === pw]],
    document.getElementById('pwConfirm').value);
}

['user', 'pass'].forEach(id => document.getElementById(id).addEventListener('input', checkNewAccount));
['pwNew', 'pwConfirm'].forEach(id => document.getElementById(id).addEventListener('input', checkNewPassword));

fetch('/setup-status', { cache: 'no-store' })
  .then(r => r.json())
  .then(s => setSetupMode(!!s.required))
  .catch(() => {});

/* ---------- buttons (no inline handlers, so CSP can forbid them) ---------- */
const actions = {
  'login': () => connect('login'),
  'register': () => onRegisterClick(),
  'back': () => setRegisterMode(false),
  'setup': () => connect('setup'),
  'join-room': () => joinRoom(),
  'create-room': () => createRoom(),
  'list-rooms': () => sendCommand('/list-rooms'),
  'users': () => sendCommand('/users'),
  'help': () => sendCommand('/help'),
  'commands': () => openCommandModal(),
  'account-menu': e => toggleAccountMenu(e),
  'password': () => openPasswordModal(),
  'logout': () => logout(),
  'send': () => sendMsg(),
  'close-password': () => closePasswordModal(),
  'submit-password': () => submitPasswordChange(),
  'close-commands': () => closeCommandModal(),
  'refresh-system': () => sendJson({ t: 'msg', body: '/system' }),
};
function bindActions(root) {
  root.querySelectorAll('[data-action]').forEach(el => el.addEventListener('click', actions[el.dataset.action]));
}
bindActions(document);

/* ---------- init ---------- */
resetTabs();

(function init() {
  const saved = loadSession();
  if (saved && saved.token) {
    if (saved.user) {
      document.getElementById('user').value = saved.user;
      currentUser = saved.user;
    }
    connect('resume', { token: saved.token });
  } else {
    showLogin('', false);
  }
})();
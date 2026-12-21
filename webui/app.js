const LEVELS = [
  ['standard', '标准 128k'],
  ['higher', '较高 192k'],
  ['exhigh', '极高 320k'],
  ['lossless', '无损 FLAC'],
  ['hires', 'Hi-Res'],
  ['jyeffect', '高清环绕声'],
  ['sky', '沉浸环绕声'],
  ['dolby', '杜比全景声'],
  ['jymaster', '超清母带']
];
const LEVEL_NAME = Object.fromEntries(LEVELS);
const APP_MODE = document.body.dataset.mode || 'download';
let status = {};
let selected = new Map();
let songOrigin = new Map();
let selSeq = 0;
let cartOrigin = null;
let groupMode = 'default';
const GROUP_MODES = ['default', 'artist', 'album', 'single'];
const GROUP_MODE_LABEL = { default: '默认', artist: '歌手', album: '专辑', single: '单曲' };
let userNavigated = false;
let listKind = 'song';
let loginTimer = null;
let jobTimer = null;
let connTimer = 0;
let connLost = false;

const CONN_PING_MS = 15000;

function markConn(lost) {
  if (connLost === lost) return;
  connLost = lost;
  document.getElementById('connOverlay').style.display = lost ? 'flex' : 'none';
  if (!lost) setBusy(document.getElementById('connRetryBtn'), false);
}

async function retryConn() {
  const btn = document.getElementById('connRetryBtn');
  setBusy(btn, true);
  await pingServer();
  setBusy(btn, false);
}

async function fetchWithAuth(url, options) {
  const headers = new Headers((options && options.headers) || {});
  const auth = localStorage.getItem('fne-auth');
  if (auth) headers.set('X-FNE-Auth', auth);
  let resp;
  try {
    resp = await fetch(url, { ...options, headers });
  } catch (e) {
    markConn(true);
    throw e;
  }
  markConn(false);
  const updated = resp.headers.get('X-FNE-Auth');
  if (updated) localStorage.setItem('fne-auth', updated);
  return resp;
}

async function pingServer() {
  try {
    const headers = new Headers();
    const auth = localStorage.getItem('fne-auth');
    if (auth) headers.set('X-FNE-Auth', auth);
    await fetch('/api/status', { headers });
    markConn(false);
  } catch (e) {
    markConn(true);
  }
}

function startConnPing() {
  if (connTimer) clearInterval(connTimer);
  connTimer = setInterval(pingServer, CONN_PING_MS);
}

async function fetchJSON(url, options) {
  const resp = await fetchWithAuth(url, options);
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
  return data;
}

function groupKeyOf(s) {
  if (groupMode === 'single') return { kind: 'single', name: '' };
  if (groupMode === 'artist') {
    if (s.artistRefs && s.artistRefs.length) return { kind: 'artist', name: s.artistRefs[0].name };
    return { kind: 'artist', name: s.artists || '' };
  }
  if (groupMode === 'album') return { kind: 'album', name: s.album || '' };
  const origin = songOrigin.get(s.id) || { kind: 'root', name: '' };
  return { kind: origin.kind, name: origin.name };
}

function groupSelected() {
  const groups = new Map();
  selected.forEach((s) => {
    const g = groupKeyOf(s);
    const key = g.kind + '\u0000' + g.name;
    if (!groups.has(key)) groups.set(key, { kind: g.kind, name: g.name, rows: [] });
    const origin = songOrigin.get(s.id) || { pos: 0 };
    groups.get(key).rows.push({ s, pos: origin.pos });
  });
  groups.forEach((g) => g.rows.sort((a, b) => a.pos - b.pos));
  return Array.from(groups.values());
}

function cycleGroupMode() {
  const idx = GROUP_MODES.indexOf(groupMode);
  groupMode = GROUP_MODES[(idx + 1) % GROUP_MODES.length];
  document.getElementById('groupModeBtn').textContent = GROUP_MODE_LABEL[groupMode];
  renderCart();
}

function groupTitle(g) {
  if (g.kind === 'artist') return g.name + ' · 歌手';
  if (g.kind === 'album') return g.name + ' · 专辑';
  if (g.kind === 'playlist') return g.name + ' · 歌单';
  return '单曲';
}

function sanitizePathName(name) {
  return String(name).replace(/[\\/:*?"<>|]/g, '_').trim();
}

function esc(text) {
  const d = document.createElement('div');
  d.textContent = text == null ? '' : text;
  return d.innerHTML;
}

function fmtDur(ms) {
  const s = Math.round((ms || 0) / 1000);
  return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}

function syncBackLabel() {
  const btn = document.getElementById('backBtn');
  const toHome = crumbTrail.length <= 1;
  btn.textContent = toHome ? '‹ 主页' : '‹ 返回';
  btn.classList.toggle('accent', toHome);
}

function bindRowTip() {
  const tip = document.getElementById('rowTip');
  const margin = 10;
  const offset = 14;
  document.addEventListener('mousemove', (e) => {
    const row = e.target.closest ? e.target.closest('.row[data-tip]') : null;
    if (!row) {
      tip.style.display = 'none';
      return;
    }
    tip.textContent = row.getAttribute('data-tip');
    tip.style.display = '';
    const rect = tip.getBoundingClientRect();
    let x = e.clientX + offset;
    let y = e.clientY + offset;
    if (x + rect.width > window.innerWidth - margin) x = e.clientX - rect.width - offset;
    if (y + rect.height > window.innerHeight - margin) y = e.clientY - rect.height - offset;
    tip.style.left = Math.max(margin, x) + 'px';
    tip.style.top = Math.max(margin, y) + 'px';
  });
}
bindRowTip();

function syncHomeBar() {
  const onHome = document.getElementById('viewHome').classList.contains('active');
  const n = selected.size;
  document.getElementById('homeToolbar').style.display = onHome && n ? '' : 'none';
  document.getElementById('viewHome').classList.toggle('has-bar', onHome && n);
  document.getElementById('homeSelInfo').textContent = n ? '已选 ' + n + ' 首 ›' : '';
}

function syncTopbar() {
  const node = document.querySelector('.view.active');
  const current = node ? node.id : 'viewHome';
  const onHome = current === 'viewHome';
  const onResults = current === 'viewSearch';
  document.getElementById('topbar').style.display = onHome || onResults ? '' : 'none';
  document.getElementById('brandCell').style.display = onHome ? '' : 'none';
  document.getElementById('backBtn').style.display = onResults ? '' : 'none';
  document.getElementById('topSearchForm').style.display = onResults ? '' : 'none';
  document.getElementById('topSpacer').style.display = onResults ? 'none' : '';
  syncBackLabel();
  syncHomeBar();
  if (onHome) {
    document.getElementById('keyword').focus();
  }
}

function showView(id) {
  userNavigated = true;
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  document.getElementById('hintbar').style.display = id === 'viewLogin' ? 'flex' : 'none';
  window.scrollTo(0, 0);
  hideSuggest();
  const onHome = id === 'viewHome';
  const onResults = id === 'viewSearch';
  if (onHome || onResults) {
    syncKeyword(lastKeyword);
  }
  if (onHome) {
    document.getElementById('keyword').focus();
  }
  syncTopbar();
  scheduleSbUpdate();
}

async function refreshStatus() {
  try {
    status = await fetchJSON('/api/status');
    const cell = document.getElementById('authCell');
    document.getElementById('plTab').style.display = status.loggedIn ? '' : 'none';
    if (status.loggedIn) {
      cell.textContent = status.nickname || '已登录';
      cell.classList.remove('accent');
    } else {
      cell.textContent = '未登录';
      cell.classList.add('accent');
    }
    if (status.delivery) {
      document.getElementById('folderForm').style.display = 'none';
    } else {
      document.getElementById('folderForm').style.display = '';
      if (status.defaultFolder) {
        document.getElementById('folderInput').value = status.defaultFolder;
        document.getElementById('folderInfo').textContent = status.defaultFolder;
      }
    }
    document.getElementById('browseBtn').style.display = status.platform === 'windows' ? '' : 'none';
    document.getElementById('goFolderBtn').textContent = status.delivery ? '开始下载' : '选择位置';
  } catch (e) {
    document.getElementById('authCell').textContent = '状态异常';
  }
}

async function startLogin() {
  try {
    const data = await fetchJSON('/api/login/qr', { method: 'POST' });
    document.getElementById('qrImage').src = '/api/qr.png?key=' + encodeURIComponent(data.key);
    setLoginState('等待扫码');
    if (loginTimer) clearInterval(loginTimer);
    loginTimer = setInterval(() => checkLogin(data.key), 2000);
  } catch (e) {
    if (loginTimer) { clearInterval(loginTimer); loginTimer = null; }
    setLoginState('连接已断开');
  }
}

const loginHint = '使用网易云音乐 APP 扫码登录 · r 刷新 · s 跳过';

function setLoginState(state) {
  if (!document.getElementById('viewLogin').classList.contains('active')) return;
  document.getElementById('hintText').textContent = state ? loginHint + ' · ' + state : loginHint;
}

document.addEventListener('keydown', (e) => {
  const modal = document.getElementById('logoutModal');
  if (modal && modal.style.display !== 'none') {
    if (e.key === 'Escape') { e.preventDefault(); closeLogoutModal(); }
    return;
  }
  const active = document.querySelector('.view.active').id;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  if (active === 'viewLogin') {
    if (e.key === 'r') { e.preventDefault(); startLogin(); }
    if (e.key === 's' && APP_MODE !== 'convert') { e.preventDefault(); skipLogin(); }
    return;
  }
  if (e.key === 'Enter') {
    if (active === 'viewQuality') { e.preventDefault(); goFolder(); }
    else if (active === 'viewFolder') { e.preventDefault(); startDownload(); }
    else if (active === 'viewPlaylistDetail') { e.preventDefault(); playlistMainAction(); }
  }
});

async function checkLogin(key) {
  try {
    const data = await fetchJSON('/api/login/check?key=' + encodeURIComponent(key));
    if (data.code === 803) {
      const saved = data.saved !== false;
      setLoginState(data.browserAuth ? '登录成功' : (saved ? ('登录成功 · 已保存 ' + (status.cookiePath || '')) : '登录成功 · cookie 保存失败'));
      clearInterval(loginTimer);
      loginTimer = null;
      await refreshStatus();
      if (APP_MODE === 'convert') loadPlaylists();
      else showView('viewHome');
    } else if (data.code === 802) {
      setLoginState('已扫码 · 请在手机上确认');
    } else if (data.code === 800) {
      setLoginState('二维码已过期 · 按 r 刷新');
      clearInterval(loginTimer);
      loginTimer = null;
    }
  } catch (e) {
    clearInterval(loginTimer);
    loginTimer = null;
    setLoginState('连接已断开');
  }
}

function authClick() {
  if (status.loggedIn) {
    openLogoutModal();
  } else {
    showView('viewLogin');
    startLogin();
  }
}

function openLogoutModal() {
  document.getElementById('logoutModal').style.display = 'flex';
}

function closeLogoutModal() {
  document.getElementById('logoutModal').style.display = 'none';
}

async function confirmLogout() {
  closeLogoutModal();
  try {
    await fetchJSON('/api/logout', { method: 'POST' });
  } catch (e) {
  }
  await refreshStatus();
  showView('viewLogin');
  startLogin();
}

function skipLogin() {
  if (loginTimer) { clearInterval(loginTimer); loginTimer = null; }
  showView('viewHome');
}

function closeCart() {
  const origin = cartOrigin || { view: 'viewHome' };
  cartOrigin = null;
  if (origin.view === 'viewPlaylistDetail' && origin.playlistId) {
    loadPlaylistDetail(origin.playlistId);
    return;
  }
  showView(origin.view);
  if (origin.view === 'viewSearch') {
    if (origin.frame) restoreFrame(origin.frame);
    else renderResults();
  }
  updateSel();
}

function updateSel() {
  const n = selected.size;
  document.getElementById('selInfo').textContent = (n ? '已选 ' + n + ' 首' : '未选择') + ' ›';
  document.getElementById('btnToQuality').disabled = n === 0;
  document.getElementById('btnMaxQuality').disabled = n === 0;
  const songs = results.filter((s) => !s.isAlbum && !s.isArtist && s.ok !== false);
  const all = songs.length > 0 && songs.every((s) => selected.has(s.id));
  const btnAll = document.getElementById('btnAll');
  btnAll.textContent = all ? '取消全选' : '全选';
  btnAll.style.display = songs.length ? '' : 'none';
  syncHomeBar();
}

function loadingHTML(text) {
  return '<div class="loading"><span class="spinner"></span>' + text + '</div>';
}

function setBusy(btn, busy) {
  if (!btn) return;
  if (busy) {
    btn.dataset.label = btn.textContent;
    btn.dataset.wasDisabled = btn.disabled ? '1' : '';
    btn.disabled = true;
    btn.classList.add('busy');
    btn.innerHTML = '<span class="spinner"></span>' + btn.dataset.label;
    return;
  }
  btn.classList.remove('busy');
  if (btn.dataset.label) btn.textContent = btn.dataset.label;
  btn.disabled = btn.dataset.wasDisabled === '1';
}

window.addEventListener('load', () => {
  if (APP_MODE === 'convert') {
    document.getElementById('plBackBtn').style.display = 'none';
    document.querySelectorAll('#hintActions .cell').forEach((btn) => {
      if (btn.textContent.trim() === '跳过') btn.style.display = 'none';
    });
  }
  syncTopbar();
  startConnPing();
  refreshStatus().then(() => {
    if (APP_MODE === 'convert' && status.loggedIn && !userNavigated) loadPlaylists();
  });
});


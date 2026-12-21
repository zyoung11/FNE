let folderReturn = 'viewSearch';
let qualityReturn = 'viewSearch';
let quality = new Map();
let songLevels = new Map();
async function fetchQuality() {
  const songs = Array.from(selected.values());
  const data = await fetchJSON('/api/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ songs })
  });
  songLevels.clear();
  const checkResults = data.results || [];
  for (const r of checkResults) {
    if (r.ok && r.levels) songLevels.set(r.id, r.levels);
  }
  return checkResults;
}

async function skipQuality() {
  if (!selected.size) return;
  folderReturn = document.querySelector('.view.active').id;
  const btn = document.getElementById('btnMaxQuality');
  setBusy(btn, true);
  try {
    await fetchQuality();
    quality.clear();
    songLevels.forEach((levels, id) => {
      quality.set(id, resolveLevel(levels, 'hires'));
    });
    goFolder();
  } catch (e) {
    searchMessage = '音质检测失败 ' + e.message;
    renderResults();
  }
  setBusy(btn, false);
}

async function goQuality() {
  if (!selected.size) return;
  const entries = ['btnToQuality', 'btnMaxQuality', 'plMainBtn', 'cartActionBtn'].map((id) => document.getElementById(id));
  entries.forEach((b) => setBusy(b, true));
  qualityReturn = document.querySelector('.view.active').id;
  folderReturn = 'viewQuality';
  showView('viewQuality');
  const list = document.getElementById('qualityList');
  const empty = document.getElementById('qualityEmpty');
  empty.style.display = '';
  empty.innerHTML = loadingHTML('检测可用音质');
  list.innerHTML = '';
  quality.clear();
  try {
    const checkResults = await fetchQuality();
    empty.style.display = 'none';
    const union = new Set();
    for (const r of checkResults) {
      if (r.ok && r.levels) r.levels.forEach((lv) => union.add(lv));
    }
    const unionLevels = LEVELS.map((l) => l[0]).filter((lv) => union.has(lv));
    const unified = document.getElementById('qUnified');
    unified.innerHTML = unionLevels.map((lv) => `<option value="${lv}">${LEVEL_NAME[lv] || lv}</option>`).join('');
    if (unionLevels.length) {
      const hiresIdx = LEVELS.findIndex((l) => l[0] === 'hires');
      unified.value = unionLevels.filter((lv) => LEVELS.findIndex((l) => l[0] === lv) <= hiresIdx).pop() || unionLevels[unionLevels.length - 1];
    }
    const songs = Array.from(selected.values());
    list.innerHTML = songs.map((s) => {
      const r = checkResults.find((x) => x.id === s.id) || {};
      if (!r.ok) {
        return `<div class="q-row"><div class="main"><div class="name">${esc(s.name)}</div>
          <div class="sub">${esc(s.artists)}</div></div><div class="label">不可下载</div></div>`;
      }
      return `<div class="q-row"><div class="main"><div class="name">${esc(s.name)}</div>
        <div class="sub">${esc(s.artists)} · 最高 ${LEVEL_NAME[r.top] || r.top} · ${r.type}</div></div>
        <div class="label" id="q${s.id}"></div></div>`;
    }).join('');
    applyUnified();
    scheduleSbUpdate();
    document.getElementById('qInfo').textContent = selected.size + ' 首 · 统一音质自动取各曲目最优可用档';
  } catch (e) {
    empty.style.display = '';
    empty.textContent = '音质检测失败 ' + e.message;
  }
  entries.forEach((b) => setBusy(b, false));
}

function resolveLevel(levels, chosen) {
  const chosenIdx = LEVELS.findIndex((l) => l[0] === chosen);
  let resolved = levels[0];
  for (const lv of levels) {
    const idx = LEVELS.findIndex((l) => l[0] === lv);
    if (idx >= 0 && idx <= chosenIdx) resolved = lv;
  }
  return resolved;
}

function applyUnified() {
  const chosen = document.getElementById('qUnified').value;
  quality.clear();
  songLevels.forEach((levels, id) => {
    const resolved = resolveLevel(levels, chosen);
    quality.set(id, resolved);
    const cell = document.getElementById('q' + id);
    if (cell) cell.textContent = LEVEL_NAME[resolved] || resolved;
  });
}

function goFolder() {
  if (status.delivery) {
    startDownload();
    return;
  }
  showView('viewFolder');
  const groups = new Set();
  selected.forEach((s) => {
    const g = groupKeyOf(s);
    groups.add(g.name || '根目录');
  });
  const label = Array.from(groups).join(' / ');
  document.getElementById('folderInfo').textContent = status.delivery ? label : ((document.getElementById('folderInput').value || '未设置') + '  ·  ' + label);
}

async function pickFolder() {
  const info = document.getElementById('folderInfo');
  info.textContent = '请在弹出的窗口中选择文件夹…';
  try {
    const data = await fetchJSON('/api/pick-folder', { method: 'POST' });
    if (data.cancelled) {
      info.textContent = '已取消';
      return;
    }
    document.getElementById('folderInput').value = data.folder;
    info.textContent = data.folder;
  } catch (e) {
    info.textContent = '选择失败 ' + e.message;
  }
}

function showErrorModal(text) {
  document.getElementById('errorModalText').textContent = text;
  document.getElementById('errorModal').style.display = 'flex';
}

function closeErrorModal() {
  document.getElementById('errorModal').style.display = 'none';
}

async function startDownload() {
  let base = '';
  if (!status.delivery) {
    base = document.getElementById('folderInput').value.trim();
    if (!base) {
      document.getElementById('folderInfo').textContent = '请先填写保存路径';
      return;
    }
  }
  const items = [];
  groupSelected().forEach((g) => {
    const folder = status.delivery ? (g.name ? sanitizePathName(g.name) : '') : (g.name ? (base.replace(/[\\/]+$/, '') + '/' + sanitizePathName(g.name)) : base);
    g.rows.forEach(({ s }) => {
      if (quality.has(s.id)) items.push({ song: s, level: quality.get(s.id), folder });
    });
  });
  if (!items.length) {
    showErrorModal(status.loggedIn ? '选中的歌曲没有可下载音质，需要会员权益' : '选中的歌曲没有可下载音质，需要先登录');
    return;
  }
  try {
    const started = await fetchJSON('/api/download', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(status.delivery ? { items } : { folder: base, items })
    });
    if (status.delivery) {
      lastJobId = started.jobId;
      autoDownloaded = false;
      document.getElementById('jobDownloadBtn').style.display = 'none';
    }
    showView('viewProgress');
    if (jobTimer) clearInterval(jobTimer);
    jobTimer = setInterval(refreshJob, 800);
    refreshJob();
  } catch (e) {
    showErrorModal('启动失败 ' + e.message);
  }
}

let lastJobId = null;
let autoDownloaded = false;

async function downloadResult() {
  if (lastJobId == null) return;
  try {
    const resp = await fetchWithAuth('/api/job/file?job=' + lastJobId);
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const name = (resp.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/);
    a.download = name ? name[1] : 'download';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (e) {
    document.getElementById('jobInfo').textContent = '下载失败 ' + e.message;
    document.getElementById('jobDownloadBtn').style.display = '';
  }
}

async function refreshJob() {
  try {
    const job = await fetchJSON('/api/job');
    if (status.delivery) lastJobId = job.id || lastJobId;
    if (job.state === 'idle') return;
    const total = job.items ? job.items.length : 0;
    const pct = total ? Math.round((job.done / total) * 100) : 0;
    document.getElementById('jobBar').style.width = pct + '%';
    document.getElementById('jobInfo').textContent = (job.state === 'finished' ? '完成' : '进行中 ' + pct + '%') + ' · ' + job.done + ' / ' + total + ' · ' + (job.folder || '');
    document.getElementById('jobList').innerHTML = (job.items || []).map((it) => {
      const cls = it.state === 'done' ? 'done' : (it.state === 'failed' ? 'failed' : '');
      const mark = it.state === 'done' ? '✓' : (it.state === 'failed' ? '✕' : '·');
      return `<div class="j-row ${cls}"><div class="st">${mark}</div>
        <div class="main">${esc(it.song.name)} — ${esc(it.song.artists)}</div>
        <div class="det">${esc(LEVEL_NAME[it.level] || it.level)}${it.detail ? ' · ' + esc(it.detail) : ''}</div></div>`;
    }).join('');
    if (job.state === 'finished') {
      clearInterval(jobTimer);
      jobTimer = null;
      if (status.delivery && job.ready && !autoDownloaded) {
        autoDownloaded = true;
        downloadResult();
      }
    }
    scheduleSbUpdate();
  } catch (e) {
  }
}

function backToSearch() {
  if (jobTimer) { clearInterval(jobTimer); jobTimer = null; }
  selected.clear();
  songOrigin.clear();
  quality.clear();
  playlistCtx = null;
  cartOrigin = null;
  if (APP_MODE === 'convert') {
    loadPlaylists();
    return;
  }
  crumbTrail = [];
  playlistCrumbMode = false;
  const target = results.length ? 'viewSearch' : 'viewHome';
  showView(target);
  if (target === 'viewSearch') renderResults();
  updateSel();
  refreshStatus();
}

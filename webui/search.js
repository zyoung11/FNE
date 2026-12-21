let searchType = 'song';
let results = [];
let albumTracks = [];
let albumCtx = '';
let artistCtx = '';
let searchMessage = '';
let suggestItems = [];
let suggestIndex = -1;
let suggestTimer = 0;
let lastKeyword = '';
let activeSearchInput = null;
let hitSongId = 0;
let hitIndex = -1;
let crumbTrail = [];

function snapshotFrame() {
  const node = document.querySelector('.view.active');
  return {
    view: node ? node.id : 'viewSearch',
    results: results.slice(), listKind, albumCtx, albumTracks, searchType, lastKeyword, artistCtx,
    playlistCtx, plTracks: plTracks.slice()
  };
}

function restoreFrame(frame) {
  results = frame.results;
  listKind = frame.listKind;
  albumCtx = frame.albumCtx;
  albumTracks = frame.albumTracks;
  searchType = frame.searchType;
  lastKeyword = frame.lastKeyword;
  artistCtx = frame.artistCtx;
  playlistCtx = frame.playlistCtx;
  plTracks = frame.plTracks;
  syncKeyword(lastKeyword);
  hitIndex = -1;
  if (frame.view === 'viewPlaylistDetail') {
    showView('viewPlaylistDetail');
    document.getElementById('plTitle').value = playlistCtx ? playlistCtx.name : '';
    document.getElementById('plMainBtn').textContent = APP_MODE === 'convert' ? '开始转换' : '选择音质';
    document.getElementById('plEmpty').style.display = plTracks.length ? 'none' : '';
    if (!plTracks.length) document.getElementById('plEmpty').textContent = '歌单是空的';
    renderPlaylistTracks();
    updatePlSel();
    syncPlCrumb();
    scheduleSbUpdate();
    return;
  }
  showView('viewSearch');
  renderResults();
  updateSel();
}

function trailIndex(key) {
  return crumbTrail.findIndex((entry) => entry.key === key);
}

function sealTopFrame() {
  if (crumbTrail.length) crumbTrail[crumbTrail.length - 1].frame = snapshotFrame();
}

function pushLayer(key, label) {
  const idx = trailIndex(key);
  if (idx >= 0) {
    crumbTrail = crumbTrail.slice(0, idx + 1);
    restoreFrame(crumbTrail[idx].frame);
    return false;
  }
  sealTopFrame();
  crumbTrail.push({ key, label, frame: null });
  return true;
}

function popLayer() {
  if (crumbTrail.length <= 1) return false;
  sealTopFrame();
  crumbTrail.pop();
  restoreFrame(crumbTrail[crumbTrail.length - 1].frame);
  return true;
}

function jumpCrumb(index) {
  const entry = crumbTrail[index];
  if (!entry || index === crumbTrail.length - 1) return;
  sealTopFrame();
  crumbTrail = crumbTrail.slice(0, index + 1);
  restoreFrame(entry.frame);
}

function renderCrumb(barId) {
  const bar = document.getElementById(barId || 'crumbBar');
  let html = '';
  crumbTrail.forEach((entry, i) => {
    if (i === crumbTrail.length - 1) {
      html += `<span class="crumb-current">${esc(entry.label)}</span>`;
      return;
    }
    html += `<span class="crumb" onclick="jumpCrumb(${i})">${esc(entry.label)}</span><span class="crumb-sep">›</span>`;
  });
  bar.innerHTML = html;
}

function crumbBackOrHome() {
  if (popLayer()) return;
  showView('viewHome');
}

function currentSearchInput() {
  return document.querySelector('.view.active').id === 'viewHome'
    ? document.getElementById('keyword')
    : document.getElementById('keyword2');
}

function syncKeyword(text) {
  document.getElementById('keyword').value = text || '';
  document.getElementById('keyword2').value = text || '';
}

function suggestBoxOf(input) {
  return input ? input.closest('.search-wrap').querySelector('.suggest') : null;
}

function showSuggest() {
  const box = suggestBoxOf(activeSearchInput);
  if (!box) return;
  box.classList.remove('flip-up');
  box.style.display = '';
  const panel = box.querySelector('.suggest-panel');
  panel.style.maxHeight = '';
  const rect = box.getBoundingClientRect();
  const margin = 8;
  const down = window.innerHeight - margin - rect.top;
  const up = rect.top - margin;
  if (down < 200 && up > down) {
    box.classList.add('flip-up');
    panel.style.maxHeight = Math.max(120, up) + 'px';
  } else {
    panel.style.maxHeight = Math.max(120, Math.min(420, down)) + 'px';
  }
}

function hideSuggest() {
  document.querySelectorAll('.suggest').forEach((box) => { box.style.display = 'none'; });
  suggestIndex = -1;
}

async function refreshSuggest(kw) {
  if (!kw) {
    hideSuggest();
    return;
  }
  try {
    const data = await fetchJSON('/api/suggest?kw=' + encodeURIComponent(kw));
    renderSuggest(data);
  } catch (e) {
    hideSuggest();
  }
}

function renderSuggest(data) {
  suggestItems = [];
  suggestIndex = -1;
  const groups = [];
  if (data.suggest && data.suggest.length) {
    groups.push(['KEYWORD', data.suggest.map((k) => ({ type: 'kw', text: k }))]);
  }
  if (data.songs && data.songs.length) {
    groups.push(['SONG', data.songs.map((s) => ({
      type: 'song', id: s.id, text: s.name,
      sub: (s.artists || []).map((a) => a.name).join(',')
    }))]);
  }
  if (data.artists && data.artists.length) {
    groups.push(['ARTIST', data.artists.map((a) => ({ type: 'artist', id: a.id, text: a.name }))]);
  }
  if (data.albums && data.albums.length) {
    groups.push(['ALBUM', data.albums.map((a) => ({
      type: 'album', id: a.id, text: a.name, sub: a.artist ? a.artist.name : ''
    }))]);
  }
  if (data.playlists && data.playlists.length) {
    groups.push(['PLAYLIST', data.playlists.map((p) => ({ type: 'playlist', id: p.id, text: p.name }))]);
  }
  let html = '';
  for (const [label, items] of groups) {
    html += '<div class="suggest-group"><div class="suggest-label">' + label + '</div>';
    for (const it of items) {
      suggestItems.push(it);
      const idx = suggestItems.length - 1;
      html += `<div class="suggest-item" id="sg${idx}" data-idx="${idx}">${esc(it.text)}` +
        (it.sub ? ` <span class="sub">${esc(it.sub)}</span>` : '') + '</div>';
    }
    html += '</div>';
  }
  if (!html) {
    hideSuggest();
    return;
  }
  const box = suggestBoxOf(activeSearchInput);
  if (!box) return;
  box.querySelector('.suggest-panel').innerHTML = html;
  showSuggest();
}

async function pickSuggest(idx) {
  const it = suggestItems[idx];
  hideSuggest();
  if (!it) return;
  if (activeSearchInput) activeSearchInput.value = it.text;
  hitSongId = it.type === 'song' ? it.id : 0;
  await searchKeyword(it.text);
  if (it.type === 'artist') {
    await loadArtistAlbums(it.id);
    return;
  }
  if (it.type === 'album') {
    await loadAlbum(it.id);
    return;
  }
  if (it.type === 'playlist') {
    await loadPlaylistDetail(it.id, true);
  }
}

function moveSuggest(delta) {
  selectSuggest(suggestIndex + delta);
}

function selectSuggest(index) {
  const box = suggestBoxOf(activeSearchInput);
  const items = box ? Array.from(box.querySelectorAll('.suggest-item')) : [];
  if (items.length === 0) return;
  for (const item of items) item.classList.remove('active');
  suggestIndex = ((index % items.length) + items.length) % items.length;
  const item = items[suggestIndex];
  item.classList.add('active');
  item.scrollIntoView({ block: 'nearest' });
}

function bindSearchInput(input) {
  input.addEventListener('focus', () => { activeSearchInput = input; });
  input.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    const box = suggestBoxOf(input);
    const items = box ? Array.from(box.querySelectorAll('.suggest-item')) : [];
    switch (e.key) {
      case 'ArrowDown':
        if (!items.length) return;
        e.preventDefault();
        selectSuggest(suggestIndex + 1);
        break;
      case 'ArrowUp':
        if (!items.length) return;
        e.preventDefault();
        selectSuggest(suggestIndex - 1);
        break;
      case 'Enter':
        e.preventDefault();
        if (suggestIndex >= 0 && items[suggestIndex]) {
          pickSuggest(parseInt(items[suggestIndex].dataset.idx, 10));
        } else {
          doSearch();
        }
        break;
      case 'Escape':
        hideSuggest();
        break;
    }
  });
  input.addEventListener('input', () => {
    activeSearchInput = input;
    clearTimeout(suggestTimer);
    const kw = input.value.trim();
    suggestTimer = setTimeout(() => refreshSuggest(kw), 200);
  });
}
bindSearchInput(document.getElementById('keyword'));
bindSearchInput(document.getElementById('keyword2'));
document.addEventListener('click', (e) => {
  const item = e.target.closest ? e.target.closest('.suggest-item') : null;
  if (item) {
    const idx = parseInt(item.dataset.idx, 10);
    if (!Number.isNaN(idx)) pickSuggest(idx);
    return;
  }
  if (!e.target.closest('.search-wrap')) hideSuggest();
});
window.addEventListener('resize', () => { hideSuggest(); });

function setResultTab(type) {
  document.getElementById('tabSong').classList.toggle('active', type === 'song');
  document.getElementById('tabAlbum').classList.toggle('active', type === 'album');
  document.getElementById('tabArtist').classList.toggle('active', type === 'artist');
}

function switchTab(type) {
  if (!lastKeyword) return;
  searchType = type;
  setResultTab(type);
  runSearch(lastKeyword, type);
}

function parseInput(text) {
  const m = text.match(/music\.163\.com\/.*?(?:song|album|playlist|artist)\?id=(\d+)/);
  if (m) {
    const kind = text.includes('artist') ? 'artist' : (text.includes('album') ? 'album' : (text.includes('playlist') ? 'playlist' : 'song'));
    return { kind, id: m[1] };
  }
  if (/^\d+$/.test(text.trim())) return { kind: searchType, id: text.trim() };
  return null;
}

function doSearch() {
  hideSuggest();
  clearTimeout(suggestTimer);
  const text = currentSearchInput().value.trim();
  if (!text) return;
  searchKeyword(text);
}

async function searchKeyword(text) {
  syncKeyword(text);
  lastKeyword = text;
  searchType = 'song';
  setResultTab('song');
  await runSearch(text, 'song');
}

async function runSearch(text, type) {
  playlistCtx = null;
  cartOrigin = null;
  crumbTrail = [];
  playlistCrumbMode = false;
  artistCtx = '';
  searchMessage = '';
  results = [];
  listKind = type;
  hitIndex = -1;
  updateSel();
  showView('viewSearch');
  document.getElementById('results').innerHTML = loadingHTML('搜索中');
  const direct = parseInput(text);
  if (direct && direct.kind === 'album') {
    await loadAlbum(direct.id);
    return;
  }
  if (direct && direct.kind === 'artist') {
    await loadArtistAlbums(direct.id);
    return;
  }
  if (direct && direct.kind === 'playlist') {
    await loadPlaylistDetail(direct.id);
    return;
  }
  try {
    const kw = direct ? direct.id : encodeURIComponent(text);
    const data = await fetchJSON('/api/search?type=' + type + '&kw=' + kw + '&limit=30');
    if (data.type === 'album') {
      results = (data.albums || []).map((a) => ({
        id: a.id, name: a.name, artists: a.artist, artistId: a.artistId || 0,
        artistRefs: a.artistRefs || [], album: '', coverUrl: a.coverUrl,
        duration: 0, trackNum: a.trackNum, isAlbum: true
      }));
      listKind = 'album';
    } else if (data.type === 'artist') {
      results = (data.artists || []).map((a) => ({
        id: a.id, name: a.name, artists: '', album: '', coverUrl: a.coverUrl,
        duration: 0, albumSize: a.albumSize, isArtist: true
      }));
      listKind = 'artist';
    } else {
      results = data.songs || [];
      listKind = 'song';
    }
    if (!results.length) {
      searchMessage = '没有结果 · 换个关键词，或直接粘贴歌曲链接';
    }
    crumbTrail = [{ key: 'search:' + type + ':' + text, label: text, frame: snapshotFrame() }];
    if (hitSongId) {
      hitIndex = results.findIndex((s) => s.id === hitSongId);
      hitSongId = 0;
    }
    if (listKind === 'song' && !status.loggedIn && !status.vip) {
      await markUndownloadable();
    }
    renderResults();
    updateSel();
  } catch (e) {
    searchMessage = '搜索失败 ' + e.message;
    renderResults();
    updateSel();
  }
}

const musicIcon = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>';

function imgFallback(el) {
  const d = document.createElement('div');
  d.className = 'img-ph';
  d.innerHTML = musicIcon;
  el.replaceWith(d);
}

function coverHTML(s) {
  if (!s.coverUrl) return '<div class="img-ph">' + musicIcon + '</div>';
  return `<img src="${esc(s.coverUrl)}" loading="lazy" alt="" onerror="imgFallback(this)">`;
}

function artistLinks(s) {
  if (s.artistRefs && s.artistRefs.length) {
    return s.artistRefs.map((a) => a.id
      ? `<span class="lnk" onclick="event.stopPropagation();loadArtistAlbums(${a.id})">${esc(a.name)}</span>`
      : esc(a.name)).join(',');
  }
  return s.artistId
    ? `<span class="lnk" onclick="event.stopPropagation();loadArtistAlbums(${s.artistId})">${esc(s.artists)}</span>`
    : esc(s.artists);
}

function songSub(s) {
  const artist = artistLinks(s);
  if (!s.album) return artist;
  const album = s.albumId
    ? `<span class="lnk" onclick="event.stopPropagation();loadAlbum(${s.albumId})">${esc(s.album)}</span>`
    : esc(s.album);
  return `${artist} · ${album}`;
}

const UNAVAILABLE_TIP_LOGIN = '需要登录才能下载这首歌';
const UNAVAILABLE_TIP_VIP = '这首歌需要会员权益';

function unavailableTip() {
  if (!status.loggedIn) return UNAVAILABLE_TIP_LOGIN;
  return UNAVAILABLE_TIP_VIP;
}

async function markUndownloadable() {
  if (!results.length) return;
  try {
    const data = await fetchJSON('/api/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ songs: results })
    });
    const okMap = new Map();
    for (const r of (data.results || [])) okMap.set(r.id, r.ok === true);
    results.forEach((s) => { s.ok = okMap.get(s.id) === true; });
  } catch (e) {
  }
}

function renderResults() {
  const detail = listKind === 'albumTracks' || listKind === 'artistAlbums';
  document.getElementById('resultTabs').style.display = detail ? 'none' : '';
  document.getElementById('crumbBar').style.display = detail ? '' : 'none';
  if (detail) renderCrumb();
  syncTopbar();
  const box = document.getElementById('results');
  if (!results.length) {
    box.innerHTML = searchMessage ? `<div class="empty-msg">${esc(searchMessage)}</div>` : '';
    scheduleSbUpdate();
    return;
  }
  box.innerHTML = results.map((s, i) => {
    const blocked = s.ok === false;
    const tip = blocked ? ` data-tip="${esc(unavailableTip())}"` : '';
    if (s.isArtist) {
      return `
    <div class="row ${selected.has(s.id) ? 'selected' : ''}" onclick="toggleResult(${i})">
      ${coverHTML(s)}
      <div class="main">
        <div class="name">${esc(s.name)}</div>
        <div class="sub">歌手${s.albumSize ? ' · ' + s.albumSize + ' 张专辑' : ''}</div>
      </div>
      <div class="dur">${s.albumSize ? s.albumSize + ' 张' : ''}</div>
    </div>`;
    }
    const sub = s.isAlbum ? '专辑' : songSub(s);
    const dur = s.isAlbum ? (s.trackNum ? s.trackNum + ' 首' : '') : fmtDur(s.duration);
    return `
    <div class="row ${selected.has(s.id) ? 'selected' : ''} ${blocked ? 'disabled' : ''}"${tip} onclick="toggleResult(${i})">
      ${coverHTML(s)}
      <div class="main">
        <div class="name">${esc(s.name)}</div>
        <div class="sub">${sub}</div>
      </div>
      <div class="dur">${blocked ? '不可下载' : dur}</div>
    </div>`;
  }).join('');
  if (hitIndex >= 0) {
    const row = box.children[hitIndex];
    hitIndex = -1;
    if (row) {
      row.classList.add('hit');
      row.scrollIntoView({ block: 'center' });
    }
  }
  scheduleSbUpdate();
}

async function toggleResult(i) {
  const s = results[i];
  if (s.ok === false) return;
  if (s.isArtist) {
    await loadArtistAlbums(s.id);
    return;
  }
  if (s.isAlbum) {
    await loadAlbum(s.id);
    return;
  }
  if (selected.has(s.id)) {
    selected.delete(s.id);
    songOrigin.delete(s.id);
  } else {
    selected.set(s.id, s);
    markOrigin(s, i);
  }
  sealTopFrame();
  renderResults();
  updateSel();
}

function markOrigin(s, pos) {
  if (listKind === 'albumTracks' && albumCtx) {
    songOrigin.set(s.id, { kind: 'album', name: albumCtx, pos: pos });
  } else {
    songOrigin.set(s.id, { kind: 'root', name: '', pos: selSeq++ });
  }
}

function toggleAll() {
  const selectable = results.map((s, i) => ({ s, i })).filter((x) => !x.s.isAlbum && !x.s.isArtist && x.s.ok !== false);
  if (!selectable.length) return;
  const all = selectable.every((x) => selected.has(x.s.id));
  selectable.forEach((x) => {
    if (all) {
      selected.delete(x.s.id);
      songOrigin.delete(x.s.id);
    } else {
      selected.set(x.s.id, x.s);
      markOrigin(x.s, x.i);
    }
  });
  sealTopFrame();
  renderResults();
  updateSel();
}

async function loadAlbum(id) {
  const key = 'album:' + id;
  const idx = trailIndex(key);
  if (idx >= 0) {
    crumbTrail = crumbTrail.slice(0, idx + 1);
    restoreFrame(crumbTrail[idx].frame);
    return;
  }
  sealTopFrame();
  showView('viewSearch');
  document.getElementById('results').innerHTML = loadingHTML('加载专辑');
  try {
    const data = await fetchJSON('/api/album?id=' + id);
    crumbTrail.push({ key, label: data.album ? data.album.name : '专辑', frame: null });
    playlistCtx = null;
    albumCtx = data.album ? data.album.name : '';
    albumTracks = data.songs || [];
    results = albumTracks;
    listKind = 'albumTracks';
    hitIndex = -1;
    renderResults();
    updateSel();
  } catch (e) {
    recoverFromFailure('加载专辑失败 ' + e.message);
  }
}

async function loadArtistAlbums(id) {
  const key = 'artist:' + id;
  const idx = trailIndex(key);
  if (idx >= 0) {
    crumbTrail = crumbTrail.slice(0, idx + 1);
    restoreFrame(crumbTrail[idx].frame);
    return;
  }
  sealTopFrame();
  showView('viewSearch');
  document.getElementById('results').innerHTML = loadingHTML('加载歌手专辑');
  try {
    const data = await fetchJSON('/api/artist-albums?id=' + id);
    const fallback = (data.albums || []).length ? (data.albums[0].artist || '') : '';
    crumbTrail.push({ key, label: data.artist || fallback || '歌手', frame: null });
    artistCtx = data.artist || fallback || '歌手';
    results = (data.albums || []).map((a) => ({
      id: a.id, name: a.name, artists: a.artist, artistId: a.artistId || 0,
      artistRefs: a.artistRefs || [], album: '', coverUrl: a.coverUrl,
      duration: 0, trackNum: a.trackNum, isAlbum: true
    }));
    listKind = 'artistAlbums';
    hitIndex = -1;
    renderResults();
    updateSel();
  } catch (e) {
    recoverFromFailure('加载歌手专辑失败 ' + e.message);
  }
}

function recoverFromFailure(message) {
  if (crumbTrail.length > 1) {
    popLayer();
  } else {
    crumbTrail = [];
    showView('viewHome');
  }
  searchMessage = message;
  renderResults();
}
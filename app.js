const state = {
  registry: { activeProjectId: null, projects: [] },
  data: null,
  activeView: 'overview',
  busy: false,
  staticMode: false,
  staticBundle: null,
  pin: sessionStorage.getItem('ky_hub_pin') || '',
  deferredInstallPrompt: null,
  selectedIssues: new Map(),
  simOverrides: { econMult: 1.0, upkeepMult: 1.0, enemyMult: 1.0, cavAtk: 20, rangedAtk: 19 },
  loadedExportedAt: null,
};

const $ = sel => document.querySelector(sel);

function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function setStatus(text, isBusy = false) {
  state.busy = isBusy;
  $('#statusBadge').textContent = text;
  $('#btnRunAll').disabled = isBusy;
  $('#btnSnapshot').disabled = isBusy;
  $('#btnAddProject').disabled = state.staticMode;
}

function closeMobileMenu() {
  $('#sidebar')?.classList.remove('open');
}

async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (state.pin) headers['X-KY-Pin'] = state.pin;
  const res = await fetch(path, { ...options, headers });
  const json = await res.json();
  if (res.status === 401 && json.pinRequired) {
    $('#pinError').textContent = '';
    $('#pinModal').showModal();
    throw new Error('PIN認証が必要です');
  }
  if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

// 合戦ゲーム(vault.js)と同等: extractable:false の AES-GCM 鍵のみ IndexedDB へ安全保存（パスワード平文は保存しない）
function openVaultIdb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('ky-suite-vault-db', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function readSavedVaultKey() {
  try {
    const db = await openVaultIdb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readonly');
      const req = tx.objectStore('keys').get('aes-key');
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  } catch { return null; }
}
async function saveVaultKey(key) {
  try {
    const db = await openVaultIdb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      tx.objectStore('keys').put(key, 'aes-key');
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  } catch {}
}
async function clearSavedVaultKey() {
  try {
    const db = await openVaultIdb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      tx.objectStore('keys').delete('aes-key');
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  } catch {}
}

async function decryptWithAesKey(aesKey, meta) {
  const enc = new TextEncoder();
  const checkBytes = b64ToBytes(meta.check);
  const checkPlain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: checkBytes.slice(0, 12), additionalData: enc.encode('ky-suite/check') },
    aesKey,
    checkBytes.slice(12),
  );
  if (new TextDecoder().decode(checkPlain) !== 'KY_SUITE_VAULT_OK') {
    throw new Error('鍵が一致しません');
  }
  const verQ = meta.exportedAt ? `?v=${encodeURIComponent(meta.exportedAt)}` : '';
  const encRes = await fetch(`./static-data.enc${verQ}`, { cache: 'no-store' });
  if (!encRes.ok) throw new Error('暗号化データ (static-data.enc) が見つかりません');
  const sealed = new Uint8Array(await encRes.arrayBuffer());
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: sealed.slice(0, 12), additionalData: enc.encode('ky-suite/static-data') },
    aesKey,
    sealed.slice(12),
  );
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

async function decryptVaultBundle(password, meta) {
  if (!crypto?.subtle) throw new Error('HTTPS環境（Web Crypto API）が必要です');
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64ToBytes(meta.salt), iterations: meta.iterations || 600000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const bundle = await decryptWithAesKey(aesKey, meta);
  await saveVaultKey(aesKey);
  return bundle;
}

function fmtShortDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    return `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  } catch {
    return '';
  }
}

function getPageBuildId() {
  return document.querySelector('meta[name="ky-build-id"]')?.getAttribute('content') || '';
}

async function checkRemoteUpdate(manual = false) {
  if (!state.staticMode) {
    if (manual) setStatus('PCライブ接続中（常に最新）', false);
    return;
  }
  try {
    if (manual) setStatus('最新版を確認中…', true);
    const res = await fetch(`./vault-meta.json?t=${Date.now()}`, { cache: 'no-store' });
    if (!res.ok) {
      if (manual) setStatus('オフラインのため確認できません', false);
      return;
    }
    const meta = await res.json();
    const remoteAt = meta.exportedAt || '';
    const remoteBuild = meta.buildId || '';
    const pageBuild = getPageBuildId();
    const banner = $('#updateBanner');
    const htmlStale = Boolean(remoteBuild && pageBuild && pageBuild !== 'dev' && remoteBuild !== pageBuild);
    const dataStale = Boolean(remoteAt && state.loadedExportedAt && remoteAt !== state.loadedExportedAt);
    if (htmlStale || dataStale) {
      if ($('#updateBannerText')) {
        $('#updateBannerText').textContent = `🆕 新しいバージョンが公開されています（更新: ${fmtShortDate(remoteAt)}）`;
      }
      if (banner) banner.style.display = 'flex';
      if (manual) setStatus(`🆕 更新あり (${fmtShortDate(remoteAt)})`, false);
    } else {
      if (banner) banner.style.display = 'none';
      if (manual) setStatus(`✅ 最新版です (最終更新: ${fmtShortDate(state.loadedExportedAt)})`, false);
    }
  } catch {
    if (manual) setStatus('オフライン（更新確認不可）', false);
  }
}

async function reloadStaticDataInPlace() {
  if (!state.staticMode) {
    await refreshAll();
    return true;
  }
  setStatus('最新データをネットワークから直接取得中…', true);
  try {
    const metaRes = await fetch(`./vault-meta.json?t=${Date.now()}`, { cache: 'no-store' });
    if (!metaRes.ok) throw new Error('サーバーに接続できません（オフライン）');
    const meta = await metaRes.json();
    const savedKey = await readSavedVaultKey();
    if (!savedKey) {
      await applyPwaUpdateNow();
      return true;
    }
    const bundle = await decryptWithAesKey(savedKey, meta);
    applyStaticBundle(bundle, true);
    const reqCount = getMergedAiRequests(getReport('ai-request-room')).length;
    setStatus(`✅ 最新データを再読み込みしました（要望 ${reqCount}件 / 更新: ${fmtShortDate(meta.exportedAt)}）`, false);
    return true;
  } catch (err) {
    setStatus(`再読み込み失敗: ${err.message}`, false);
    return false;
  }
}

async function applyPwaUpdateNow() {
  setStatus('古いキャッシュを破棄して最新版へ同期中…', true);
  try {
    // キャッシュと古いService Workerを完全解除（IndexedDBの復号鍵は維持するためパスワード再入力不要！）
    if ('caches' in window) {
      const keys = await caches.keys();
      await Promise.all(keys.map(k => caches.delete(k)));
    }
    if ('serviceWorker' in navigator) {
      const regs = await navigator.serviceWorker.getRegistrations();
      await Promise.all(regs.map(r => r.unregister().catch(() => {})));
    }
  } catch {}
  location.replace(`${location.pathname}?sync=${Date.now()}`);
}

function applyStaticBundle(bundle, isEncrypted = false) {
  state.staticMode = true;
  state.staticBundle = bundle;
  state.loadedExportedAt = bundle.exportedAt || null;
  state.registry = bundle.registry || { activeProjectId: null, projects: [] };
  const activeId = state.registry.activeProjectId || state.registry.projects[0]?.id;
  state.registry.activeProjectId = activeId;
  state.data = bundle.states?.[activeId] || Object.values(bundle.states || {})[0] || null;
  const stamp = fmtShortDate(state.loadedExportedAt);
  $('#modePill').textContent = isEncrypted ? `🔐 v8.0 (${stamp || 'AES-256'})` : `静的 v8.0 (${stamp})`;
  if ($('#btnLockVault')) $('#btnLockVault').hidden = !isEncrypted;
  if ($('#btnDeployPwa')) $('#btnDeployPwa').hidden = true;
  if ($('#updateBanner')) $('#updateBanner').style.display = 'none';
  renderSidebar();
  renderMain();
  setStatus(`✅ 最新 (更新: ${stamp || '-'})`, false);
  setTimeout(() => checkRemoteUpdate(false), 4000);
}

async function loadStaticFallback() {
  // 1. まず暗号化ボールト (vault-meta.json + static-data.enc) を優先確認
  try {
    const metaRes = await fetch(`./vault-meta.json?t=${Date.now()}`, { cache: 'no-store' });
    if (metaRes.ok) {
      const meta = await metaRes.json();
      // 保存済みの非抽出鍵(IndexedDB)があればパスワード入力なしで1タップ自動復号！
      const savedKey = await readSavedVaultKey();
      if (savedKey) {
        try {
          const bundle = await decryptWithAesKey(savedKey, meta);
          applyStaticBundle(bundle, true);
          return;
        } catch {
          await clearSavedVaultKey();
        }
      }
      $('#vaultError').textContent = '';
      $('#vaultModal').showModal();
      setStatus('パスワードロック中', false);
      if ($('#vaultResetCacheBtn')) {
        $('#vaultResetCacheBtn').onclick = async () => {
          $('#vaultError').textContent = 'キャッシュをクリアしています…';
          await clearSavedVaultKey();
          if ('caches' in window) {
            const keys = await caches.keys();
            await Promise.all(keys.map(k => caches.delete(k)));
          }
          if ('serviceWorker' in navigator) {
            const regs = await navigator.serviceWorker.getRegistrations();
            await Promise.all(regs.map(r => r.unregister()));
          }
          location.replace(`./?r=${Date.now()}`);
        };
      }
      $('#vaultForm').onsubmit = async e => {
        e.preventDefault();
        const btn = $('#vaultSubmitBtn');
        btn.disabled = true;
        $('#vaultError').textContent = '復号中...';
        try {
          const pw = $('#vaultPassword').value.trim();
          const bundle = await decryptVaultBundle(pw, meta);
          $('#vaultPassword').value = '';
          $('#vaultModal').close();
          applyStaticBundle(bundle, true);
        } catch {
          $('#vaultError').textContent = 'パスワードが正しくありません。';
        } finally {
          btn.disabled = false;
        }
      };
      return;
    }
  } catch {
    // fallback to plain static-data.json
  }

  // 2. ローカル確認用の非暗号化フォールバック
  const res = await fetch('./static-data.json', { cache: 'no-store' });
  if (!res.ok) throw new Error('サーバーに接続できず、静的PWAデータも見つかりません');
  const bundle = await res.json();
  applyStaticBundle(bundle, false);
}

async function refreshAll() {
  setStatus('読み込み中…', true);
  if (state.staticMode && state.staticBundle) {
    state.data = state.staticBundle.states?.[state.registry.activeProjectId] || null;
    renderSidebar();
    renderMain();
    setStatus('静的PWAモード', false);
    return;
  }

  try {
    state.registry = await api('./api/projects');
    const q = state.registry.activeProjectId ? `?project=${encodeURIComponent(state.registry.activeProjectId)}` : '';
    state.data = await api(`./api/state${q}`);
    $('#modePill').textContent = 'ライブ接続 / ローカル無料';
    if ($('#btnDeployPwa')) $('#btnDeployPwa').hidden = false;
    if ($('#btnLockVault')) $('#btnLockVault').hidden = true;
    renderSidebar();
    renderMain();
    setStatus('準備完了', false);
  } catch (err) {
    if (err.message === 'PIN認証が必要です') {
      setStatus('PIN認証待ち', false);
      return;
    }
    try {
      await loadStaticFallback();
    } catch {
      setStatus(`オフライン: ${err.message}`, false);
    }
  }
}

function runBrowserCampaignPlaystyles(baseSeed = 20261214, ov = state.simOverrides) {
  const econMult = Number(ov?.econMult ?? 1.0);
  const upkeepMult = Number(ov?.upkeepMult ?? 1.0);
  const enemyMult = Number(ov?.enemyMult ?? 1.0);
  const styles = [
    { id: 'domestic', name: '内政重視（石高・商業優先）', econWeight: 1.45, milWeight: 0.72, diploWeight: 0.95, aggro: 0.32, blitz: 0.0 },
    { id: 'military', name: '軍事重視（徴兵・連戦優先）', econWeight: 0.72, milWeight: 1.45, diploWeight: 0.65, aggro: 0.78, blitz: 0.15 },
    { id: 'balanced', name: 'バランス型（内政・軍事両立）', econWeight: 1.08, milWeight: 1.08, diploWeight: 1.0, aggro: 0.52, blitz: 0.05 },
    { id: 'diplomacy', name: '外交・調略重視（同盟・切崩し）', econWeight: 1.05, milWeight: 0.85, diploWeight: 1.55, aggro: 0.44, blitz: 0.08 },
    { id: 'blitz', name: '短期速攻型（開幕集中突破）', econWeight: 0.62, milWeight: 1.38, diploWeight: 0.55, aggro: 0.92, blitz: 0.45 },
    { id: 'turtle', name: '防衛籠城型（城郭強化・反撃）', econWeight: 1.25, milWeight: 0.95, diploWeight: 1.1, aggro: 0.24, blitz: 0.0 },
  ];
  const makeRng = seed => {
    let a = seed >>> 0;
    return () => {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  };
  const runsPerStyle = 80;
  const maxTurns = 120;
  const targetCastles = 12;
  return styles.map((st, sIdx) => {
    let wins = 0, defeats = 0, stalls = 0, winTurnSum = 0;
    for (let r = 0; r < runsPerStyle; r++) {
      const rng = makeRng(baseSeed + sIdx * 997 + r * 31);
      let castles = 1, economy = 100, troops = 800, enemyPower = 620 * enemyMult, turn = 0;
      while (turn < maxTurns && castles > 0 && castles < targetCastles) {
        turn++;
        const income = (castles * 38 + economy * 0.52) * st.econWeight * econMult;
        const upkeep = troops * 0.032 * upkeepMult;
        const net = income - upkeep;
        economy = Math.max(40, economy + (net > 0 ? net * 0.38 : net * 0.25));
        troops = Math.max(120, troops + Math.max(-180, net * 1.45 * st.milWeight));
        enemyPower += (42 + turn * 2.1 + castles * 16) * enemyMult;
        const attackChance = st.aggro + (turn <= 16 ? st.blitz : 0);
        if (rng() < attackChance) {
          const effPlayer = troops * (0.9 + rng() * 0.28) * (1 + (st.diploWeight - 1) * 0.16);
          const effEnemy = (enemyPower / Math.max(1, targetCastles - castles)) * (0.85 + rng() * 0.35);
          if (effPlayer > effEnemy) {
            castles++;
            troops = Math.max(150, troops * 0.74);
            enemyPower = Math.max(300, enemyPower * 0.9);
          } else {
            troops = Math.max(100, troops * 0.62);
            if (rng() < 0.28) castles = Math.max(0, castles - 1);
          }
        } else if (rng() < 0.14 * enemyMult) {
          const defBonus = st.id === 'turtle' ? 1.38 : 1.08;
          if (troops * defBonus < (enemyPower / Math.max(1, targetCastles - castles)) * 0.85) {
            castles = Math.max(0, castles - 1);
            troops = Math.max(100, troops * 0.7);
          }
        }
      }
      if (castles >= targetCastles) { wins++; winTurnSum += turn; }
      else if (castles <= 0) defeats++;
      else stalls++;
    }
    return {
      id: st.id,
      name: st.name,
      runs: runsPerStyle,
      winRate: Number(((wins / runsPerStyle) * 100).toFixed(1)),
      defeatRate: Number(((defeats / runsPerStyle) * 100).toFixed(1)),
      stallRate: Number(((stalls / runsPerStyle) * 100).toFixed(1)),
      avgWinTurns: wins ? Number((winTurnSum / wins).toFixed(1)) : 0,
    };
  });
}

function runBrowserBattleSimulator(iterations = 500, baseSeed = 20261214, maxTicks = 400, ov = state.simOverrides) {
  const cavAtk = Number(ov?.cavAtk ?? 20);
  const rangedAtk = Number(ov?.rangedAtk ?? 19);
  const units = [
    { id: 'ashigaru', hp: 100, atk: 14, def: 8, range: 1, speed: 3.0, morale: 100 },
    { id: 'yari', hp: 110, atk: 15, def: 10, range: 1.5, speed: 2.7, morale: 105 },
    { id: 'cavalry', hp: 120, atk: cavAtk, def: 9, range: 1, speed: 4.8, morale: 110 },
    { id: 'bow', hp: 80, atk: Math.max(8, rangedAtk - 3), def: 5, range: 6, speed: 3.2, morale: 90 },
    { id: 'matchlock', hp: 78, atk: Math.max(10, rangedAtk + 3), def: 4, range: 5.5, speed: 2.6, morale: 92 },
  ];
  const counter = {
    yari: { cavalry: 1.45, ashigaru: 1.05 },
    cavalry: { bow: 1.45, matchlock: 1.4, ashigaru: 1.15 },
    bow: { yari: 1.25, ashigaru: 1.2 },
    matchlock: { yari: 1.35, cavalry: 1.15 },
    ashigaru: { bow: 1.15, matchlock: 1.15 },
  };
  const makeRng = seed => {
    let a = seed >>> 0;
    return () => {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  };
  const started = performance.now();
  let blueWins = 0, redWins = 0, draws = 0, timeouts = 0, totalTicks = 0;
  const unitStats = {};
  for (let i = 0; i < iterations; i++) {
    const rng = makeRng(baseSeed + i);
    const pick = () => {
      const u = units[Math.floor(rng() * units.length)];
      return { ...u, hpTotal: u.hp * 10, moraleNow: u.morale };
    };
    const blue = [pick(), pick(), pick()];
    const red = [pick(), pick(), pick()];
    let dist = 18, tick = 0;
    const alive = a => a.filter(s => s.hpTotal > 0 && s.moraleNow > 0);
    while (tick < maxTicks) {
      tick++;
      const ba = alive(blue), ra = alive(red);
      if (!ba.length || !ra.length) break;
      if (dist > 1) dist = Math.max(1, dist - (ba[0].speed + ra[0].speed) * 0.25);
      const step = (atk, def) => {
        for (const a of atk) {
          if (a.hpTotal <= 0 || a.moraleNow <= 0 || dist > a.range) continue;
          const t = def[Math.floor(rng() * def.length)];
          if (!t || t.hpTotal <= 0) continue;
          const mult = counter[a.id]?.[t.id] ?? 1.0;
          const dmg = Math.max(1, (a.atk * mult - t.def * 0.55) * (0.85 + rng() * 0.3) * (0.5 + a.moraleNow / 200));
          t.hpTotal -= dmg;
          t.moraleNow -= dmg * 0.14;
        }
      };
      step(ba, ra); step(ra, ba);
    }
    const bRem = alive(blue).length, rRem = alive(red).length;
    const winner = bRem > 0 && rRem === 0 ? 'blue' : rRem > 0 && bRem === 0 ? 'red' : 'draw';
    if (winner === 'blue') blueWins++; else if (winner === 'red') redWins++; else draws++;
    if (tick >= maxTicks && winner === 'draw') timeouts++;
    totalTicks += tick;
    const rec = (arr, won) => arr.forEach(u => {
      if (!unitStats[u.id]) unitStats[u.id] = { appearances: 0, wins: 0 };
      unitStats[u.id].appearances++;
      if (won) unitStats[u.id].wins++;
    });
    rec(blue, winner === 'blue'); rec(red, winner === 'red');
  }
  const elapsedMs = Math.round(performance.now() - started);
  const unitWinRates = {};
  const issues = [];
  for (const [id, st] of Object.entries(unitStats)) {
    const rate = st.appearances ? Number(((st.wins / st.appearances) * 100).toFixed(1)) : 0;
    unitWinRates[id] = { ...st, winRate: rate };
    if (st.appearances >= 20 && (rate >= 68 || rate <= 32)) {
      issues.push({ severity: 'warn', category: 'balance-skew', message: `兵種 "${id}" の勝率が偏っています (${rate}%)`, suggestion: '相性倍率や攻撃力を調整してください。' });
    }
  }
  const campaignPlaystyles = runBrowserCampaignPlaystyles(baseSeed, ov);
  const score = Math.max(0, 100 - issues.length * 8);
  return {
    toolId: 'game-simulator',
    toolName: 'KY Game Simulator',
    timestamp: new Date().toISOString(),
    score,
    grade: score >= 92 ? 'S' : score >= 82 ? 'A' : score >= 70 ? 'B' : 'C',
    status: issues.length ? 'warn' : 'pass',
    summary: `[What-If実行] ${iterations} 戦 + 天下統一6戦法を ${elapsedMs}ms で検証 (平均 ${(totalTicks / iterations).toFixed(1)} tick)`,
    issueCounts: { error: 0, warn: issues.length, info: 0 },
    metrics: {
      iterations,
      baseSeed,
      elapsedMs,
      blueWinRate: Number(((blueWins / iterations) * 100).toFixed(1)),
      redWinRate: Number(((redWins / iterations) * 100).toFixed(1)),
      timeoutRate: Number(((timeouts / iterations) * 100).toFixed(2)),
    },
    issues,
    details: { unitWinRates, campaignPlaystyles },
  };
}

async function runSoldierStressTest(canvasEl, onProgress) {
  // Unity WebGL 戦国合戦 実戦負荷モデル:
  // 1兵士あたり 複数DrawCall (本体+武器+旗=3回) + 200三角形スキニング更新 + AI索敵(O(N^2)) + ベースWASM/VRAM消費(320MB相当)
  const steps = [40, 80, 120, 160, 200, 240, 300, 400, 600];
  const w = canvasEl.width = 360;
  const h = canvasEl.height = 180;
  const gl = canvasEl.getContext('webgl2', { antialias: false }) || canvasEl.getContext('webgl', { antialias: false });
  const ctx2d = gl ? null : canvasEl.getContext('2d');

  let glProg = null, glBuf = null, glPosLoc = 0;
  if (gl) {
    const vs = gl.createShader(gl.VERTEX_SHADER);
    gl.shaderSource(vs, 'attribute vec2 p; void main(){ gl_Position=vec4(p,0.0,1.0); }');
    gl.compileShader(vs);
    const fs = gl.createShader(gl.FRAGMENT_SHADER);
    gl.shaderSource(fs, 'precision mediump float; void main(){ gl_FragColor=vec4(0.28,0.68,0.98,0.85); }');
    gl.compileShader(fs);
    glProg = gl.createProgram();
    gl.attachShader(glProg, vs);
    gl.attachShader(glProg, fs);
    gl.linkProgram(glProg);
    gl.useProgram(glProg);
    glPosLoc = gl.getAttribLocation(glProg, 'p');
    glBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, glBuf);
    gl.enableVertexAttribArray(glPosLoc);
    gl.vertexAttribPointer(glPosLoc, 2, gl.FLOAT, false, 0, 0);
  }

  const results = [];
  let stoppedReason = '全ステップ完走';
  const trisPerSoldier = 160;
  const vertsPerSoldier = trisPerSoldier * 3;
  const floatsPerSoldier = vertsPerSoldier * 2;
  const drawCallsPerSoldier = 3;

  for (const count of steps) {
    if (onProgress) onProgress(`Unity実戦負荷: 兵士 ${count} 体 (${count * drawCallsPerSoldier} DrawCall) を計測中…`);
    const verts = new Float32Array(count * floatsPerSoldier);
    const soldierState = new Float32Array(count * 4);
    for (let i = 0; i < count; i++) {
      soldierState[i * 4] = (Math.random() - 0.5) * 1.8;
      soldierState[i * 4 + 1] = (Math.random() - 0.5) * 1.6;
      soldierState[i * 4 + 2] = (Math.random() - 0.5) * 0.015;
      soldierState[i * 4 + 3] = (Math.random() - 0.5) * 0.015;
    }

    const frames = [];
    let last = performance.now();
    const stepStart = last;
    await new Promise(resolve => {
      function tick(now) {
        frames.push(now - last);
        last = now;
        // 1. CPU: 兵士移動 + AI近傍探索(O(N^2)) + ボーン/スキニング相当の頂点更新
        let aiSink = 0;
        for (let i = 0; i < count; i++) {
          let x = soldierState[i * 4] + soldierState[i * 4 + 2];
          let y = soldierState[i * 4 + 1] + soldierState[i * 4 + 3];
          if (x > 0.95 || x < -0.95) soldierState[i * 4 + 2] *= -1;
          if (y > 0.95 || y < -0.95) soldierState[i * 4 + 3] *= -1;
          soldierState[i * 4] = x;
          soldierState[i * 4 + 1] = y;
          for (let j = (i & 3); j < count; j += 4) {
            const dx = x - soldierState[j * 4];
            const dy = y - soldierState[j * 4 + 1];
            aiSink += dx * dx + dy * dy;
          }
          const base = i * floatsPerSoldier;
          for (let t = 0; t < trisPerSoldier; t++) {
            const o = base + t * 6;
            const dx = ((t % 10) - 4.5) * 0.005;
            const dy = (Math.floor(t / 10) - 7) * 0.004;
            verts[o] = x + dx; verts[o + 1] = y + dy;
            verts[o + 2] = x + dx + 0.01; verts[o + 3] = y + dy;
            verts[o + 4] = x + dx + 0.005; verts[o + 5] = y + dy + 0.014;
          }
        }
        // 2. GPU: 兵士ごとに複数DrawCall（本体+武器+旗）を実際に発行してWebGLボトルネックを再現
        if (gl) {
          gl.viewport(0, 0, w, h);
          gl.clearColor(0.05, 0.07, 0.11, 1);
          gl.clear(gl.COLOR_BUFFER_BIT);
          gl.bufferData(gl.ARRAY_BUFFER, verts, gl.DYNAMIC_DRAW);
          const partVerts = Math.floor(vertsPerSoldier / drawCallsPerSoldier);
          for (let i = 0; i < count; i++) {
            const startV = i * vertsPerSoldier;
            gl.drawArrays(gl.TRIANGLES, startV, partVerts);
            gl.drawArrays(gl.TRIANGLES, startV + partVerts, partVerts);
            gl.drawArrays(gl.TRIANGLES, startV + partVerts * 2, partVerts);
          }
        } else if (ctx2d) {
          ctx2d.fillStyle = '#0d1117';
          ctx2d.fillRect(0, 0, w, h);
          ctx2d.fillStyle = aiSink >= 0 ? '#47aef9' : '#47aef9';
          for (let i = 0; i < count; i++) {
            ctx2d.fillRect((soldierState[i * 4] * 0.5 + 0.5) * w, (soldierState[i * 4 + 1] * 0.5 + 0.5) * h, 3, 5);
          }
        }
        if (now - stepStart < 1050 && frames.length < 70) requestAnimationFrame(tick);
        else resolve();
      }
      requestAnimationFrame(tick);
    });

    frames.sort((a, b) => a - b);
    const avgMs = frames.reduce((a, b) => a + b, 0) / Math.max(1, frames.length);
    const avgFps = Number((1000 / Math.max(1, avgMs)).toFixed(1));
    const p95Ms = Number((frames[Math.floor(frames.length * 0.95)] || avgMs).toFixed(1));
    // Unity WebGL 起動ベース(約320MB) + 1兵士あたり約0.95MB(ボーン+Animator+NavMesh+VRAM) を加算した実戦推定メモリ
    const estUnityMemMB = Number((320 + count * 0.95).toFixed(0));
    const isOomRisk = /iPhone|iPad/i.test(navigator.userAgent) && estUnityMemMB >= 540;

    const status = isOomRisk ? 'OOM危険(iOS落下圏)'
      : avgFps >= 50 ? '快適(60fps圏)'
      : avgFps >= 30 ? '実用(30fps圏)'
      : '危険(カクつき/落下圏)';
    results.push({ soldiers: count, avgFps, p95Ms, memMB: estUnityMemMB, status });

    if (avgFps < 20 || p95Ms > 110) {
      stoppedReason = `兵士 ${count} 体 (${count * drawCallsPerSoldier} DrawCall) で限界到達 (${avgFps}fps / 推定${estUnityMemMB}MB) — 安全停止`;
      break;
    }
  }

  const max60 = [...results].reverse().find(r => r.avgFps >= 50 && !r.status.includes('OOM'))?.soldiers || 0;
  const max30 = [...results].reverse().find(r => r.avgFps >= 30 && !r.status.includes('OOM'))?.soldiers || 0;
  const dangerAt = results.find(r => r.avgFps < 30 || r.status.includes('OOM'))?.soldiers || null;
  const recommendedMax = max30 > 0 ? Math.round(max30 * 0.8) : 60;

  return {
    timestamp: new Date().toISOString(),
    device: /iPhone|iPad|Android/i.test(navigator.userAgent)
      ? (navigator.userAgent.match(/iPhone|iPad|Android [0-9.]+/)?.[0] || 'Mobile')
      : 'Desktop Browser',
    backend: `${gl ? 'WebGL' : 'Canvas2D'} / Unity実戦負荷モデル`,
    max60,
    max30,
    dangerAt,
    recommendedMax,
    stoppedReason,
    steps: results,
  };
}

async function runBrowserMobileBenchmark(note = '') {
  const frames = [];
  let last = performance.now();
  const start = last;
  await new Promise(resolve => {
    function step(now) {
      frames.push(now - last);
      last = now;
      if (now - start < 2000) requestAnimationFrame(step);
      else resolve();
    }
    requestAnimationFrame(step);
  });
  frames.sort((a, b) => a - b);
  const avgMs = frames.reduce((a, b) => a + b, 0) / Math.max(1, frames.length);
  const avgFps = Number((1000 / Math.max(1, avgMs)).toFixed(1));
  const p95 = Number((frames[Math.floor(frames.length * 0.95)] || avgMs).toFixed(1));
  const minFps = Number((1000 / Math.max(1, frames[frames.length - 1] || avgMs)).toFixed(1));
  let gpuRenderer = 'WebGL';
  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl2') || c.getContext('webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      gpuRenderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    }
  } catch {}
  const isMobile = /iPhone|iPad|Android/i.test(navigator.userAgent);
  const device = isMobile ? (navigator.userAgent.match(/iPhone|iPad|Android [0-9.]+/)?.[0] || 'Mobile') : 'Desktop Browser';
  return {
    id: 'mp-local-' + Date.now(),
    timestamp: new Date().toISOString(),
    device,
    viewport: `${window.innerWidth}x${window.innerHeight}`,
    dpr: Number((window.devicePixelRatio || 1).toFixed(2)),
    avgFps,
    minFps,
    p95FrameMs: p95,
    gpuRenderer,
    note: note || 'スマホPWA計測',
  };
}

function updateInMemoryReport(newRep) {
  if (!state.data?.suite?.reports) return;
  const idx = state.data.suite.reports.findIndex(r => r.toolId === newRep.toolId);
  if (idx >= 0) state.data.suite.reports[idx] = newRep;
  else state.data.suite.reports.push(newRep);
  const scored = state.data.suite.reports.filter(r => typeof r.score === 'number');
  const avg = scored.length ? Math.round(scored.reduce((a, r) => a + r.score, 0) / scored.length) : 0;
  state.data.suite.overallScore = avg;
  state.data.suite.overallGrade = avg >= 92 ? 'S' : avg >= 82 ? 'A' : avg >= 70 ? 'B' : avg >= 55 ? 'C' : 'D';
  state.data.suite.timestamp = new Date().toISOString();
}

function getReport(toolId) {
  return state.data?.suite?.reports?.find(r => r.toolId === toolId) || null;
}

function loadLocalLibOverlay() {
  try {
    const parsed = JSON.parse(localStorage.getItem('ky_tech_library_local_v1') || '{"articles":[],"notes":[],"evals":{},"favCategories":{}}');
    if (!parsed.favCategories) parsed.favCategories = {};
    return parsed;
  } catch {
    return { articles: [], notes: [], evals: {}, favCategories: {} };
  }
}

function saveLocalLibOverlay(overlay) {
  localStorage.setItem('ky_tech_library_local_v1', JSON.stringify(overlay));
}

function getMergedLibraryData(rep) {
  const overlay = loadLocalLibOverlay();
  const baseArticles = (rep?.details?.articles || []).map(a => {
    const ov = overlay.evals[String(a.id)] || {};
    return { ...a, ...ov };
  });
  const mergedArticles = [...overlay.articles, ...baseArticles];
  const mergedNotes = [...overlay.notes, ...(rep?.details?.notes || [])];
  const baseCats = (rep?.details?.categories || []).map(c => {
    const hasLocal = Object.prototype.hasOwnProperty.call(overlay.favCategories, c.name);
    return { ...c, is_favorite: hasLocal ? overlay.favCategories[c.name] : Boolean(c.is_favorite) };
  });
  baseCats.sort((a, b) => Number(b.is_favorite) - Number(a.is_favorite) || (b.count || 0) - (a.count || 0));
  return { articles: mergedArticles, notes: mergedNotes, categories: baseCats };
}

function getToolDisplayBadge(toolId, rep) {
  if (toolId === 'user-inbox') {
    const msgs = getMergedUserInbox(rep);
    const pending = msgs.filter(m => m.status !== 'done').length;
    return {
      isBoard: true,
      alert: pending > 0,
      text: pending > 0 ? `🔴 ${pending}件` : '✅ 0件',
      heroNum: pending > 0 ? `${pending}件` : '0件',
      heroSub: pending > 0 ? '要確認あり' : '未確認なし',
      style: pending > 0 ? 'background:#dc2626;color:#fff;font-weight:700' : 'background:#1e293b;color:#94a3b8',
    };
  }
  if (toolId === 'ai-request-room') {
    const reqs = getMergedAiRequests(rep);
    const openOrAdopted = reqs.filter(r => r.status === 'open' || r.status === 'adopted').length;
    const inProg = reqs.filter(r => r.status === 'in_progress').length;
    if (openOrAdopted > 0) {
      return { isBoard: true, alert: true, text: `🔴 ${openOrAdopted}件`, heroNum: `${openOrAdopted}件`, heroSub: '新着/採用あり', style: 'background:#dc2626;color:#fff;font-weight:700' };
    }
    if (inProg > 0) {
      return { isBoard: true, alert: true, text: `🔧 ${inProg}件`, heroNum: `${inProg}件`, heroSub: '作業中', style: 'background:#d97706;color:#fff;font-weight:700' };
    }
    return { isBoard: true, alert: false, text: '✅ 0件', heroNum: `${reqs.length}件`, heroSub: 'すべて完了', style: 'background:#1e293b;color:#94a3b8' };
  }
  if (toolId === 'skill-factory') {
    const skills = getMergedSkillFactory(rep);
    const drafts = skills.filter(s => s.status === 'draft').length;
    return {
      isBoard: true,
      alert: drafts > 0,
      text: drafts > 0 ? `🔔 ${drafts}件` : '✅ 0件',
      heroNum: `${drafts}件`,
      heroSub: drafts > 0 ? '承認待ち下書き' : '審査待ちなし',
      style: drafts > 0 ? 'background:#d97706;color:#fff;font-weight:700' : 'background:#1e293b;color:#94a3b8',
    };
  }
  if (toolId === 'playtest-feedback') {
    const items = getMergedPlaytestFeedback();
    const openCnt = items.filter(i => i.status === 'open').length;
    return {
      isBoard: true,
      alert: openCnt > 0,
      text: openCnt > 0 ? `🔔 ${openCnt}件` : '✅ 0件',
      heroNum: `${openCnt}件`,
      heroSub: openCnt > 0 ? '未対応メモ' : '未対応なし',
      style: openCnt > 0 ? 'background:#e11d48;color:#fff;font-weight:700' : 'background:#1e293b;color:#94a3b8',
    };
  }
  if (toolId === 'context-manager') {
    const entries = state.data?.contextStore?.entries || [];
    const active = entries.filter(e => e.status === 'active').length;
    return {
      isBoard: true,
      alert: false,
      text: `📌 ${active}件`,
      heroNum: `${active}件`,
      heroSub: '共有中メモ',
      style: 'background:#1e3a5f;color:#93c5fd',
    };
  }
  if (toolId === 'tech-library') {
    const total = rep?.metrics?.totalArticles ?? (rep?.details?.articles?.length || 0);
    return {
      isBoard: true,
      alert: false,
      text: `📚 ${total}件`,
      heroNum: `${total}件`,
      heroSub: '所蔵記事',
      style: 'background:#1e3a5f;color:#93c5fd',
    };
  }
  if (toolId === 'cost-tracker') {
    const unreg = rep?.details?.unregisteredModels?.length || 0;
    const fixed = rep?.metrics?.fixedMonthlyJpy ?? 0;
    return {
      isBoard: true,
      alert: unreg > 0,
      text: unreg > 0 ? `⚠️ 未設定${unreg}` : `¥${fixed.toLocaleString()}`,
      heroNum: `¥${fixed.toLocaleString()}`,
      heroSub: unreg > 0 ? `単価未設定 ${unreg}種` : '月額固定プラン',
      style: unreg > 0 ? 'background:#d97706;color:#fff;font-weight:700' : 'background:#1e293b;color:#fde68a',
    };
  }
  return {
    isBoard: false,
    alert: false,
    text: rep ? `${rep.score} (${rep.grade})` : '未実行',
    heroNum: rep ? String(rep.score) : '-',
    heroSub: rep ? `Grade ${rep.grade}` : '未実行',
    style: '',
  };
}

function renderSidebar() {
  const select = $('#projectSelect');
  select.innerHTML = state.registry.projects
    .map(p => `<option value="${esc(p.id)}" ${p.id === state.registry.activeProjectId ? 'selected' : ''}>${esc(p.name)} (${esc(p.type)})</option>`)
    .join('');

  const nav = $('#toolNav');
  const tools = state.data?.tools || [];
  const overall = state.data?.suite?.overallScore;

  let html = `
    <button class="nav-item ${state.activeView === 'overview' ? 'active' : ''}" data-view="overview">
      <span>📊 総合ダッシュボード</span>
      <span class="nav-badge">${overall !== undefined ? overall : '-'}</span>
    </button>
  `;

  for (const t of tools) {
    const rep = getReport(t.id);
    const b = getToolDisplayBadge(t.id, rep);
    const cls = b.isBoard ? 'nav-badge' : `nav-badge ${rep ? `grade-${rep.grade}` : ''}`;
    html += `
      <button class="nav-item ${state.activeView === t.id ? 'active' : ''}" data-view="${esc(t.id)}">
        <span>${esc(t.name.replace('KY ', ''))}</span>
        <span class="${cls}" ${b.style ? `style="${b.style}"` : ''}>${esc(b.text)}</span>
      </button>
    `;
  }
  nav.innerHTML = html;

  nav.querySelectorAll('.nav-item').forEach(btn => {
    btn.onclick = () => {
      state.activeView = btn.dataset.view;
      closeMobileMenu();
      renderSidebar();
      renderMain();
    };
  });

  document.querySelectorAll('[data-quick-view]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.quickView === state.activeView);
  });
}

function makeIssueKey(toolName, issue) {
  return `${toolName}|${issue.severity || 'info'}|${issue.file || ''}|${issue.line || ''}|${issue.message || ''}`;
}

function updateSelectedIssueBadge() {
  const el = $('#selectedIssueCount');
  if (el) el.textContent = String(state.selectedIssues.size);
}

function buildAiFixPromptText() {
  const proj = state.data?.project || { name: 'Project', type: 'unity-pwa' };
  const mode = $('#pbTargetAi')?.value || 'general';
  const extra = ($('#pbExtraNote')?.value || '').trim();
  const items = [...state.selectedIssues.values()];
  const isUnity = String(proj.type || '').includes('unity');

  if (items.length === 0) {
    return '（※ まだ課題がチェックされていません。「⚠️ 全ツールのErrorを一括選択」を押すか、各ツールの課題にチェックを入れてください）';
  }

  const lines = [];
  lines.push(`# 開発指示書（KY-Suite QA 修正依頼）: ${proj.name}`);
  lines.push('');
  lines.push('## 0. ミッション & プロジェクト前提');
  lines.push(`- 対象プロジェクト: **${proj.name}** (種別: \`${proj.type}\`)`);
  lines.push(`- モード: ${mode === 'codex' ? 'Codex / CLI 実装・テスト重視' : mode === 'minimal' ? '最小差分・副作用ゼロ重視' : '汎用エージェント (Antigravity / Codex / Claude)'}`);
  if (extra) lines.push(`- ユーザー追加制約: **${extra}**`);
  lines.push('');

  lines.push('## 1. 絶対厳守の制約・禁止事項 (Guardrails)');
  if (isUnity) {
    lines.push('- **Unity / WebGL 規約**: `Update()` / `FixedUpdate()` 内で `GetComponent`・LINQ・新規コレクション確保などの GC アロケーションを増やさないこと。');
    lines.push('- **Unity fake-null 対策**: `UnityEngine.Object` に対する `??` / `?.` 演算子を使わず、明示的に `== null` / `!= null` で判定すること。');
    lines.push('- **フレームレート非依存**: 移動・補間・アニメーションは `Time.deltaTime` / `Time.fixedDeltaTime` を用いること。');
    lines.push('- **Scene / Prefab 保護**: `.unity` / `.prefab` YAML を直接手編集して壊さないこと（C# コード修正を原則とする）。新規ファイル作成時は `.meta` 整合性に注意すること。');
  }
  lines.push('- **テスト改ざん禁止 (Anti-Reward-Hacking)**: テストやアサートを弱めたり削除して通すことは厳禁。必ず実装側の根本原因を修正すること。');
  lines.push('- **【最重要】ユーザー必須修正指定の厳守**: `🔥 ユーザー必須修正` マークが付いている項目は、たとえ重要度が `WARN` や `INFO` であっても **ユーザーが明示的に修正を希望した必須タスク** です。AIの独断で「軽微だから修正不要」「現状維持でよい」とスキップすることは厳禁とし、必ず修正実装すること（技術的に不可能な場合のみ明確な根拠と代替案を提示）。');
  lines.push('- **通常項目の誤検知の扱い**: 必須修正指定が無い項目が明確な静的解析の誤検知である場合のみ、根拠を報告してスキップしてよい。');
  lines.push('');

  const mustFixMap = loadLocalMustFixMap();
  const idxRep = getReport('project-indexer');
  const idxFiles = idxRep?.details?.topFiles || [];
  const idxImpacts = idxRep?.details?.recentImpacts || [];

  lines.push(`## 2. 対象課題リスト (${items.length}件)`);
  items.forEach((it, idx) => {
    const loc = it.file ? `\`${it.file}${it.line ? `:${it.line}` : ''}\`` : 'プロジェクト全体';
    const key = makeIssueKey(it.toolName, it);
    const isMust = Boolean(it.mustFix || mustFixMap[key]);
    lines.push(`### 課題 ${idx + 1}: ${isMust ? '【🔥 ユーザー必須修正・スキップ厳禁】 ' : ''}[${String(it.severity || 'warn').toUpperCase()}] ${loc}`);
    lines.push(`- 検出ツール: ${it.toolName}`);
    lines.push(`- 観測された問題 (OBSERVED): ${it.message}`);
    if (it.suggestion) lines.push(`- 推奨修正方針: ${it.suggestion}`);
    if (it.file) {
      const fMeta = idxFiles.find(f => f.file === it.file || it.file.endsWith(f.file));
      const fImp = idxImpacts.find(f => f.file === it.file || it.file.endsWith(f.file));
      if (fMeta) {
        lines.push(`- 索引メタ情報 (トークン節約): 役割=${fMeta.role} / クラス=${(fMeta.types || []).join(', ') || '-'} / 行数=${fMeta.lines}`);
      }
      if (fImp && fImp.referencedBy?.length) {
        lines.push(`- 影響範囲 (被参照 ${fImp.impactCount}件): ${fImp.referencedBy.slice(0, 6).map(r => `\`${r}\``).join(', ')}`);
      }
    }
    if (it.snippet) {
      lines.push('- 該当コード抜粋:');
      lines.push('```csharp');
      lines.push(it.snippet);
      lines.push('```');
    }
    lines.push('');
  });

  lines.push('## 3. 実行ワークフロー（この順番を厳守: PLAN -> EXPLORE -> EXECUTE -> VERIFY）');
  lines.push('1. **Phase 1: 診断とトリアージ（まだ編集しない）**');
  lines.push('   - 該当ファイルの前後コードを読み、「本物のバグ (VERIFIED)」か「誤検知 (FALSE POSITIVE)」かを1件ずつ判定する。');
  lines.push('   - 影響範囲（関連クラス・セーブデータ互換性・他モードへの波及）を3行以内で整理する。');
  lines.push('2. **Phase 2: 最小安全な修正実装**');
  lines.push('   - 本物のバグのみ、既存仕様や公開シグネチャを壊さない最小差分で修正する（無関係なリファクタリング禁止）。');
  lines.push('3. **Phase 3: 厳格な検証と証跡報告 (Definition of Done)**');
  lines.push('   - コンパイルエラー・警告0件を確認し、既存テスト（および可能なら再現テスト）を実行する。');
  lines.push('   - `node E:\\Unity\\KY-Suite\\ky.mjs run all` を再実行し、対象課題の解消と回帰（Regression）がないことを確認する。');
  lines.push('');
  lines.push('## 4. 最終報告フォーマット（必須）');
  lines.push('- **修正した課題**: ファイル名・行番号・変更理由の要約');
  lines.push('- **誤検知として触らなかった課題**: 項目名と安全である根拠');
  lines.push('- **検証証跡**: 実行したビルド/テストコマンドと結果（Pass/Fail・スコア変化）');
  lines.push('- **残存リスク / 副作用チェック**: 隣接機能への影響有無');
  return lines.join('\n');
}

function loadLocalIgnoredIssues() {
  try {
    return new Set(JSON.parse(localStorage.getItem('ky_ignored_issues_v1') || '[]'));
  } catch {
    return new Set();
  }
}

function addLocalIgnoredIssue(key) {
  const set = loadLocalIgnoredIssues();
  set.add(key);
  localStorage.setItem('ky_ignored_issues_v1', JSON.stringify([...set]));
}

function loadLocalMustFixMap() {
  try {
    return JSON.parse(localStorage.getItem('ky_must_fix_issues_v1') || '{}');
  } catch {
    return {};
  }
}

function toggleLocalMustFix(key, item) {
  const map = loadLocalMustFixMap();
  let active = false;
  if (map[key]) {
    delete map[key];
    active = false;
  } else {
    map[key] = item;
    active = true;
  }
  localStorage.setItem('ky_must_fix_issues_v1', JSON.stringify(map));
  return active;
}

function renderIssues(issues = [], toolName = '') {
  const ignored = loadLocalIgnoredIssues();
  const mustFixMap = loadLocalMustFixMap();
  const visible = issues.filter(i => !ignored.has(makeIssueKey(toolName || state.activeView, i)));
  if (!visible.length) return `<p class="muted">問題は検出されていません（または無視済み）。</p>`;
  return `<div class="issue-list">${visible.slice(0, 50).map(i => {
    const key = makeIssueKey(toolName || state.activeView, i);
    const isMustFix = Boolean(mustFixMap[key]);
    const checked = state.selectedIssues.has(key) ? 'checked' : '';
    return `
    <div class="issue-item ${esc(i.severity)}" style="${isMustFix ? 'border-color:#ef4444;box-shadow:0 0 0 1px rgba(239,68,68,0.45)' : ''}">
      <div class="row" style="align-items:flex-start;gap:8px;flex-wrap:nowrap">
        <input type="checkbox" class="issue-pick-chk" data-issue-key="${esc(key)}" data-issue-tool="${esc(toolName || state.activeView)}" data-issue-sev="${esc(i.severity || 'info')}" data-issue-file="${esc(i.file || '')}" data-issue-line="${esc(i.line || '')}" data-issue-msg="${esc(i.message || '')}" data-issue-sug="${esc(i.suggestion || '')}" data-issue-snip="${esc(i.snippet || '')}" ${checked} style="margin-top:3px;width:18px;height:18px;flex-shrink:0">
        <div style="flex:1;min-width:0">
          <div class="row space-between" style="gap:6px">
            <div class="issue-meta">
              ${isMustFix ? '<span style="background:#dc2626;color:#fff;padding:1px 6px;border-radius:999px;font-size:10px;font-weight:700">🔥 ユーザー必須修正</span> ' : ''}
              <strong class="sev-${esc(i.severity)}">[${esc(i.severity).toUpperCase()}]</strong>
              ${i.category ? `<span>${esc(i.category)}</span>` : ''}
              ${i.file ? ` · <code>${esc(i.file)}${i.line ? `:${i.line}` : ''}</code>` : ''}
            </div>
            <div class="row" style="gap:4px">
              <button type="button" class="btn btn-sm ${isMustFix ? 'btn-primary' : 'btn-ghost'}" style="padding:2px 6px;font-size:11px;${isMustFix ? 'background:#dc2626;border-color:#dc2626' : ''}" data-must-fix-key="${esc(key)}" data-issue-tool="${esc(toolName || state.activeView)}" data-issue-sev="${esc(i.severity || 'info')}" data-issue-file="${esc(i.file || '')}" data-issue-line="${esc(i.line || '')}" data-issue-msg="${esc(i.message || '')}" data-issue-sug="${esc(i.suggestion || '')}" data-issue-snip="${esc(i.snippet || '')}" title="Warn/InfoでもAIに必ず直させる">${isMustFix ? '🔥 必須修正ON' : '🔥 必須修正'}</button>
              <button type="button" class="btn btn-sm btn-ghost" style="padding:2px 6px;font-size:11px" data-ignore-issue-key="${esc(key)}" title="誤検知・意図済みの項目を無視リストに追加">🙈 無視</button>
            </div>
          </div>
          <div class="issue-msg">${esc(i.message)}</div>
          ${i.suggestion ? `<div class="issue-sug">💡 ${esc(i.suggestion)}</div>` : ''}
        </div>
      </div>
    </div>
  `;
  }).join('')}</div>`;
}

function loadLocalUserInboxOverlay() {
  try { return JSON.parse(localStorage.getItem('ky_user_inbox_v1') || '{"patches":{}}'); } catch { return { patches: {} }; }
}
function saveLocalUserInboxOverlay(ov) {
  localStorage.setItem('ky_user_inbox_v1', JSON.stringify(ov));
}
function getMergedUserInbox(rep) {
  const ov = loadLocalUserInboxOverlay();
  return (rep?.details?.messages || []).map(m => {
    const p = ov.patches[m.id];
    if (!p) return m;
    const isDone = m.status === 'done' || p.status === 'done';
    return { ...m, ...p, status: isDone ? 'done' : m.status, userReply: p.userReply || m.userReply || '' };
  });
}

function loadLocalManualChecks() {
  try { return JSON.parse(localStorage.getItem('ky_manual_release_checks_v1') || '{}'); } catch { return {}; }
}
function saveLocalManualChecks(map) {
  localStorage.setItem('ky_manual_release_checks_v1', JSON.stringify(map));
}

function renderOverview() {
  const { project, suite, tools, aiSummaryMd } = state.data;
  $('#viewTitle').textContent = `総合ダッシュボード — ${project.name}`;
  $('#viewSubtitle').textContent = state.staticMode
    ? `静的PWAモード (書き出し: ${new Date(state.staticBundle.exportedAt).toLocaleString('ja-JP')})`
    : `種別: ${project.type} | パス: ${project.root}`;

  const score = suite?.overallScore ?? '-';
  const grade = suite?.overallGrade ?? '-';

  const snapHistory = [...(state.data.snapshots || [])]
    .filter(s => typeof s.overallScore === 'number')
    .reverse()
    .slice(-10);
  if (typeof score === 'number') {
    snapHistory.push({ label: '現在', overallScore: score });
  }
  let trendSvg = '';
  if (snapHistory.length >= 2) {
    const W = 420, H = 96, pad = 16;
    const pts = snapHistory.map((p, i) => {
      const x = pad + (i / (snapHistory.length - 1)) * (W - pad * 2);
      const y = H - pad - (Math.max(0, Math.min(100, p.overallScore)) / 100) * (H - pad * 2);
      return { x: x.toFixed(1), y: y.toFixed(1), label: p.label, score: p.overallScore };
    });
    trendSvg = `
      <div class="card">
        <h3 style="margin:0 0 8px">📈 プロジェクト品質スコア推移 (${snapHistory.length}点)</h3>
        <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-width:520px;height:110px;display:block">
          <polyline fill="none" stroke="#3b82f6" stroke-width="2.5" points="${pts.map(p => `${p.x},${p.y}`).join(' ')}" />
          ${pts.map(p => `<circle cx="${p.x}" cy="${p.y}" r="4" fill="#60a5fa"><title>${esc(p.label)}: ${p.score}点</title></circle><text x="${p.x}" y="${Number(p.y) - 7}" fill="#cbd5e1" font-size="9" text-anchor="middle">${p.score}</text>`).join('')}
        </svg>
      </div>
    `;
  }

  const inboxMsgs = getMergedUserInbox(getReport('user-inbox'));
  const pendingInbox = inboxMsgs.filter(m => m.status !== 'done');
  const inboxBannerHtml = pendingInbox.length ? `
    <div class="card" style="border-color:#ec4899;background:rgba(236,72,153,0.08)">
      <div class="row space-between" style="margin-bottom:6px">
        <h3 style="margin:0">📬 AIからの連絡・お願い（未対応 ${pendingInbox.length}件）</h3>
        <button class="btn btn-sm btn-primary" data-open-tool="user-inbox">連絡箱を開く</button>
      </div>
      ${pendingInbox.slice(0, 3).map(m => `
        <div class="muted" style="font-size:13px;margin-top:4px">
          <strong style="color:#f472b6">[${esc(m.aiName)}]</strong> ${esc(m.title)} ${m.action ? `→ <strong>${esc(m.action)}</strong>` : ''}
        </div>
      `).join('')}
    </div>
  ` : '';

  let html = `
    ${inboxBannerHtml}
    <div class="card hero">
      <div class="row">
        <div class="score-circle grade-${esc(grade)}">
          <span class="num">${esc(score)}</span>
          <span class="grade">Grade ${esc(grade)}</span>
        </div>
        <div>
          <h3 style="margin:0 0 6px">プロジェクト統合品質スコア</h3>
          <p class="muted" style="margin:0">${suite ? `最終実行: ${new Date(suite.timestamp).toLocaleString('ja-JP')}` : '「全23ツール一括検証」を押して計測してください。'}</p>
        </div>
      </div>
      <div class="row">
        <button id="btnOpenPromptFromOverview" class="btn btn-primary">🤖 チェック課題からAI修正プロンプト作成</button>
        <button id="btnCopyAiMd" class="btn btn-secondary">📋 AI向けQAサマリーをコピー</button>
      </div>
    </div>
    ${trendSvg}

    <div class="grid-cards">
      ${tools.map(t => {
        const rep = getReport(t.id);
        const b = getToolDisplayBadge(t.id, rep);
        const stars = '★'.repeat(t.stars) + '☆'.repeat(5 - t.stars);
        const badgeCls = b.isBoard ? 'nav-badge' : `nav-badge ${rep ? `grade-${rep.grade}` : ''}`;
        return `
          <div class="card card-clickable" data-open-tool="${esc(t.id)}" ${b.alert ? 'style="border-color:#ef4444"' : ''}>
            <div class="row space-between">
              <strong>${esc(t.name)}</strong>
              <span class="${badgeCls}" ${b.style ? `style="${b.style}"` : ''}>${esc(b.text)}</span>
            </div>
            <div class="muted" style="font-size:11px;margin:4px 0 8px">${stars} · ${esc(t.subtitle)}</div>
            <div style="font-size:12px;min-height:36px">${rep ? esc(rep.summary) : 'タップして詳細表示'}</div>
            ${(!b.isBoard && rep) ? `<div class="muted" style="font-size:11px;margin-top:8px">Error: ${rep.issueCounts.error} / Warn: ${rep.issueCounts.warn} / Info: ${rep.issueCounts.info}</div>` : ''}
          </div>
        `;
      }).join('')}
    </div>
  `;

  if (aiSummaryMd) {
    html += `
      <div class="card">
        <h3 style="margin:0 0 8px">AI向け統合レポート (AI_QA_SUMMARY.md)</h3>
        <pre class="md-box">${esc(aiSummaryMd)}</pre>
      </div>
    `;
  }

  $('#contentArea').innerHTML = html;

  document.querySelectorAll('[data-open-tool]').forEach(el => {
    el.onclick = () => {
      state.activeView = el.dataset.openTool;
      renderSidebar();
      renderMain();
    };
  });

  const copyBtn = $('#btnCopyAiMd');
  if (copyBtn) {
    copyBtn.onclick = async () => {
      if (!aiSummaryMd) return alert('レポートがまだありません。');
      await navigator.clipboard.writeText(aiSummaryMd);
      setStatus('AI向けQAサマリーをコピーしました', false);
    };
  }
  const openPb = $('#btnOpenPromptFromOverview');
  if (openPb) {
    openPb.onclick = () => {
      $('#pbOutputText').value = buildAiFixPromptText();
      $('#promptBuilderModal').showModal();
    };
  }
}

function loadLocalAiReqOverlay() {
  try {
    return JSON.parse(localStorage.getItem('ky_ai_req_room_v1') || '{"added":[],"patches":{}}');
  } catch {
    return { added: [], patches: {} };
  }
}

function saveLocalAiReqOverlay(ov) {
  localStorage.setItem('ky_ai_req_room_v1', JSON.stringify(ov));
}

function getMergedAiRequests(rep) {
  const ov = loadLocalAiReqOverlay();
  const rank = { open: 0, adopted: 1, in_progress: 2, done: 3 };
  const base = (rep?.details?.requests || []).map(r => {
    const p = ov.patches[r.id];
    if (!p) return r;
    // サーバー側で「作業中」や「完了」へ進んでいる場合は古い端末側パッチ(採用等)で巻き戻さない
    const keepServerStatus = (rank[r.status] ?? 0) >= (rank[p.status] ?? -1);
    return {
      ...r,
      ...p,
      status: keepServerStatus ? r.status : p.status,
      userReply: r.userReply || p.userReply || '',
    };
  });
  return [...(ov.added || []), ...base];
}

function loadLocalSkillFactoryOverlay() {
  try {
    return JSON.parse(localStorage.getItem('ky_skill_factory_v1') || '{"added":[],"patches":{}}');
  } catch {
    return { added: [], patches: {} };
  }
}
function saveLocalSkillFactoryOverlay(ov) {
  localStorage.setItem('ky_skill_factory_v1', JSON.stringify(ov));
}
function getMergedSkillFactory(rep) {
  const ov = loadLocalSkillFactoryOverlay();
  const rank = { draft: 0, approved: 1, rejected: 1 };
  const base = (rep?.details?.skills || []).map(s => {
    const p = ov.patches[s.id];
    if (!p) return s;
    const keepServer = (rank[s.status] ?? 0) >= (rank[p.status] ?? -1) && s.status !== 'draft';
    return { ...s, ...p, status: keepServer ? s.status : p.status, userNote: s.userNote || p.userNote || '' };
  });
  return [...(ov.added || []), ...base];
}

function loadLocalPlaytestOverlay() {
  try {
    return JSON.parse(localStorage.getItem('ky_playtest_fb_v1') || '{"added":[],"patches":{}}');
  } catch {
    return { added: [], patches: {} };
  }
}
function saveLocalPlaytestOverlay(ov) {
  localStorage.setItem('ky_playtest_fb_v1', JSON.stringify(ov));
}
function getMergedPlaytestFeedback() {
  const ov = loadLocalPlaytestOverlay();
  const base = (state.data.playtestFeedback?.items || []).map(i => {
    const p = ov.patches[i.id];
    return p ? { ...i, ...p } : i;
  });
  return [...(ov.added || []), ...base];
}
function compressImageFileToDataUrl(file, maxW = 720, quality = 0.72) {
  return new Promise(resolve => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      try {
        const scale = Math.min(1, maxW / Math.max(1, img.width));
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        const c = document.createElement('canvas');
        c.width = w; c.height = h;
        c.getContext('2d').drawImage(img, 0, 0, w, h);
        URL.revokeObjectURL(url);
        resolve(c.toDataURL('image/jpeg', quality));
      } catch {
        URL.revokeObjectURL(url);
        resolve(null);
      }
    };
    img.onerror = () => { URL.revokeObjectURL(url); resolve(null); };
    img.src = url;
  });
}

function loadLocalCostSettings(rep) {
  const serverResets = rep?.details?.providerResets || {};
  try {
    const saved = JSON.parse(localStorage.getItem('ky_cost_settings_v1') || 'null');
    if (saved && Array.isArray(saved.selectedPlans)) {
      const mergedResets = { ...serverResets };
      for (const [k, v] of Object.entries(saved.providerResets || {})) {
        if (!mergedResets[k] || String(v) > String(mergedResets[k])) mergedResets[k] = v;
      }
      return { ...saved, providerResets: mergedResets };
    }
  } catch {}
  return {
    selectedPlans: rep?.details?.selectedPlans || ['openai-plus', 'google-ai-pro'],
    usdToJpy: rep?.details?.usdToJpy || 150,
    filterBySelected: true,
    providerResets: { ...serverResets },
  };
}
function saveLocalCostSettings(cfg) {
  localStorage.setItem('ky_cost_settings_v1', JSON.stringify(cfg));
}

function renderToolView(toolId) {
  const toolMeta = state.data.tools.find(t => t.id === toolId);
  const rep = getReport(toolId);
  $('#viewTitle').textContent = toolMeta ? toolMeta.name : toolId;
  $('#viewSubtitle').textContent = toolMeta ? toolMeta.subtitle : '';

  const heroBadge = getToolDisplayBadge(toolId, rep);
  let html = `
    <div class="card hero">
      <div class="row">
        <div class="score-circle ${heroBadge.isBoard ? '' : (rep ? `grade-${rep.grade}` : '')}" ${heroBadge.isBoard && heroBadge.alert ? 'style="border-color:#ef4444;color:#f87171"' : ''}>
          <span class="num" style="${heroBadge.isBoard ? 'font-size:18px' : ''}">${esc(heroBadge.heroNum)}</span>
          <span class="grade">${esc(heroBadge.heroSub)}</span>
        </div>
        <div>
          <h3 style="margin:0 0 6px">${esc(rep ? rep.summary : 'このツールはまだ実行されていません')}</h3>
          <p class="muted" style="margin:0">${rep ? `更新: ${new Date(rep.timestamp).toLocaleString('ja-JP')}` : ''}</p>
        </div>
      </div>
      <div class="row">
        <button id="btnRunSingle" class="btn btn-primary">
          ${state.staticMode ? '▶ スマホで検証を実行' : '▶ このツールを実行'}
        </button>
      </div>
    </div>
  `;

  if (toolId === 'game-qa' && rep?.details?.heaviestAssets?.length) {
    const cats = rep.details.assetSizeByCategory || [];
    const top10 = rep.details.heaviestAssets || [];
    html += `
      <div class="card" style="border-color:#f59e0b">
        <h3 style="margin-top:0">📦 WebGLビルド容量＆VRAM肥大化 TOP10（軽量化の優先順位）</h3>
        ${cats.length ? `
          <div class="metrics-grid" style="margin-bottom:12px">
            ${cats.map(c => `<div class="metric-box"><div class="k">${esc(c.category)}</div><div class="v">${esc(c.formatted)} <span class="muted" style="font-size:11px">(${c.sharePct}%)</span></div></div>`).join('')}
          </div>
        ` : ''}
        <div class="table-scroll">
        <table>
          <thead><tr><th>#</th><th>アセットファイル</th><th>種別</th><th>容量</th><th>推奨圧縮・軽量化アクション</th></tr></thead>
          <tbody>
            ${top10.map((a, idx) => `
              <tr>
                <td><strong>${idx + 1}</strong></td>
                <td><code>${esc(a.file)}</code></td>
                <td>${esc(a.category)}</td>
                <td class="${a.size >= 4 * 1024 * 1024 ? 'sev-warn' : ''}"><strong>${esc(a.sizeFormatted)}</strong></td>
                <td style="font-size:12px">${esc(a.advice)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>
    `;
  }

  if (toolId === 'user-inbox') {
    const msgs = getMergedUserInbox(rep);
    const pending = msgs.filter(m => m.status !== 'done').length;
    html += `
      <div class="card" style="border-color:#ec4899">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">📬 ユーザー連絡箱（AI → あなたへの確認・お願い）</h3>
          <div class="row" style="gap:6px">
            <button id="btnReloadUserInbox" class="btn btn-sm btn-primary">🔄 最新連絡を再読み込み</button>
            <button id="btnCopyUserInboxRule" class="btn btn-sm btn-secondary">📋 AI向け連絡コマンドをコピー</button>
          </div>
        </div>
        <p class="muted" style="margin-top:0">AIが開発中に「実機で確認してほしい」「仕様を選んでほしい」「パスワードを入れてほしい」など用事がある時にここへ通知します（未対応: <strong>${pending}件</strong>）。</p>
        <div class="issue-list">
          ${msgs.length ? msgs.map(m => {
            const isDone = m.status === 'done';
            const badge = isDone
              ? '<span style="background:#15803d;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">✅ 確認済</span>'
              : '<span style="background:#db2777;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">📬 要確認</span>';
            return `
              <div class="issue-item ${isDone ? 'info' : 'warn'}" style="${isDone ? 'opacity:0.78' : 'border-color:#ec4899'}">
                <div class="row space-between">
                  <div class="issue-meta">${badge} · <strong style="color:#f472b6">🤖 ${esc(m.aiName)}</strong> · 優先:${esc(m.priority)}</div>
                  <span class="muted" style="font-size:11px">${esc((m.createdAt || '').slice(0, 10))}</span>
                </div>
                <div class="issue-msg" style="margin-top:6px">${esc(m.title)}</div>
                ${m.action ? `<div class="issue-sug" style="margin-top:4px">👉 お願い: <strong>${esc(m.action)}</strong></div>` : ''}
                ${m.body ? `<div class="muted" style="font-size:12px;margin-top:4px">${esc(m.body)}</div>` : ''}
                ${m.userReply ? `<div class="issue-sug" style="margin-top:6px">💬 あなたの返信: ${esc(m.userReply)}</div>` : ''}
                ${isDone ? '' : `
                  <div class="row" style="margin-top:8px;gap:6px">
                    <button class="btn btn-sm btn-primary" data-inbox-done="${esc(m.id)}">✅ 確認・対応済にする</button>
                    <button class="btn btn-sm btn-secondary" data-inbox-reply="${esc(m.id)}">💬 返信メモ付きで完了</button>
                  </div>
                `}
              </div>
            `;
          }).join('') : '<p class="muted">現在、AIからの未確認連絡はありません。</p>'}
        </div>
      </div>
    `;
  }

  if (toolId === 'skill-factory') {
    const skills = getMergedSkillFactory(rep);
    const draftCnt = skills.filter(s => s.status === 'draft').length;
    const approvedCnt = skills.filter(s => s.status === 'approved').length;
    html += `
      <div class="card" style="border-color:#10b981">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">🏭 スキル工場（AIミス再発防止スキル審査ボード）</h3>
          <div class="row" style="gap:6px">
            <button id="btnReloadSkillFactory" class="btn btn-sm btn-primary">🔄 最新下書きを再読み込み</button>
            <button id="btnCopySkillFactoryRule" class="btn btn-sm btn-secondary">📋 AI向け提出コマンドをコピー</button>
          </div>
        </div>
        <p class="muted" style="margin-top:0">AIがやらかしたミス・手戻りを自ら再発防止スキル（<code>SKILL.md</code>）下書きとして提出する工場です。<strong>あなたが「✅ 承認してスキル化」を押したものだけ</strong>が正式スキルとして保存されます（審査待ち: <strong>${draftCnt}件</strong> / 承認済: <strong>${approvedCnt}件</strong>）。</p>
        <details style="margin-bottom:12px">
          <summary class="btn btn-primary btn-sm" style="display:inline-block;list-style:none">＋ 手動で再発防止スキル下書きを追加</summary>
          <form id="skillFactoryForm" style="margin-top:10px">
            <div class="form-grid">
              <input type="text" id="sfAiName" placeholder="学習元AI/担当 (例: Codex)" value="ユーザー">
              <input type="text" id="sfSlug" placeholder="スキルID(英小文字・任意)">
            </div>
            <div class="field"><input type="text" id="sfTitle" placeholder="タイトル (例: WebGLビルド前に公開定義チェックを必ず実行)" required></div>
            <div class="field"><textarea id="sfMistake" rows="2" placeholder="起きたミス・原因"></textarea></div>
            <div class="field"><textarea id="sfRule" rows="2" placeholder="次から必ず守る再発防止ルール" required></textarea></div>
            <div class="field"><input type="text" id="sfCheck" placeholder="確認コマンド（任意）"></div>
            <button type="submit" class="btn btn-primary btn-sm">🏭 スキル下書きを登録</button>
          </form>
        </details>
        <div class="issue-list">
          ${skills.length ? skills.map(s => {
            const stBadge = s.status === 'approved'
              ? '<span style="background:#15803d;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">✅ 承認・スキル化済</span>'
              : s.status === 'rejected'
                ? '<span style="background:#64748b;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">❌ 却下</span>'
                : '<span style="background:#d97706;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">📝 確認待ち</span>';
            return `
              <div class="issue-item ${s.status === 'approved' ? 'info' : 'warn'}" style="${s.status === 'rejected' ? 'opacity:0.65' : ''}">
                <div class="row space-between">
                  <div class="issue-meta">${stBadge} · <strong>🤖 ${esc(s.aiName)}</strong> · <code>${esc(s.slug)}</code></div>
                  <span class="muted" style="font-size:11px">${esc((s.updatedAt || '').slice(0, 10))}</span>
                </div>
                <div class="issue-msg" style="margin-top:6px">${esc(s.title)}</div>
                ${s.mistake ? `<div class="muted" style="font-size:12px;margin-top:4px">⚠️ <strong>発生したミス:</strong> ${esc(s.mistake)}</div>` : ''}
                ${s.preventionRule ? `<div class="issue-sug" style="margin-top:4px">🛡️ <strong>再発防止ルール:</strong> ${esc(s.preventionRule)}</div>` : ''}
                ${s.checkCommand ? `<div class="muted" style="font-size:12px;margin-top:4px">🔍 確認: <code>${esc(s.checkCommand)}</code></div>` : ''}
                ${s.exportedPath ? `<div class="muted" style="font-size:11px;margin-top:4px">📄 書き出し先: <code>${esc(s.exportedPath)}</code></div>` : ''}
                ${s.userNote ? `<div class="issue-sug" style="margin-top:4px">💬 ユーザーメモ: ${esc(s.userNote)}</div>` : ''}
                ${s.skillMarkdown ? `<details style="margin-top:6px"><summary class="muted" style="cursor:pointer;font-size:11px">SKILL.md プレビューを開く</summary><pre class="md-box" style="margin-top:6px;font-size:11px">${esc(s.skillMarkdown)}</pre></details>` : ''}
                <div class="row" style="margin-top:8px;gap:6px">
                  <button class="btn btn-sm btn-primary" data-sf-act="approved" data-sf-id="${esc(s.id)}">✅ 承認してスキル化</button>
                  <button class="btn btn-sm btn-ghost" data-sf-act="rejected" data-sf-id="${esc(s.id)}">❌ 却下</button>
                  <button class="btn btn-sm btn-secondary" data-sf-copy="${esc(s.id)}">📋 SKILL.mdコピー</button>
                </div>
              </div>
            `;
          }).join('') : '<p class="muted">まだスキル下書きはありません。</p>'}
        </div>
      </div>
    `;
  }

  if (toolId === 'release-readiness') {
    const manualMap = loadLocalManualChecks();
    const buildName = rep?.details?.buildName || '-';
    const checks = (rep?.details?.checks || []).map(c => {
      const mk = `${buildName}|${c.id}`;
      const ov = manualMap[mk];
      return ov ? { ...c, status: ov.status, evidence: `${ov.note || 'スマホ1タップ確認'} (${ov.device} / ${ov.at.slice(5, 16).replace('T', ' ')})` } : c;
    });
    const passed = checks.filter(c => c.status === 'pass').length;
    const failed = checks.filter(c => c.status === 'fail').length;
    const unverified = checks.filter(c => c.status === 'unverified').length;
    html += `
      <div class="card" style="border-color:#22c55e">
        <h3 style="margin-top:0">📋 公開前チェック一覧（ビルド: ${esc(buildName)}）</h3>
        <p class="muted" style="margin-top:0">「合格」「失敗」「未実施」を厳密に分離します。手動実機チェックはこの画面から1タップで合格・失敗を記録できます（自動公開は行いません）。</p>
        <div class="metrics-grid" style="margin-bottom:12px">
          <div class="metric-box"><div class="k">✅ 合格</div><div class="v" style="color:#4ade80">${passed} 件</div></div>
          <div class="metric-box"><div class="k">❌ 失敗</div><div class="v" style="color:#f87171">${failed} 件</div></div>
          <div class="metric-box"><div class="k">⬜ 未実施（要確認）</div><div class="v" style="color:#fbbf24">${unverified} 件</div></div>
        </div>
        <div class="table-scroll">
        <table>
          <thead><tr><th>状態</th><th>検査項目</th><th>対象端末</th><th>種別</th><th>根拠 / 1タップ実機記録</th></tr></thead>
          <tbody>
            ${checks.map(c => {
              const badge = c.status === 'pass'
                ? '<span style="background:#15803d;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">✅ 合格</span>'
                : c.status === 'fail'
                  ? '<span style="background:#dc2626;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">❌ 失敗</span>'
                  : '<span style="background:#b45309;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">⬜ 未実施</span>';
              const manualBtns = String(c.mode).includes('手動')
                ? `<div class="row" style="gap:4px;margin-top:4px"><button class="btn btn-sm btn-ghost" style="padding:2px 6px;font-size:11px" data-manual-check="${esc(buildName)}|${esc(c.id)}" data-check-status="pass">✅ 実機合格</button><button class="btn btn-sm btn-ghost" style="padding:2px 6px;font-size:11px" data-manual-check="${esc(buildName)}|${esc(c.id)}" data-check-status="fail">❌ 失敗記録</button></div>`
                : '';
              return `
                <tr>
                  <td>${badge}</td>
                  <td><strong>${esc(c.name)}</strong></td>
                  <td>${esc(c.device)}</td>
                  <td><code>${esc(c.mode)}</code></td>
                  <td style="font-size:12px">${esc(c.evidence)}${manualBtns}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
        </div>
      </div>
    `;
  }

  if (toolId === 'ai-request-room') {
    const reqs = getMergedAiRequests(rep);
    html += `
      <div class="card" style="border-color:#a855f7">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">💬 AI要望部屋（各AIからのKY-Suite機能追加・改善相談ボード）</h3>
          <div class="row" style="gap:6px">
            <button id="btnReloadAiReqs" class="btn btn-sm btn-primary">🔄 最新リクエストを再読み込み</button>
            <button id="btnCopyAiReqRule" class="btn btn-sm btn-secondary">📋 AI向け投稿ルールをコピー</button>
          </div>
        </div>
        <p class="muted" style="margin-top:0">Codex・Antigravity・Claude・Gemini が開発中に「KY-Suiteにこれが欲しい」「ここを直して欲しい」と思った要望を集める相談部屋です。CLI 1行でAIから自動投稿でき、スマホからも採用・実装指示ができます。</p>
        <details style="margin-bottom:12px">
          <summary class="btn btn-primary btn-sm" style="display:inline-block;list-style:none">＋ 要望・相談を投稿する</summary>
          <form id="aiReqForm" style="margin-top:10px">
            <div class="form-grid">
              <select id="reqAiName">
                <option value="ユーザー">ユーザー</option>
                <option value="Codex">Codex</option>
                <option value="Antigravity">Antigravity</option>
                <option value="Claude">Claude</option>
                <option value="Gemini">Gemini</option>
              </select>
              <select id="reqType">
                <option value="feature">機能追加 (feature)</option>
                <option value="improvement">既存改善 (improvement)</option>
                <option value="token">トークン節約 (token)</option>
                <option value="bug">バグ・誤検知報告 (bug)</option>
              </select>
              <select id="reqPriority">
                <option value="high">優先度: 高</option>
                <option value="medium" selected>優先度: 中</option>
                <option value="low">優先度: 低</option>
              </select>
            </div>
            <div class="field"><input type="text" id="reqTitle" placeholder="要望タイトル (例: ビルド時間を自動記録してほしい)" required></div>
            <div class="field"><textarea id="reqBody" rows="3" placeholder="なぜ欲しいか・どんな機能だと嬉しいか"></textarea></div>
            <button type="submit" class="btn btn-primary btn-sm">📤 要望部屋に投稿</button>
          </form>
        </details>

        <div class="issue-list">
          ${reqs.length ? reqs.map(r => {
            const sevClass = r.status === 'done' ? 'info' : r.status === 'in_progress' ? 'warn' : r.status === 'adopted' ? 'warn' : r.priority === 'high' ? 'error' : 'info';
            const stBadge = r.status === 'done'
              ? '<span style="background:#15803d;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">✅ 完了</span>'
              : r.status === 'in_progress'
                ? '<span style="background:#d97706;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">🔧 作業中</span>'
                : r.status === 'adopted'
                  ? '<span style="background:#2563eb;color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">⭐ 採用</span>'
                  : '<span style="background:#334155;color:#e2e8f0;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700">🆕 未対応</span>';
            return `
              <div class="issue-item ${sevClass}" style="${r.status === 'done' ? 'opacity:0.82' : ''}">
                <div class="row space-between" style="gap:6px">
                  <div class="issue-meta">
                    ${stBadge} · <span style="color:#c084fc;font-weight:700">🤖 ${esc(r.aiName)}</span> · <code>${esc(r.type)}</code> · 優先:${esc(r.priority)} · 👍 ${r.votes || 0}
                  </div>
                  <span class="muted" style="font-size:11px">${esc((r.updatedAt || r.createdAt || '').slice(0, 10))}</span>
                </div>
                <div class="issue-msg" style="margin-top:6px">${esc(r.title)}</div>
                ${r.body ? `<div class="muted" style="font-size:12px;margin-top:4px">${esc(r.body)}</div>` : ''}
                ${r.userReply ? `<div class="issue-sug" style="margin-top:6px">💬 進捗/対応メモ: ${esc(r.userReply)}</div>` : ''}
                <div class="row" style="margin-top:8px;gap:6px">
                  <button class="btn btn-sm btn-ghost" data-req-act="vote" data-req-id="${esc(r.id)}">👍 +1</button>
                  <button class="btn btn-sm btn-ghost" data-req-act="adopt" data-req-id="${esc(r.id)}">⭐ 採用</button>
                  <button class="btn btn-sm btn-ghost" data-req-act="in_progress" data-req-id="${esc(r.id)}">🔧 作業中</button>
                  <button class="btn btn-sm btn-ghost" data-req-act="done" data-req-id="${esc(r.id)}">✅ 完了</button>
                  <button class="btn btn-sm btn-secondary" data-req-to-ai="${esc(r.id)}" data-req-ai="${esc(r.aiName)}" data-req-title="${esc(r.title)}" data-req-body="${esc(r.body || '')}">🤖 この要望をAIへ実装指示</button>
                </div>
              </div>
            `;
          }).join('') : '<p class="muted">まだ要望はありません。</p>'}
        </div>
      </div>
    `;
  }

  if (toolId === 'project-indexer') {
    const impacts = rep?.details?.recentImpacts || [];
    const topFiles = rep?.details?.topFiles || [];
    const indexMd = rep?.details?.indexMd || '';
    html += `
      <div class="card" style="border-color:#3b82f6">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">🗂️ AIトークン節約 プロジェクト索引 (PROJECT_INDEX.md)</h3>
          <button id="btnCopyProjectIndex" class="btn btn-primary btn-sm">📋 PROJECT_INDEX.md をコピー</button>
        </div>
        <p class="muted" style="margin-top:0">Codex や Antigravity へ実装を依頼する前にこの索引を貼る（またはパスを伝える）と、全ファイル探索を省いてトークン消費を大幅に削減できます。</p>
        ${indexMd ? `<details><summary class="muted" style="cursor:pointer;font-size:12px">生成済み PROJECT_INDEX.md のプレビューを開く (${indexMd.length.toLocaleString()}文字)</summary><pre class="md-box" style="margin-top:8px">${esc(indexMd)}</pre></details>` : ''}
      </div>
      ${impacts.length ? `
      <div class="card">
        <h3 style="margin-top:0">🎯 直近変更ファイルと影響範囲マップ（Impact Analyzer）</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>直近変更ファイル</th><th>主クラス</th><th>役割</th><th>被参照数</th><th>影響を受ける主なファイル</th></tr></thead>
          <tbody>
            ${impacts.map(i => `
              <tr>
                <td><code>${esc(i.file)}</code></td>
                <td><strong>${esc(i.primarySymbol)}</strong></td>
                <td>${esc(i.role)}</td>
                <td class="${i.impactCount >= 8 ? 'sev-warn' : ''}"><strong>${i.impactCount}件</strong></td>
                <td style="font-size:12px">${i.referencedBy.length ? i.referencedBy.slice(0, 5).map(r => `<code>${esc(r.split('/').pop())}</code>`).join(', ') : '-'}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>` : ''}
      ${topFiles.length ? `
      <div class="card">
        <h3 style="margin-top:0">📑 主要スクリプト索引（行数上位 ${topFiles.length}件）</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>ファイル</th><th>行数</th><th>役割</th><th>クラス/型</th><th>主要メソッド</th></tr></thead>
          <tbody>
            ${topFiles.map(f => `
              <tr>
                <td><code>${esc(f.file)}</code></td>
                <td>${f.lines}</td>
                <td>${esc(f.role)}</td>
                <td>${esc((f.types || []).slice(0, 2).join(', ') || '-')}</td>
                <td style="font-size:12px">${esc((f.methods || []).slice(0, 4).join(', ') || '-')}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>` : ''}
    `;
  }

  if (toolId === 'tech-library') {
    const { articles, notes, categories } = getMergedLibraryData(rep);
    const favCats = categories.filter(c => c.is_favorite);
    const recs = rep?.details?.recommendedForIssues || [];
    if (recs.length) {
      html += `
        <div class="card" style="border-color:#3b82f6">
          <h3 style="margin:0 0 8px">🎯 現在のプロジェクト課題に効くおすすめ記事（自動マッチング）</h3>
          <div class="issue-list">
            ${recs.map(r => `
              <div class="issue-item info">
                <div class="issue-meta"><strong style="color:#60a5fa">${esc(r.reason)}</strong> · ${esc(r.source_name || '')}</div>
                <div class="issue-msg"><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer" style="color:#60a5fa;text-decoration:none">${esc(r.title)}</a></div>
              </div>
            `).join('')}
          </div>
        </div>
      `;
    }
    html += `
      <div class="card">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">📚 AI技術図書館（スマホ＆PC両対応・オフライン完結）</h3>
          <button id="btnExportLibJson" class="btn btn-sm btn-secondary">💾 JSON書出</button>
        </div>
        <p class="muted" style="margin-top:0">${state.staticMode ? 'スマホ単体モード：追加した記事・評価・お気に入りカテゴリ・検証ノートは端末内に永続保存されます。' : 'PCライブモード：変更はローカル SQLite (KYTechLibrary) へ直接保存されます。'}</p>

        <div style="margin-bottom:12px">
          <div style="font-size:12px;color:#f59e0b;font-weight:600;margin-bottom:6px">⭐ お気に入りカテゴリ（タップで絞り込み / ☆でピン留め）</div>
          <div class="row" style="gap:6px;margin-bottom:8px">
            <button class="btn btn-sm btn-secondary" data-lib-cat-filter="">すべて</button>
            ${favCats.length ? favCats.map(c => `
              <span class="row" style="gap:2px;background:var(--panel-2);border:1px solid #f59e0b;border-radius:8px;padding:2px 6px">
                <button class="btn btn-sm btn-ghost" style="padding:2px 6px" data-lib-cat-filter="${esc(c.name)}">${esc(c.name)} (${c.count || 0})</button>
                <button class="btn btn-sm btn-ghost" style="padding:2px 4px;color:#f59e0b" data-lib-cat-fav="${esc(c.name)}" data-next="0">★</button>
              </span>
            `).join('') : '<span class="muted" style="font-size:12px">下の「すべてのカテゴリ」から ☆ を押して登録できます</span>'}
          </div>
          <details>
            <summary class="muted" style="cursor:pointer;font-size:12px">すべてのカテゴリ (${categories.length}件) を表示・お気に入り登録</summary>
            <div class="row" style="gap:6px;margin-top:8px">
              ${categories.map(c => `
                <span class="row" style="gap:2px;background:var(--panel-2);border:1px solid var(--border);border-radius:8px;padding:2px 6px">
                  <button class="btn btn-sm btn-ghost" style="padding:2px 6px" data-lib-cat-filter="${esc(c.name)}">${esc(c.name)} (${c.count || 0})</button>
                  <button class="btn btn-sm btn-ghost" style="padding:2px 4px;color:#f59e0b" data-lib-cat-fav="${esc(c.name)}" data-next="${c.is_favorite ? '0' : '1'}">${c.is_favorite ? '★' : '☆'}</button>
                </span>
              `).join('')}
            </div>
          </details>
        </div>

        <details style="margin-bottom:12px">
          <summary class="btn btn-primary btn-sm" style="display:inline-block;list-style:none">＋ 記事URLを手動登録</summary>
          <form id="libAddArticleForm" style="margin-top:10px">
            <div class="form-grid">
              <input type="text" id="libUrl" placeholder="記事URL (https://...)" required>
              <input type="text" id="libTitle" placeholder="タイトル" required>
              <select id="libCategory">
                <option value="最新AI情報">最新AI情報</option>
                <option value="AIモデル">AIモデル</option>
                <option value="コーディングエージェント">コーディングエージェント</option>
                <option value="MCP">MCP</option>
                <option value="Unity">Unity</option>
                <option value="ゲーム開発">ゲーム開発</option>
                <option value="3Dモデリング">3Dモデリング</option>
                <option value="アニメーション">アニメーション</option>
                <option value="プログラミング">プログラミング</option>
                <option value="その他">その他</option>
              </select>
            </div>
            <div class="field"><textarea id="libSummary" rows="2" placeholder="概要・メモ"></textarea></div>
            <button type="submit" class="btn btn-primary btn-sm">図書館に保存</button>
          </form>
        </details>

        <div class="row" style="margin-bottom:10px">
          <input type="text" id="libSearchInput" placeholder="タイトル・概要・情報源で検索..." style="flex:1;min-width:180px">
          <select id="libFilterSelect">
            <option value="all">すべて (${articles.length})</option>
            <option value="fav">⭐ お気に入り</option>
            <option value="later">🔖 後で読む</option>
            <option value="high">🏆 高評価(★4+)</option>
            <option value="adopt">🚀 導入候補</option>
          </select>
        </div>

        <div id="libArticleList" class="issue-list">
          ${articles.length ? articles.map(a => `
            <div class="issue-item"
                 data-lib-text="${esc((a.title + ' ' + (a.summary || '') + ' ' + (a.source_name || '') + ' ' + (a.categories || a.category || '')).toLowerCase())}"
                 data-lib-cats="${esc(String(a.categories || a.category || 'その他'))}"
                 data-lib-fav="${a.is_favorite ? '1' : '0'}"
                 data-lib-later="${a.is_read_later ? '1' : '0'}"
                 data-lib-rate="${a.rating || 0}"
                 data-lib-adopt="${a.is_adoption_candidate ? '1' : '0'}">
              <div class="issue-meta">${esc(a.source_name || '手動登録')} · ${esc((a.published_at || '').slice(0, 10))} · ★${a.rating || 0}${a.is_favorite ? ' ⭐' : ''}${a.is_read_later ? ' 🔖' : ''}${a.is_adoption_candidate ? ' 🚀' : ''}</div>
              <div class="issue-msg"><a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer" style="color:#60a5fa;text-decoration:none">${esc(a.title)}</a></div>
              ${a.summary ? `<div class="muted" style="font-size:12px;margin-top:4px">${esc(a.summary)}</div>` : ''}
              <div class="row" style="margin-top:8px;gap:6px">
                <button class="btn btn-sm btn-ghost" data-lib-act="fav" data-id="${esc(a.id)}" data-val="${a.is_favorite ? '0' : '1'}">${a.is_favorite ? '★解除' : '⭐お気に入り'}</button>
                <button class="btn btn-sm btn-ghost" data-lib-act="later" data-id="${esc(a.id)}" data-val="${a.is_read_later ? '0' : '1'}">${a.is_read_later ? '🔖済' : '🔖後で'}</button>
                <button class="btn btn-sm btn-ghost" data-lib-act="adopt" data-id="${esc(a.id)}" data-val="${a.is_adoption_candidate ? '0' : '1'}">${a.is_adoption_candidate ? '🚀候補済' : '🚀導入候補'}</button>
                <button class="btn btn-sm btn-ghost" data-lib-act="rate5" data-id="${esc(a.id)}" data-val="5">★5</button>
              </div>
            </div>
          `).join('') : '<p class="muted">まだ記事がありません。上の「＋ 記事URLを手動登録」またはPC版「RSS収集」で記事を追加できます。</p>'}
        </div>
      </div>

      <div class="card">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">🧪 技術検証ノート (${notes.length}件)</h3>
        </div>
        <details style="margin-bottom:10px">
          <summary class="btn btn-secondary btn-sm" style="display:inline-block;list-style:none">＋ 検証ノートを記録</summary>
          <form id="libAddNoteForm" style="margin-top:10px">
            <div class="form-grid">
              <input type="text" id="noteTech" placeholder="検証した技術名" required>
              <input type="text" id="noteEnv" placeholder="環境 (例: Unity 6 / iPhone)" value="Mobile / PC">
              <input type="number" id="noteRate" placeholder="評価(1-5)" value="4" min="1" max="5">
            </div>
            <div class="field"><input type="text" id="notePurpose" placeholder="検証目的"></div>
            <div class="field"><textarea id="noteRes" rows="2" placeholder="結果・解決策・再利用時の注意点"></textarea></div>
            <button type="submit" class="btn btn-primary btn-sm">ノートを保存</button>
          </form>
        </details>
        ${notes.length ? `
        <div class="table-scroll">
        <table>
          <thead><tr><th>技術名</th><th>環境</th><th>目的 / 解決策</th><th>評価</th></tr></thead>
          <tbody>
            ${notes.map(n => `
              <tr>
                <td><strong>${esc(n.technology_name)}</strong></td>
                <td>${esc(n.environment)}</td>
                <td>${esc(n.purpose)}<div class="muted" style="font-size:12px">${esc(n.resolution)}</div></td>
                <td>★${n.rating}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>` : '<p class="muted">まだ技術検証ノートはありません。</p>'}
      </div>
    `;
  }

  if (toolId === 'visual-validator') {
    const autoDiffs = rep?.details?.autoVisualDiffs || [];
    if (autoDiffs.length) {
      html += `
        <div class="card" style="border-color:#f59e0b">
          <h3 style="margin-top:0">🔍 ビルド間 自動Visual Diff（直近2ビルドのトップ変化画面）</h3>
          <p class="muted" style="margin-top:0">${esc(autoDiffs[0].prevBuild)} → ${esc(autoDiffs[0].currBuild)} の同名スクショを自動比較し、変化が大きい上位画面を抽出しています。</p>
          <div class="table-scroll">
          <table>
            <thead><tr><th>画面ファイル</th><th>前スコア</th><th>後スコア</th><th>差分</th><th>輝度変化</th><th>変化指数</th></tr></thead>
            <tbody>
              ${autoDiffs.map(d => `
                <tr>
                  <td><code>${esc(d.file)}</code></td>
                  <td>${d.prevScore}</td>
                  <td><strong>${d.currScore}</strong></td>
                  <td class="${d.scoreDelta <= -10 ? 'sev-warn' : d.scoreDelta > 0 ? 'grade-S' : ''}">${d.scoreDelta >= 0 ? '+' : ''}${d.scoreDelta}</td>
                  <td>${d.lumDelta >= 0 ? '+' : ''}${d.lumDelta}</td>
                  <td><strong>${d.changeIndex}</strong></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }
    html += `
      <div class="card">
        <h3 style="margin-top:0">スマホ対応 Visual Inspector（オフライン画像数値化）</h3>
        <p class="muted">スマホの写真フォルダやPCからスクリーンショットを選ぶだけで、端末内で完全無料・オフラインに視覚スコアを算出します。</p>
        <div id="visualDrop" class="dropzone">タップして画像を選択（またはドロップ）<input id="visualFileInput" type="file" accept="image/*" hidden></div>
        <div id="visualResult" style="margin-top:12px"></div>
      </div>
      <div class="card">
        <h3 style="margin-top:0">🔍 変更前後 Visual Diff（視覚崩れ検知ヒートマップ）</h3>
        <p class="muted">変更前・変更後の2枚のスクショを選ぶと、ピクセル変化率・類似度スコアと差分ヒートマップ（赤＝変化箇所）を端末内で即時生成します。</p>
        <div class="form-grid">
          <label class="field"><span>変更前 (Before)</span><input type="file" id="diffBeforeInput" accept="image/*"></label>
          <label class="field"><span>変更後 (After)</span><input type="file" id="diffAfterInput" accept="image/*"></label>
        </div>
        <button id="btnRunVisualDiff" class="btn btn-primary btn-sm">🔍 差分ヒートマップを生成</button>
        <div id="visualDiffResult" style="margin-top:12px"></div>
      </div>
    `;
  }

  if (toolId === 'mobile-profiler') {
    const sessions = state.data.mobileProfiles?.sessions || [];
    const lastStress = (() => {
      try { return JSON.parse(localStorage.getItem('ky_soldier_stress_last_v1') || 'null'); } catch { return null; }
    })();
    html += `
      <div class="card" style="border-color:#f59e0b">
        <h3 style="margin-top:0">⚔️ スマホ実機 兵士数ストレステスト（限界FPS・クラッシュ危険ライン自動計測）</h3>
        <p class="muted" style="margin-top:0">Unity WebGL 実戦負荷モデル（1体あたり3 DrawCall＋スキニング＋AI索敵＋ベースWASMメモリ）で兵士数を <strong>40 → 80 → 120 → 160 → 200 → 240 → 300 → 400 → 600体</strong> と段階的に増やし、快適上限とiOS OOM/落下危険ラインを実測します。</p>
        <div class="row" style="margin-bottom:10px">
          <button id="btnRunSoldierStress" class="btn btn-primary">🔥 兵士数ストレステスト開始</button>
          <button id="btnSendStressToAi" class="btn btn-secondary" ${lastStress ? '' : 'disabled'}>🤖 この実機上限をAIへ指示</button>
        </div>
        <canvas id="stressCanvas" width="360" height="180" style="width:100%;max-width:420px;height:140px;border-radius:8px;border:1px solid var(--border);background:#0d1117;display:none;margin-bottom:10px"></canvas>
        <div id="stressResultBox">
          ${lastStress ? `
            <div class="metrics-grid" style="margin-bottom:10px">
              <div class="metric-box"><div class="k">推奨最大表示兵士数</div><div class="v">${lastStress.recommendedMax} 体</div></div>
              <div class="metric-box"><div class="k">60fps快適上限</div><div class="v">${lastStress.max60} 体</div></div>
              <div class="metric-box"><div class="k">30fps実用上限</div><div class="v">${lastStress.max30} 体</div></div>
              <div class="metric-box"><div class="k">危険/落下ライン</div><div class="v">${lastStress.dangerAt ? `${lastStress.dangerAt} 体〜` : '3000体超'}</div></div>
            </div>
            <p class="muted" style="font-size:12px;margin:0 0 8px">${esc(lastStress.device)} (${esc(lastStress.backend)}) · ${esc(lastStress.stoppedReason)}</p>
            <div class="table-scroll">
            <table>
              <thead><tr><th>兵士数</th><th>平均FPS</th><th>P95(ms)</th><th>推定メモリ</th><th>判定</th></tr></thead>
              <tbody>
                ${(lastStress.steps || []).map(st => `
                  <tr>
                    <td><strong>${st.soldiers} 体</strong></td>
                    <td class="${st.avgFps < 30 ? 'sev-error' : st.avgFps < 50 ? 'sev-warn' : 'grade-S'}"><strong>${st.avgFps}</strong></td>
                    <td>${st.p95Ms} ms</td>
                    <td>${st.memMB} MB</td>
                    <td>${esc(st.status)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
            </div>
          ` : '<p class="muted" style="margin:0">まだ計測されていません。上のボタンを押すと約10秒で実機限界を測定します。</p>'}
        </div>
      </div>
      <div class="card">
        <h3 style="margin-top:0">スマホ実機ベンチマーク計測＆送信</h3>
        <p class="muted">今開いている端末(スマホ/PC)のFPS・フレーム安定性・WebGL GPU・メモリを約2秒間計測して記録します。</p>
        <div class="row">
          <input type="text" id="mpNote" placeholder="メモ (例: iPhone15 Safari 合戦テスト)" style="flex:1;min-width:180px">
          <button id="btnRunMobileBench" class="btn btn-primary">📱 実機ベンチマーク計測</button>
        </div>
        <div id="mpLiveResult" style="margin-top:10px"></div>
      </div>
      ${sessions.length ? `
      <div class="card">
        <h3 style="margin-top:0">実機計測履歴 (${sessions.length}件)</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>日時</th><th>端末/GPU</th><th>平均FPS</th><th>最低FPS</th><th>P95(ms)</th><th>DPR</th><th>メモ</th></tr></thead>
          <tbody>
            ${sessions.map(s => `
              <tr>
                <td>${new Date(s.timestamp).toLocaleString('ja-JP')}</td>
                <td><strong>${esc(s.device)}</strong><div class="muted" style="font-size:11px">${esc(s.gpuRenderer)}</div></td>
                <td><strong>${s.avgFps}</strong></td>
                <td>${s.minFps}</td>
                <td>${s.p95FrameMs}</td>
                <td>${s.dpr}</td>
                <td>${esc(s.note)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>` : ''}
    `;
  }

  if (toolId === 'crash-log-analyzer' && rep?.details?.aiFixPrompt) {
    html += `
      <div class="card">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">AI修正プロンプト（そのままAIへ貼り付け可能）</h3>
          <button id="btnCopyFixPrompt" class="btn btn-secondary btn-sm">📋 プロンプトをコピー</button>
        </div>
        <pre class="md-box">${esc(rep.details.aiFixPrompt)}</pre>
      </div>
    `;
  }

  if (toolId === 'playtest-feedback') {
    const fbItems = getMergedPlaytestFeedback();
    html += `
      <div class="card" style="border-color:#38bdf8">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">📱 スマホ実機プレイテスト フィードバック即送信</h3>
          <button id="btnCopyFbToAi" class="btn btn-sm btn-secondary">🤖 未対応メモをAI向けコピー</button>
        </div>
        <p class="muted" style="margin-top:0">スマホでもPCでもそのまま文字入力＆スクショ添付ができます（スマホPWA時は画像を自動軽量化して端末内へ保存、PCライブ接続時はサーバー＆HANDOFF.mdへ即時保存）。</p>
        <form id="fbForm">
          <div class="form-grid">
            <select id="fbCategory">
              <option value="ai">AI挙動・戦術 (ai)</option>
              <option value="map">マップ・地形 (map)</option>
              <option value="model">3Dモデル・見た目 (model)</option>
              <option value="ui">UI・視認性 (ui)</option>
              <option value="perf">重さ・FPS (perf)</option>
              <option value="bug">バグ・不具合 (bug)</option>
            </select>
            <select id="fbSeverity">
              <option value="warn">改善希望 (Warn)</option>
              <option value="error">重大・バグ (Error)</option>
              <option value="info">アイデア・メモ (Info)</option>
            </select>
          </div>
          <div class="field"><input type="text" id="fbTitle" placeholder="タイトル (例: 騎馬AIが正面突撃ばかりで単調)" required></div>
          <div class="field"><textarea id="fbNote" rows="3" placeholder="詳細メモ（どう変えたいか・どの場面か）"></textarea></div>
          <div class="field">
            <span>📷 スクリーンショット添付（任意・スマホの写真ライブラリ/カメラ対応）</span>
            <input type="file" id="fbImage" accept="image/*">
          </div>
          <button type="submit" class="btn btn-primary">📤 フィードバックを保存・送信</button>
        </form>
      </div>
      ${fbItems.length ? `
      <div class="card">
        <h3 style="margin-top:0">フィードバック一覧 (${fbItems.length}件)</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>カテゴリ</th><th>内容・スクショ</th><th>状態</th><th>操作</th></tr></thead>
          <tbody>
            ${fbItems.map(i => `
              <tr>
                <td><code>${esc(i.category)}</code><div class="muted" style="font-size:11px">${esc(i.device || '')}</div></td>
                <td>
                  <strong>${esc(i.title)}</strong>
                  <div class="muted" style="font-size:12px">${esc(i.note)}</div>
                  ${i.imageDataUrl ? `<img src="${i.imageDataUrl}" alt="screenshot" style="max-width:180px;max-height:140px;border-radius:6px;margin-top:6px;border:1px solid var(--border);display:block">` : ''}
                  ${i.imagePath ? `<div class="muted" style="font-size:11px">📷 ${esc(i.imagePath)}</div>` : ''}
                </td>
                <td>${esc(i.status)}</td>
                <td><button class="btn btn-sm btn-ghost" data-toggle-fb="${esc(i.id)}" data-next="${i.status === 'open' ? 'resolved' : 'open'}">${i.status === 'open' ? '解決' : '再オープン'}</button></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>` : ''}
    `;
  }

  if ((toolId === 'ai-behavior-inspector' || toolId === 'map-level-analyzer') && rep?.details?.axisScores?.length) {
    html += `
      <div class="card">
        <h3 style="margin-top:0">${toolId === 'ai-behavior-inspector' ? 'AI戦術多様性 8軸スコア（単調さ診断）' : 'マップ・戦場多様性 7軸スコア（単調さ診断）'}</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>評価軸</th><th>検出数</th><th>スコア</th><th style="width:42%">充実度バー</th></tr></thead>
          <tbody>
            ${rep.details.axisScores.map(a => `
              <tr>
                <td><strong>${esc(a.label)}</strong></td>
                <td>${a.hits} (${a.uniqueTerms}語)</td>
                <td class="${a.score < 48 ? 'sev-warn' : 'grade-S'}"><strong>${a.score}/100</strong></td>
                <td><div class="bar-wrap"><div class="bar-fill" style="width:${a.score}%"></div></div></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>
    `;
    if (toolId === 'ai-behavior-inspector' && rep?.details?.weaponHeroTable?.length) {
      html += `
        <div class="card">
          <h3 style="margin-top:0">⚔️ 武器・英傑ごとのダメージ＆クールタイム自動抽出表 (${rep.details.weaponHeroTable.length}件)</h3>
          <div class="table-scroll">
          <table>
            <thead><tr><th>武器 / 英傑</th><th>威力 / 数値1</th><th>CT / 射程</th><th>補足</th><th>ファイル</th></tr></thead>
            <tbody>
              ${rep.details.weaponHeroTable.map(w => `
                <tr>
                  <td><strong>${esc(w.name)}</strong></td>
                  <td><code>${esc(w.damageOrPower)}</code></td>
                  <td><code>${esc(w.cooldownOrRange)}</code></td>
                  <td style="font-size:12px">${esc(w.extraNums || '-')}</td>
                  <td><code>${esc(w.file.split('/').pop())}</code></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }
    if (toolId === 'ai-behavior-inspector' && rep?.details?.extractedParams?.length) {
      html += `
        <div class="card">
          <h3 style="margin-top:0">📊 C#コードから抽出したAI実パラメータ数値 (${rep.details.extractedParams.length}件)</h3>
          <div class="table-scroll">
          <table>
            <thead><tr><th>スクリプト</th><th>パラメータ名</th><th>設定値</th></tr></thead>
            <tbody>
              ${rep.details.extractedParams.map(p => `
                <tr>
                  <td><code>${esc(p.file)}</code></td>
                  <td><strong>${esc(p.name)}</strong></td>
                  <td><code>${esc(p.value)}</code></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }
    if (toolId === 'map-level-analyzer' && rep?.details?.sceneStats?.length) {
      html += `
        <div class="card">
          <h3 style="margin-top:0">🗺️ シーンYAML 実測診断（高低差・配置数・大気演出）</h3>
          <div class="table-scroll">
          <table>
            <thead><tr><th>シーン</th><th>配置オブジェクト</th><th>高低差(Yレンジ)</th><th>フォグ</th><th>スカイボックス</th></tr></thead>
            <tbody>
              ${rep.details.sceneStats.map(s => `
                <tr>
                  <td><code>${esc(s.file)}</code></td>
                  <td>${s.gameObjects} 件</td>
                  <td class="${s.yRange < 3 ? 'sev-warn' : 'grade-S'}"><strong>${s.yRange} m</strong></td>
                  <td>${s.hasFog ? '✅ 有効' : '⚠️ 無効'}</td>
                  <td>${s.hasSkybox ? '✅ あり' : '⚠️ なし'}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }
  }

  if (toolId === 'text-font-checker' && rep?.details?.tmpCharset) {
    html += `
      <div class="card" style="border-color:#3b82f6">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">🔤 Unity TextMeshPro 用 全使用文字セット (${rep.details.tmpCharset.length}字)</h3>
          <button id="btnCopyTmpCharset" class="btn btn-primary btn-sm">📋 TMP文字セットをコピー</button>
        </div>
        <p class="muted" style="margin-top:0">Unity の TextMeshPro「Font Asset Creator (Custom Characters)」にそのまま貼り付けると、文字化け・□抜けゼロ＆軽量なWebGL日本語フォントを一瞬で作成できます。</p>
        <details>
          <summary class="muted" style="cursor:pointer;font-size:12px">収録文字プレビューを開く</summary>
          <pre class="md-box" style="margin-top:8px;white-space:pre-wrap;word-break:break-all">${esc(rep.details.tmpCharset)}</pre>
        </details>
      </div>
    `;
  }

  if (toolId === 'model-auditor') {
    if (rep?.details?.modelBoundsIssues?.length) {
      html += `
        <div class="card" style="border-color:#f59e0b">
          <h3 style="margin-top:0">📐 3Dモデル 原点ズレ・サイズ異常リスト (${rep.details.modelBoundsIssues.length}件)</h3>
          <div class="table-scroll">
          <table>
            <thead><tr><th>モデルファイル</th><th>minY(足元)</th><th>高さ</th><th>ポリゴン数</th><th>異常内容</th></tr></thead>
            <tbody>
              ${rep.details.modelBoundsIssues.map(m => `
                <tr>
                  <td><code>${esc(m.file)}</code></td>
                  <td>${m.minY}</td>
                  <td>${m.height}m</td>
                  <td>${m.triangles ?? '-'}</td>
                  <td class="sev-warn">${esc(m.reason)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }
    if (rep?.details?.flatMaterials?.length) {
      html += `
        <div class="card">
          <h3 style="margin-top:0">🎨 テクスチャ/法線マップ不足マテリアル一覧 (${rep.details.flatMaterials.length}件)</h3>
          <div class="table-scroll">
          <table>
            <thead><tr><th>マテリアル</th><th>アルベドTex</th><th>法線マップ</th><th>PBRスコア</th></tr></thead>
            <tbody>
              ${rep.details.flatMaterials.map(m => `
                <tr>
                  <td><code>${esc(m.file)}</code></td>
                  <td>${m.hasMainTex ? '✅' : '⚠️ 単色'}</td>
                  <td>${m.hasNormalMap ? '✅' : '⚠️ なし'}</td>
                  <td><strong>${m.pbrScore}</strong></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }
  }

  if (toolId === 'model-auditor' && rep?.details?.primitiveHotFiles?.length) {
    html += `
      <div class="card">
        <h3 style="margin-top:0">プリミティブ図形(Cube/Capsule等) 多用スクリプト上位</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>スクリプト</th><th>プリミティブ生成箇所</th></tr></thead>
          <tbody>
            ${rep.details.primitiveHotFiles.map(f => `
              <tr><td><code>${esc(f.file)}</code></td><td><strong>${f.count} 箇所</strong></td></tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>
    `;
  }

  if (toolId === 'context-manager') {
    const entries = state.data.contextStore?.entries || [];
    html += `
      <div class="card">
        <h3 style="margin-top:0">複数AI間 開発コンテキスト</h3>
        ${state.staticMode ? '<p class="muted">※ 静的PWAモードでは閲覧・コピーが可能です（新規追記はPCライブ接続時に反映）。</p>' : `
        <form id="ctxForm">
          <div class="form-grid">
            <select id="ctxType">
              <option value="handoff">申し送り (handoff)</option>
              <option value="decision">設計判断 (decision)</option>
              <option value="task">タスク (task)</option>
              <option value="bug">既知バグ (bug)</option>
              <option value="architecture">構成メモ (architecture)</option>
            </select>
            <input type="text" id="ctxAgent" placeholder="AI/担当者名" value="Antigravity">
            <input type="text" id="ctxTags" placeholder="タグ (カンマ区切り)">
          </div>
          <div class="field"><input type="text" id="ctxTitle" placeholder="タイトル" required></div>
          <div class="field"><textarea id="ctxBody" rows="3" placeholder="他のAIへ引き継ぎたい内容"></textarea></div>
          <div class="row">
            <button type="submit" class="btn btn-primary">＋ 共有コンテキストに追加</button>
            <button type="button" id="btnCopyHandoff" class="btn btn-secondary">📋 HANDOFF.md をコピー</button>
          </div>
        </form>`}
        ${state.staticMode ? '<button type="button" id="btnCopyHandoff" class="btn btn-secondary">📋 HANDOFF.md をコピー</button>' : ''}
      </div>
      <div class="card">
        <h3 style="margin-top:0">登録済みコンテキスト (${entries.length}件)</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>種別</th><th>タイトル</th><th>担当</th><th>状態</th>${state.staticMode ? '' : '<th>操作</th>'}</tr></thead>
          <tbody>
            ${entries.map(e => `
              <tr>
                <td><code>${esc(e.type)}</code></td>
                <td><strong>${esc(e.title)}</strong><div class="muted" style="font-size:12px">${esc(e.body)}</div></td>
                <td>${esc(e.agent)}</td>
                <td>${esc(e.status)}</td>
                ${state.staticMode ? '' : `<td><button class="btn btn-sm btn-ghost" data-toggle-ctx="${esc(e.id)}" data-next="${e.status === 'active' ? 'done' : 'active'}">${e.status === 'active' ? '完了' : '再開'}</button></td>`}
              </tr>
            `).join('')}
          </tbody>
        </table>
        </div>
      </div>
    `;
  }

  if (toolId === 'cost-tracker') {
    const presets = rep?.details?.pricing || state.data.pricingPresets || {};
    const planCatalog = rep?.details?.planCatalog || [];
    const cfg = loadLocalCostSettings(rep);
    const rate = Number(cfg.usdToJpy) || 150;
    const selectedSet = new Set(cfg.selectedPlans || []);
    const activePlans = planCatalog.filter(p => selectedSet.has(p.id));
    const activeProviders = new Set(activePlans.map(p => p.provider));
    const fixedMonthlyJpy = activePlans.reduce((sum, p) => sum + (p.monthlyJpy || 0), 0);

    const m = rep?.metrics;
    const records = rep?.details?.records || [];
    const resets = cfg.providerResets || {};
    const inferProv = model => presets[model]?.provider
      || (/gpt|codex|^o[0-9]/i.test(model) ? 'OpenAI' : /claude/i.test(model) ? 'Anthropic' : /gemini/i.test(model) ? 'Google' : 'Local');

    // プロバイダー別の現在サイクル集計（リセット日時以降のみカウント）
    const provStats = {};
    for (const p of ['OpenAI', 'Anthropic', 'Google', 'Local']) {
      provStats[p] = { count: 0, inTok: 0, outTok: 0, costUsd: 0, resetAt: resets[p] || null };
    }
    let cycleApiUsd = 0;
    const nowYm = new Date().toISOString().slice(0, 7);
    for (const r of records) {
      const p = inferProv(r.model || '');
      const rst = resets[p] || null;
      const inCycle = rst ? (r.timestamp || '') >= rst : (r.timestamp || '').startsWith(nowYm);
      if (inCycle && provStats[p]) {
        provStats[p].count++;
        provStats[p].inTok += Number(r.inputTokens || 0);
        provStats[p].outTok += Number(r.outputTokens || 0);
        provStats[p].costUsd += Number(r.costUsd || 0);
        cycleApiUsd += Number(r.costUsd || 0);
      }
    }

    const monthApiJpy = Math.round(cycleApiUsd * rate);
    const totalMonthJpy = fixedMonthlyJpy + monthApiJpy;
    const budgetUsd = m?.monthlyBudgetUsd ?? 30;
    const budgetJpy = Math.round(budgetUsd * rate);
    const pct = Math.min(100, budgetUsd > 0 ? Number(((cycleApiUsd / budgetUsd) * 100).toFixed(1)) : 0);

    const filteredModels = Object.entries(presets).filter(([, v]) => {
      if (!cfg.filterBySelected || activeProviders.size === 0) return true;
      return activeProviders.has(v.provider || 'Local');
    });
    const visibleProviders = ['OpenAI', 'Anthropic', 'Google', 'Local'].filter(p => !cfg.filterBySelected || activeProviders.size === 0 || activeProviders.has(p) || provStats[p].count > 0);

    const unregModels = rep?.details?.unregisteredModels || [];
    html += `
      <div class="card" style="border-color:#f59e0b">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">💴 今サイクルのAI開発コスト（固定費と仮想API換算を分離 / 1USD=${rate}円）</h3>
          <div class="row" style="gap:6px">
            <button id="btnCopyCostRule" class="btn btn-sm btn-secondary">📋 AI向けコスト記録コマンドをコピー</button>
            <button class="btn btn-sm btn-ghost" data-cost-reset="all">🔄 全AIまとめてリセット</button>
          </div>
        </div>
        <div class="metrics-grid" style="margin-bottom:12px">
          <div class="metric-box"><div class="k">月額固定プラン費（実費）</div><div class="v" style="color:#4ade80">¥${fixedMonthlyJpy.toLocaleString()}</div></div>
          <div class="metric-box"><div class="k">今サイクル仮想API換算（参考値）</div><div class="v" style="color:#fbbf24">¥${monthApiJpy.toLocaleString()} <span class="muted" style="font-size:11px">($${cycleApiUsd.toFixed(3)})</span></div></div>
          <div class="metric-box"><div class="k">単価未設定モデル</div><div class="v ${unregModels.length ? 'sev-warn' : ''}">${unregModels.length} 種</div></div>
          <div class="metric-box"><div class="k">仮想API予算消化率 (予算¥${budgetJpy.toLocaleString()})</div><div class="v">${pct}%</div></div>
        </div>
        <div class="bar-wrap"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>

      ${unregModels.length ? `
      <div class="card" style="border-color:#ef4444;background:rgba(239,68,68,0.08)">
        <h3 style="margin-top:0">⚠️ 単価未設定のモデルが記録されています（無料0円ではありません）</h3>
        <p class="muted" style="margin-top:0">対象: <strong>${esc(unregModels.join(', '))}</strong> — 0円扱いせず「単価未設定」として分離しています。下から単価を登録すると即座に再計算されます。</p>
        <form id="costSetPriceForm">
          <div class="form-grid">
            <input type="text" id="cpModel" value="${esc(unregModels[0])}" placeholder="モデル名 (例: gpt-6.3-astra)" required>
            <select id="cpProvider">
              <option value="OpenAI">OpenAI</option>
              <option value="Anthropic">Anthropic</option>
              <option value="Google">Google</option>
              <option value="Local">Local</option>
            </select>
            <input type="number" step="0.01" id="cpIn" placeholder="通常入力 $/1M" value="2.0" min="0" required>
            <input type="number" step="0.01" id="cpCachedIn" placeholder="キャッシュ入力 $/1M" value="0.25" min="0" required>
            <input type="number" step="0.01" id="cpOut" placeholder="出力 $/1M" value="8.0" min="0" required>
          </div>
          <button type="submit" class="btn btn-primary btn-sm">💾 このモデルの単価を保存</button>
        </form>
      </div>` : ''}

      <div class="card" style="border-color:#38bdf8">
        <h3 style="margin-top:0">🔄 AI別の契約更新リセット＆今サイクル消費状況</h3>
        <p class="muted" style="margin-top:0">各AIの契約更新日が来たら、該当AIの「契約更新リセット」を押すとそのAIだけ 0 からカウントし直せます（過去の履歴データは消えずに残ります）。</p>
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px">
          ${visibleProviders.map(p => {
            const st = provStats[p];
            const plansForP = activePlans.filter(pl => pl.provider === p).map(pl => pl.name).join(' / ') || '未選択';
            const jpy = Math.round(st.costUsd * rate);
            return `
              <div style="border:1px solid var(--border);border-radius:10px;padding:10px 12px;background:rgba(15,23,42,0.45)">
                <div class="row space-between" style="margin-bottom:6px">
                  <strong style="font-size:15px">${esc(p)}</strong>
                  <button class="btn btn-sm btn-primary" data-cost-reset="${esc(p)}">🔄 契約更新リセット</button>
                </div>
                <div class="muted" style="font-size:11px;margin-bottom:6px">プラン: ${esc(plansForP)}</div>
                <div style="font-size:13px">今サイクル: <strong>¥${jpy.toLocaleString()}</strong> <span class="muted">(${st.count}件)</span></div>
                <div class="muted" style="font-size:11px">Tokens: 入力 ${st.inTok.toLocaleString()} / 出力 ${st.outTok.toLocaleString()}</div>
                <div class="muted" style="font-size:11px;margin-top:4px">リセット日: ${st.resetAt ? esc(st.resetAt.slice(0, 16).replace('T', ' ')) : '今月1日〜 (未リセット)'}</div>
              </div>
            `;
          }).join('')}
        </div>
      </div>

      <div class="card">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">📋 契約プラン選択（日本円・絞り込み設定）</h3>
          <label class="row" style="gap:6px;font-size:12px;cursor:pointer">
            <input type="checkbox" id="chkCostFilterSelected" ${cfg.filterBySelected ? 'checked' : ''}>
            選択した会社のモデル単価表だけに絞り込む
          </label>
        </div>
        <p class="muted" style="margin-top:0">使っているプランにチェックを入れると、固定費の合計と下のモデル単価表が自動で絞り込まれます（例: OpenAI ChatGPT Plus ¥3,000/月）。</p>
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:8px;margin-bottom:10px">
          ${planCatalog.map(p => `
            <label style="display:flex;align-items:flex-start;gap:8px;padding:8px 10px;border:1px solid ${selectedSet.has(p.id) ? '#3b82f6' : 'var(--border)'};border-radius:8px;background:${selectedSet.has(p.id) ? 'rgba(59,130,246,0.12)' : 'transparent'};cursor:pointer;font-size:12px">
              <input type="checkbox" class="cost-plan-chk" value="${esc(p.id)}" ${selectedSet.has(p.id) ? 'checked' : ''} style="margin-top:2px">
              <div>
                <div><strong>${esc(p.provider)}</strong> · ${esc(p.name)}</div>
                <div style="color:#4ade80;font-weight:700">${p.monthlyJpy > 0 ? `¥${p.monthlyJpy.toLocaleString()} / 月` : '¥0 (無料 / 従量)'}</div>
                <div class="muted" style="font-size:11px">${esc(p.note || '')}</div>
              </div>
            </label>
          `).join('')}
        </div>
      </div>

      <div class="card">
        <h3 style="margin-top:0">📊 各AIモデルのトークン消費単価リスト（日本円目安 / ${filteredModels.length}モデル表示）</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>会社</th><th>モデル</th><th>通常入力 100万</th><th>キャッシュ入力 100万</th><th>出力 100万</th><th>用途メモ</th></tr></thead>
          <tbody>
            ${filteredModels.map(([k, v]) => {
              const inJpy = Math.round((v.inputPer1M || 0) * rate);
              const cachedRate = v.cachedInputPer1M !== undefined ? v.cachedInputPer1M : (v.inputPer1M || 0);
              const cachedJpy = Math.round(cachedRate * rate);
              const outJpy = Math.round((v.outputPer1M || 0) * rate);
              return `
                <tr>
                  <td><code>${esc(v.provider || 'Local')}</code></td>
                  <td><strong>${esc(v.label || k)}</strong><div class="muted" style="font-size:11px"><code>${esc(k)}</code></div></td>
                  <td>¥${inJpy.toLocaleString()} <span class="muted" style="font-size:11px">($${v.inputPer1M})</span></td>
                  <td>¥${cachedJpy.toLocaleString()} <span class="muted" style="font-size:11px">($${cachedRate})</span></td>
                  <td>¥${outJpy.toLocaleString()} <span class="muted" style="font-size:11px">($${v.outputPer1M})</span></td>
                  <td style="font-size:12px">${esc(v.note || '')}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
        </div>
      </div>

      ${records.length ? `
      <div class="card">
        <h3 style="margin-top:0">🧾 記録済みトークン消費履歴 (${records.length}件)</h3>
        <div class="table-scroll">
        <table>
          <thead><tr><th>日時</th><th>モデル</th><th>作業内容</th><th>入力 (内キャッシュ) / 出力</th><th>仮想API換算(円)</th></tr></thead>
          <tbody>
            ${records.slice(0, 30).map(r => {
              const p = inferProv(r.model || '');
              const rst = resets[p] || null;
              const isOld = rst && (r.timestamp || '') < rst;
              const isUnreg = r.pricingStatus === 'unregistered' || r.costUsd === null;
              const cachedStr = r.cachedInputTokens ? ` (キャッシュ ${Number(r.cachedInputTokens).toLocaleString()})` : '';
              return `
              <tr style="${isOld ? 'opacity:0.48' : ''}">
                <td style="font-size:11px">${esc((r.timestamp || '').slice(0, 16).replace('T', ' '))}${isOld ? ' <code>旧サイクル</code>' : ''}</td>
                <td><code>${esc(r.model)}</code> <span class="muted" style="font-size:10px">(${esc(p)})</span></td>
                <td>${esc(r.task)}${r.note ? `<div class="muted" style="font-size:11px">${esc(r.note)}</div>` : ''}</td>
                <td>${Number(r.inputTokens || 0).toLocaleString()}${cachedStr} / ${Number(r.outputTokens || 0).toLocaleString()}</td>
                <td>${isUnreg ? '<span style="background:#b45309;color:#fff;padding:2px 6px;border-radius:6px;font-size:11px;font-weight:700">⚠️ 単価未設定</span>' : `<strong>¥${Math.round((r.costUsd || 0) * rate).toLocaleString()}</strong>`}</td>
              </tr>
              `;
            }).join('')}
          </tbody>
        </table>
        </div>
      </div>` : ''}

      ${state.staticMode ? '' : `
      <div class="card">
        <h3 style="margin-top:0">AI使用量・コストを手動記録</h3>
        <form id="costForm">
          <div class="form-grid">
            <select id="costModel">
              ${Object.entries(presets).map(([k, v]) => `<option value="${esc(k)}">${esc(v.provider || '')} ${esc(v.label || k)}</option>`).join('')}
            </select>
            <input type="number" id="costIn" placeholder="入力トークン" value="20000" min="0">
            <input type="number" id="costOut" placeholder="出力トークン" value="5000" min="0">
            <input type="number" id="costMin" placeholder="作業時間(分)" value="15" min="0">
          </div>
          <div class="field"><input type="text" id="costTask" placeholder="作業内容" required></div>
          <button type="submit" class="btn btn-primary">＋ コストを記録</button>
        </form>
      </div>`}
    `;
  }

  if (toolId === 'asset-pipeline') {
    const candidates = rep?.details?.importCandidates || [];
    html += `
      <div class="card">
        <div class="row space-between">
          <div>
            <h3 style="margin:0 0 4px">Unity 安全取り込みステージング</h3>
            <p class="muted" style="margin:0">検証済みの新規素材を <code>Assets/KY_Imported/</code> へ安全にコピーします。</p>
          </div>
          <button id="btnImportAssets" class="btn btn-primary" ${candidates.length && !state.staticMode ? '' : 'disabled'}>📥 Unityへ取り込み (${candidates.length}件)</button>
        </div>
      </div>
    `;
  }

  if (toolId === 'game-simulator') {
    const unitWinRates = rep?.details?.unitWinRates || {};
    const playstyles = rep?.details?.campaignPlaystyles || [];
    const ov = state.simOverrides;
    html += `
      <div class="card">
        <h3 style="margin-top:0">🎛️ リアルタイム What-If バランス調整シミュレーター</h3>
        <p class="muted" style="margin-top:0">スライダーを動かして「内政・維持費・敵成長・兵種攻撃力」を変えた時の勝率変化をその場で確認し、理想のバランスをそのままAI修正プロンプトへ送れます。</p>
        <div class="form-grid" style="margin-bottom:12px">
          <label class="field"><span>内政収入倍率: <strong id="valEconMult">${ov.econMult.toFixed(2)}x</strong></span><input type="range" id="slEconMult" min="0.5" max="1.8" step="0.05" value="${ov.econMult}"></label>
          <label class="field"><span>兵士維持費倍率: <strong id="valUpkeepMult">${ov.upkeepMult.toFixed(2)}x</strong></span><input type="range" id="slUpkeepMult" min="0.5" max="1.8" step="0.05" value="${ov.upkeepMult}"></label>
          <label class="field"><span>敵勢力成長倍率: <strong id="valEnemyMult">${ov.enemyMult.toFixed(2)}x</strong></span><input type="range" id="slEnemyMult" min="0.6" max="1.6" step="0.05" value="${ov.enemyMult}"></label>
          <label class="field"><span>騎馬 攻撃力: <strong id="valCavAtk">${ov.cavAtk}</strong></span><input type="range" id="slCavAtk" min="12" max="32" step="1" value="${ov.cavAtk}"></label>
          <label class="field"><span>弓・鉄砲 基準攻撃力: <strong id="valRangedAtk">${ov.rangedAtk}</strong></span><input type="range" id="slRangedAtk" min="12" max="32" step="1" value="${ov.rangedAtk}"></label>
        </div>
        <div class="row" style="margin-bottom:12px">
          <label>試行回数 <input type="number" id="simIter" value="500" min="10" max="5000" style="width:90px"></label>
          <label>シード <input type="number" id="simSeed" value="20261214" style="width:110px"></label>
          <button id="btnRunWhatIf" class="btn btn-primary">🎛️ スライダー値で即再シミュ</button>
          <button id="btnSendBalanceToAi" class="btn btn-secondary">🤖 このバランスをAIへ指示</button>
          <button id="btnRunSim" class="btn btn-ghost">⚔️ 標準値で再実行</button>
        </div>
        ${playstyles.length ? `
          <h4 style="margin:12px 0 8px">🏯 天下統一モード プレイスタイル別勝率検証（Codexバランス調整用）</h4>
          <div class="table-scroll" style="margin-bottom:16px">
          <table>
            <thead><tr><th>プレイスタイル</th><th>試行</th><th>統一勝率</th><th>平均統一T</th><th>滅亡率</th><th>膠着率</th><th style="width:28%">勝率バー</th></tr></thead>
            <tbody>
              ${playstyles.map(p => `
                <tr>
                  <td><strong>${esc(p.name)}</strong></td>
                  <td>${p.runs}</td>
                  <td class="${p.winRate >= 88 || p.winRate <= 18 ? 'sev-warn' : 'grade-S'}"><strong>${p.winRate}%</strong></td>
                  <td>${p.avgWinTurns || '-'}</td>
                  <td>${p.defeatRate}%</td>
                  <td>${p.stallRate}%</td>
                  <td><div class="bar-wrap"><div class="bar-fill" style="width:${Math.min(100, p.winRate)}%"></div></div></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        ` : ''}
        ${Object.keys(unitWinRates).length ? `
          <h4 style="margin:12px 0 8px">⚔️ 兵種別 勝率バランス</h4>
          <div class="table-scroll">
          <table>
            <thead><tr><th>兵種</th><th>出現数</th><th>勝率</th><th style="width:40%">バランスバー</th></tr></thead>
            <tbody>
              ${Object.entries(unitWinRates).map(([id, st]) => `
                <tr>
                  <td><strong>${esc(id)}</strong></td>
                  <td>${st.appearances}</td>
                  <td>${st.winRate}%</td>
                  <td><div class="bar-wrap"><div class="bar-fill" style="width:${Math.min(100, st.winRate)}%"></div></div></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        ` : ''}
      </div>
    `;
  }

  if (toolId === 'regression-tester') {
    const snaps = state.data.snapshots || [];
    const diffs = rep?.details?.toolDiffs || [];
    const bDiff = rep?.details?.buildDiff;
    html += `
      <div class="card">
        <div class="row space-between">
          <h3 style="margin:0">スナップショット比較</h3>
          <div class="row">
            <select id="baseSnapSelect">
              ${snaps.length ? snaps.map(s => `<option value="${esc(s.id)}">${esc(s.label)} (${s.overallScore ?? '-'}点)</option>`).join('') : '<option value="">スナップショットなし</option>'}
            </select>
            <button id="btnCompareSnap" class="btn btn-primary" ${snaps.length && !state.staticMode ? '' : 'disabled'}>🔍 比較</button>
            <button id="btnSetNewBaseline" class="btn btn-secondary">📌 今の状態を新ベースラインに更新</button>
          </div>
        </div>
        ${bDiff ? `<p class="muted" style="margin-top:10px">直近ビルド差分 (${esc(bDiff.previousName)} → ${esc(bDiff.currentName)}): WASM ${esc(bDiff.deltaWasmFormatted)} / Data ${esc(bDiff.deltaDataFormatted)}</p>` : ''}
        ${diffs.length ? `
          <div class="table-scroll" style="margin-top:10px">
          <table>
            <thead><tr><th>ツール</th><th>前</th><th>後</th><th>差分</th><th>新規</th><th>解消</th></tr></thead>
            <tbody>
              ${diffs.map(d => `
                <tr>
                  <td>${esc(d.toolName)}</td>
                  <td>${d.prevScore}</td>
                  <td>${d.currScore}</td>
                  <td class="${d.scoreDelta < 0 ? 'sev-error' : d.scoreDelta > 0 ? 'grade-S' : ''}">${d.scoreDelta >= 0 ? '+' : ''}${d.scoreDelta}</td>
                  <td>+${d.addedCount}</td>
                  <td>-${d.fixedCount}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        ` : ''}
      </div>
    `;
  }

  if (rep) {
    const flatMetrics = Object.entries(rep.metrics || {}).filter(([, v]) => typeof v !== 'object' || v === null);
    if (flatMetrics.length) {
      html += `
        <div class="card">
          <h3 style="margin-top:0">計測メトリクス</h3>
          <div class="metrics-grid">
            ${flatMetrics.map(([k, v]) => `
              <div class="metric-box"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>
            `).join('')}
          </div>
        </div>
      `;
    }

    if (toolId === 'visual-validator' && rep.details?.images?.length) {
      html += `
        <div class="card">
          <h3 style="margin-top:0">解析済み画像 (${rep.details.images.length}件)</h3>
          <div class="table-scroll">
          <table>
            <thead><tr><th>ファイル</th><th>種別</th><th>解像度</th><th>サイズ</th><th>スコア</th><th>輝度/SD</th><th>図地/安全/色覚/立体</th></tr></thead>
            <tbody>
              ${rep.details.images.map(img => `
                <tr>
                  <td><code>${esc(img.file)}</code></td>
                  <td>${esc(img.source)}</td>
                  <td>${img.width}x${img.height}</td>
                  <td>${esc(img.fileSizeFormatted)}</td>
                  <td><strong>${img.visualScore ?? '-'}</strong></td>
                  <td>${img.metrics ? `${img.metrics.avgLuminance}/${img.metrics.contrastStd}` : '-'}</td>
                  <td>${img.metrics && img.metrics.figureGroundScore !== undefined ? `${img.metrics.figureGroundScore}/${img.metrics.safeAreaScore}/${img.metrics.colorblindScore}/${img.metrics.lightingDepthScore}` : '-'}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          </div>
        </div>
      `;
    }

    html += `
      <div class="card">
        <div class="row space-between" style="margin-bottom:8px">
          <h3 style="margin:0">検出された課題 (E:${rep.issueCounts.error} / W:${rep.issueCounts.warn} / I:${rep.issueCounts.info})</h3>
          <button id="btnBuildToolPrompt" class="btn btn-sm btn-secondary">🤖 選択課題でAIプロンプト作成</button>
        </div>
        ${renderIssues(rep.issues, rep.toolName)}
      </div>
    `;
  }

  $('#contentArea').innerHTML = html;
  bindToolEvents(toolId);
}

function bindToolEvents(toolId) {
  document.querySelectorAll('.issue-pick-chk').forEach(chk => {
    chk.onchange = () => {
      const key = chk.dataset.issueKey;
      if (chk.checked) {
        state.selectedIssues.set(key, {
          toolName: chk.dataset.issueTool,
          severity: chk.dataset.issueSev,
          file: chk.dataset.issueFile,
          line: chk.dataset.issueLine,
          message: chk.dataset.issueMsg,
          suggestion: chk.dataset.issueSug,
          snippet: chk.dataset.issueSnip || '',
        });
      } else {
        state.selectedIssues.delete(key);
      }
      updateSelectedIssueBadge();
    };
  });

  document.querySelectorAll('[data-must-fix-key]').forEach(btn => {
    btn.onclick = async () => {
      const key = btn.dataset.mustFixKey;
      const item = {
        key,
        toolName: btn.dataset.issueTool,
        severity: btn.dataset.issueSev,
        file: btn.dataset.issueFile,
        line: btn.dataset.issueLine,
        message: btn.dataset.issueMsg,
        suggestion: btn.dataset.issueSug,
        snippet: btn.dataset.issueSnip || '',
        mustFix: true,
      };
      const active = toggleLocalMustFix(key, item);
      if (active) state.selectedIssues.set(key, item);
      else state.selectedIssues.delete(key);
      updateSelectedIssueBadge();
      if (!state.staticMode) {
        try {
          await api('./api/issues/must-fix', {
            method: 'POST',
            body: JSON.stringify({ project: state.registry.activeProjectId, ...item }),
          });
        } catch {}
      }
      setStatus(active ? '🔥 「必須修正（スキップ厳禁）」に指定しました' : '必須修正の指定を解除しました', false);
      renderMain();
    };
  });

  document.querySelectorAll('[data-ignore-issue-key]').forEach(btn => {
    btn.onclick = async () => {
      const key = btn.dataset.ignoreIssueKey;
      addLocalIgnoredIssue(key);
      state.selectedIssues.delete(key);
      updateSelectedIssueBadge();
      if (!state.staticMode) {
        try {
          await api('./api/issues/ignore', {
            method: 'POST',
            body: JSON.stringify({ project: state.registry.activeProjectId, key }),
          });
        } catch {}
      }
      setStatus('この項目を無視リストに追加しました', false);
      renderMain();
    };
  });

  if ($('#btnBuildToolPrompt')) {
    $('#btnBuildToolPrompt').onclick = () => {
      $('#pbOutputText').value = buildAiFixPromptText();
      $('#promptBuilderModal').showModal();
    };
  }

  const runBtn = $('#btnRunSingle');
  if (runBtn) {
    runBtn.onclick = async () => {
      if (state.staticMode) {
        await runMobileStaticTool(toolId);
        return;
      }
      setStatus(`${toolId} を実行中…`, true);
      try {
        await api('./api/run', { method: 'POST', body: JSON.stringify({ toolId, project: state.registry.activeProjectId }) });
        await refreshAll();
      } catch (e) {
        setStatus(`エラー: ${e.message}`, false);
      }
    };
  }

  if (toolId === 'user-inbox') {
    if ($('#btnReloadUserInbox')) $('#btnReloadUserInbox').onclick = () => reloadStaticDataInPlace();
    if ($('#btnCopyUserInboxRule')) {
      $('#btnCopyUserInboxRule').onclick = async () => {
        const txt = 'ユーザーへ確認・実機テスト・意思決定をお願いしたい時は次のコマンドでユーザー連絡箱へ送ってください:\nnode E:\\Unity\\KY-Suite\\ky.mjs notify-user add --ai "あなたのAI名" --priority high --title "用件" --action "お願いしたい操作" --body "詳細"';
        await navigator.clipboard.writeText(txt);
        setStatus('AI向けユーザー連絡箱コマンドをコピーしました', false);
      };
    }
    document.querySelectorAll('[data-inbox-done]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.inboxDone;
        if (state.staticMode) {
          const ov = loadLocalUserInboxOverlay();
          ov.patches[id] = { ...(ov.patches[id] || {}), status: 'done' };
          saveLocalUserInboxOverlay(ov);
          setStatus('✅ 確認・対応済にしました', false);
          renderMain();
        } else {
          await api('./api/user-inbox/update', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, id, status: 'done' }) });
          await refreshAll();
        }
      };
    });
    document.querySelectorAll('[data-inbox-reply]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.inboxReply;
        const reply = prompt('AIへの返信メモを入力してください:', '');
        if (reply === null) return;
        if (state.staticMode) {
          const ov = loadLocalUserInboxOverlay();
          ov.patches[id] = { ...(ov.patches[id] || {}), status: 'done', userReply: reply };
          saveLocalUserInboxOverlay(ov);
          setStatus('💬 返信メモ付きで確認済にしました', false);
          renderMain();
        } else {
          await api('./api/user-inbox/update', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, id, status: 'done', userReply: reply }) });
          await refreshAll();
        }
      };
    });
  }

  if (toolId === 'skill-factory') {
    if ($('#btnReloadSkillFactory')) $('#btnReloadSkillFactory').onclick = () => reloadStaticDataInPlace();
    if ($('#btnCopySkillFactoryRule')) {
      $('#btnCopySkillFactoryRule').onclick = async () => {
        const txt = 'ミスや手戻りを起こしたら、同じミスを繰り返さないよう次のコマンドでスキル工場へ下書きを提出してください:\nnode E:\\Unity\\KY-Suite\\ky.mjs skill-factory add --ai "あなたのAI名" --title "再発防止タイトル" --mistake "起きたミスと原因" --rule "次から必ず守るルール" --check "確認コマンド"';
        await navigator.clipboard.writeText(txt);
        setStatus('AI向けスキル工場提出コマンドをコピーしました', false);
      };
    }
    if ($('#skillFactoryForm')) {
      $('#skillFactoryForm').onsubmit = async e => {
        e.preventDefault();
        const payload = {
          aiName: $('#sfAiName').value.trim() || 'ユーザー',
          slug: $('#sfSlug').value.trim(),
          title: $('#sfTitle').value.trim(),
          mistake: $('#sfMistake').value.trim(),
          preventionRule: $('#sfRule').value.trim(),
          checkCommand: $('#sfCheck').value.trim(),
        };
        if (state.staticMode) {
          const ov = loadLocalSkillFactoryOverlay();
          const slug = (payload.slug || payload.title).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || `skill-${Date.now().toString().slice(-4)}`;
          ov.added.unshift({
            id: 'local-skill-' + Date.now(),
            ...payload,
            slug,
            status: 'draft',
            skillMarkdown: `---\nname: ${slug}\ndescription: ${payload.title}\n---\n\n# ${payload.title}\n\n## 発生したミス\n${payload.mistake}\n\n## 再発防止ルール\n${payload.preventionRule}\n`,
            updatedAt: new Date().toISOString(),
          });
          saveLocalSkillFactoryOverlay(ov);
          setStatus('🏭 スキル下書きを端末内に登録しました', false);
          renderMain();
        } else {
          await api('./api/skill-factory/add', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, ...payload }) });
          await refreshAll();
        }
      };
    }
    document.querySelectorAll('[data-sf-act]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.sfId;
        const status = btn.dataset.sfAct;
        const note = prompt(status === 'approved' ? '承認メモ（任意・空欄OK）:' : '却下理由メモ（任意）:', '');
        if (note === null) return;
        if (state.staticMode) {
          const ov = loadLocalSkillFactoryOverlay();
          ov.patches[id] = { ...(ov.patches[id] || {}), status, userNote: note };
          saveLocalSkillFactoryOverlay(ov);
          setStatus(status === 'approved' ? '✅ 承認しました（PC同期またはCLI approveでSKILL.md書き出し可能）' : '❌ 却下しました', false);
          renderMain();
        } else {
          await api('./api/skill-factory/update', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, id, status, userNote: note }) });
          await refreshAll();
        }
      };
    });
    document.querySelectorAll('[data-sf-copy]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.sfCopy;
        const skills = getMergedSkillFactory(getReport('skill-factory'));
        const item = skills.find(s => s.id === id);
        if (!item) return;
        await navigator.clipboard.writeText(item.skillMarkdown || `# ${item.title}\n${item.preventionRule}`);
        setStatus('📋 SKILL.md の内容をコピーしました', false);
      };
    });
  }

  if (toolId === 'release-readiness') {
    document.querySelectorAll('[data-manual-check]').forEach(btn => {
      btn.onclick = () => {
        const key = btn.dataset.manualCheck;
        const status = btn.dataset.checkStatus;
        const note = prompt(status === 'pass' ? '確認メモ（任意・空欄OK）:' : '失敗した状況メモを入力してください:', status === 'pass' ? '実機確認OK' : '');
        if (note === null) return;
        const map = loadLocalManualChecks();
        const dev = /iPhone|iPad/i.test(navigator.userAgent) ? 'iPhone実機' : /Android/i.test(navigator.userAgent) ? 'Android実機' : 'PCブラウザ';
        map[key] = { status, note, device: dev, at: new Date().toISOString() };
        saveLocalManualChecks(map);
        setStatus(status === 'pass' ? '✅ 実機合格を記録しました' : '❌ 失敗を記録しました', false);
        renderMain();
      };
    });
  }

  if (toolId === 'ai-request-room') {
    if ($('#btnReloadAiReqs')) {
      $('#btnReloadAiReqs').onclick = async () => {
        await reloadStaticDataInPlace();
      };
    }
    if ($('#btnCopyAiReqRule')) {
      $('#btnCopyAiReqRule').onclick = async () => {
        const txt = '開発中に「KY-Suite にこんな機能が欲しい」「この検知を改善してほしい」と気づいた場合は、次のコマンドでAI要望部屋へ投稿してください:\nnode E:\\Unity\\KY-Suite\\ky.mjs request add --ai "あなたのAI名" --type feature --priority high --title "要望タイトル" --body "詳細と理由"';
        await navigator.clipboard.writeText(txt);
        setStatus('AI向け要望部屋投稿ルールをコピーしました', false);
      };
    }
    if ($('#aiReqForm')) {
      $('#aiReqForm').onsubmit = async e => {
        e.preventDefault();
        const payload = {
          aiName: $('#reqAiName').value,
          type: $('#reqType').value,
          priority: $('#reqPriority').value,
          title: $('#reqTitle').value.trim(),
          body: $('#reqBody').value.trim(),
          project: state.registry.activeProjectId || 'All',
        };
        if (state.staticMode) {
          const ov = loadLocalAiReqOverlay();
          ov.added.unshift({
            id: 'req-local-' + Date.now(),
            status: 'open',
            votes: 1,
            createdAt: new Date().toISOString(),
            ...payload,
          });
          saveLocalAiReqOverlay(ov);
          setStatus('スマホ端末内の要望部屋に投稿しました', false);
          renderMain();
        } else {
          setStatus('要望部屋へ投稿中…', true);
          await api('./api/ai-requests/add', { method: 'POST', body: JSON.stringify(payload) });
          await refreshAll();
        }
      };
    }
    document.querySelectorAll('[data-req-act]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.reqId;
        const act = btn.dataset.reqAct;
        const patch = act === 'vote' ? { voteDelta: 1 }
          : act === 'adopt' ? { status: 'adopted' }
          : act === 'in_progress' ? { status: 'in_progress' }
          : { status: 'done' };
        if (state.staticMode || String(id).startsWith('req-local-')) {
          const ov = loadLocalAiReqOverlay();
          const localItem = ov.added.find(x => x.id === id);
          if (localItem) {
            if (patch.voteDelta) localItem.votes = (localItem.votes || 0) + 1;
            if (patch.status) localItem.status = patch.status;
          } else {
            const cur = ov.patches[id] || {};
            if (patch.voteDelta) cur.votes = (cur.votes || 1) + 1;
            if (patch.status) cur.status = patch.status;
            ov.patches[id] = cur;
          }
          saveLocalAiReqOverlay(ov);
          setStatus('要望ステータスを更新しました', false);
          renderMain();
        } else {
          await api('./api/ai-requests/update', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, id, ...patch }) });
          await refreshAll();
        }
      };
    });
    document.querySelectorAll('[data-req-to-ai]').forEach(btn => {
      btn.onclick = () => {
        const key = `KY AI Request Room|warn|KY-Suite|0|${btn.dataset.reqId}`;
        state.selectedIssues.set(key, {
          toolName: `KY AI Request Room (${btn.dataset.reqAi}からの要望)`,
          severity: 'warn',
          file: 'E:\\Unity\\KY-Suite',
          line: '',
          message: btn.dataset.reqTitle,
          suggestion: btn.dataset.reqBody || 'この要望を KY-Suite へローカル・無料で実装してください。',
          snippet: '',
        });
        updateSelectedIssueBadge();
        $('#pbOutputText').value = buildAiFixPromptText();
        $('#promptBuilderModal').showModal();
      };
    });
  }

  if (toolId === 'project-indexer' && $('#btnCopyProjectIndex')) {
    $('#btnCopyProjectIndex').onclick = async () => {
      const rep = getReport('project-indexer');
      const md = rep?.details?.indexMd || '';
      if (!md) return alert('PROJECT_INDEX.md がまだ生成されていません。');
      await navigator.clipboard.writeText(md);
      setStatus('PROJECT_INDEX.md をコピーしました（Codexへそのまま貼れます）', false);
    };
  }

  if (toolId === 'tech-library') {
    let selectedCat = '';
    const applyLibFilter = () => {
      const q = ($('#libSearchInput')?.value || '').trim().toLowerCase();
      const flt = $('#libFilterSelect')?.value || 'all';
      document.querySelectorAll('#libArticleList [data-lib-text]').forEach(el => {
        const textOk = !q || el.dataset.libText.includes(q);
        const catOk = !selectedCat || (el.dataset.libCats || '').split(',').map(s => s.trim()).includes(selectedCat);
        const fltOk = flt === 'all'
          || (flt === 'fav' && el.dataset.libFav === '1')
          || (flt === 'later' && el.dataset.libLater === '1')
          || (flt === 'high' && Number(el.dataset.libRate) >= 4)
          || (flt === 'adopt' && el.dataset.libAdopt === '1');
        el.style.display = textOk && catOk && fltOk ? '' : 'none';
      });
    };
    if ($('#libSearchInput')) $('#libSearchInput').oninput = applyLibFilter;
    if ($('#libFilterSelect')) $('#libFilterSelect').onchange = applyLibFilter;

    document.querySelectorAll('[data-lib-cat-filter]').forEach(btn => {
      btn.onclick = () => {
        selectedCat = btn.dataset.libCatFilter || '';
        applyLibFilter();
        setStatus(selectedCat ? `カテゴリ「${selectedCat}」で絞り込み中` : 'すべてのカテゴリを表示中', false);
      };
    });

    document.querySelectorAll('[data-lib-cat-fav]').forEach(btn => {
      btn.onclick = () => {
        const catName = btn.dataset.libCatFav;
        const nextFav = btn.dataset.next === '1';
        const ov = loadLocalLibOverlay();
        ov.favCategories[catName] = nextFav;
        saveLocalLibOverlay(ov);
        setStatus(nextFav ? `⭐「${catName}」をお気に入りカテゴリに追加` : `「${catName}」のお気に入りを解除`, false);
        renderMain();
      };
    });

    if ($('#libAddArticleForm')) {
      $('#libAddArticleForm').onsubmit = async e => {
        e.preventDefault();
        const payload = {
          url: $('#libUrl').value.trim(),
          title: $('#libTitle').value.trim(),
          category: $('#libCategory').value,
          summary: $('#libSummary').value.trim(),
        };
        if (state.staticMode) {
          const ov = loadLocalLibOverlay();
          ov.articles.unshift({
            id: 'local-' + Date.now(),
            source_name: 'スマホ手動登録',
            published_at: new Date().toISOString(),
            rating: 0,
            is_favorite: 0,
            is_read_later: 0,
            is_adoption_candidate: 0,
            ...payload,
          });
          saveLocalLibOverlay(ov);
          setStatus('スマホ端末内に記事を保存しました', false);
          renderMain();
        } else {
          setStatus('SQLiteへ記事を登録中…', true);
          await api('./api/library/add-article', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, ...payload }) });
          await refreshAll();
        }
      };
    }

    if ($('#libAddNoteForm')) {
      $('#libAddNoteForm').onsubmit = async e => {
        e.preventDefault();
        const payload = {
          technology_name: $('#noteTech').value.trim(),
          environment: $('#noteEnv').value.trim(),
          purpose: $('#notePurpose').value.trim(),
          resolution: $('#noteRes').value.trim(),
          rating: Number($('#noteRate').value || 4),
        };
        if (state.staticMode) {
          const ov = loadLocalLibOverlay();
          ov.notes.unshift({ id: 'lnote-' + Date.now(), verified_at: new Date().toISOString(), ...payload });
          saveLocalLibOverlay(ov);
          setStatus('スマホ端末内に検証ノートを保存しました', false);
          renderMain();
        } else {
          setStatus('SQLiteへ検証ノートを保存中…', true);
          await api('./api/library/add-note', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, ...payload }) });
          await refreshAll();
        }
      };
    }

    document.querySelectorAll('[data-lib-act]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.id;
        const act = btn.dataset.libAct;
        const val = btn.dataset.val;
        const patch = act === 'fav' ? { is_favorite: val === '1' ? 1 : 0 }
          : act === 'later' ? { is_read_later: val === '1' ? 1 : 0 }
          : act === 'adopt' ? { is_adoption_candidate: val === '1' ? 1 : 0 }
          : { rating: Number(val) };

        if (state.staticMode || String(id).startsWith('local-')) {
          const ov = loadLocalLibOverlay();
          const localArt = ov.articles.find(a => String(a.id) === String(id));
          if (localArt) Object.assign(localArt, patch);
          else ov.evals[String(id)] = { ...(ov.evals[String(id)] || {}), ...patch };
          saveLocalLibOverlay(ov);
          setStatus('評価を保存しました', false);
          renderMain();
        } else {
          await api('./api/library/eval', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, articleId: Number(id), ...patch }) });
          await refreshAll();
        }
      };
    });

    if ($('#btnExportLibJson')) {
      $('#btnExportLibJson').onclick = () => {
        const rep = getReport('tech-library');
        const merged = getMergedLibraryData(rep);
        const blob = new Blob([JSON.stringify(merged, null, 2)], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `ky-tech-library-${new Date().toISOString().slice(0, 10)}.json`;
        a.click();
      };
    }
  }

  if (toolId === 'visual-validator') {
    const drop = $('#visualDrop');
    const fileInput = $('#visualFileInput');
    const handleFile = file => {
      if (!file) return;
      const img = new Image();
      img.onload = () => {
        const w = Math.min(320, img.width);
        const h = Math.max(1, Math.round((img.height / img.width) * w));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, w, h);
        const { data } = ctx.getImageData(0, 0, w, h);
        let sumL = 0, sumLSq = 0, sumS = 0, sumEdge = 0;
        const n = w * h;
        for (let i = 0; i < n; i++) {
          const r = data[i * 4], g = data[i * 4 + 1], b = data[i * 4 + 2];
          const l = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
          sumL += l; sumLSq += l * l;
          const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
          sumS += mx === 0 ? 0 : (mx - mn) / mx;
          if (i + 1 < n) {
            const l2 = (0.2126 * data[(i + 1) * 4] + 0.7152 * data[(i + 1) * 4 + 1] + 0.0722 * data[(i + 1) * 4 + 2]) / 255;
            sumEdge += Math.abs(l - l2);
          }
        }
        const avgL = sumL / n;
        const std = Math.sqrt(Math.max(0, sumLSq / n - avgL * avgL));
        const avgS = sumS / n;
        const edge = sumEdge / n;
        let score = 100;
        if (avgL < 0.14 || avgL > 0.86) score -= 20;
        if (std < 0.09) score -= 25;
        if (avgS > 0.85) score -= 12;
        if (edge < 0.02 || edge > 0.35) score -= 12;
        $('#visualResult').innerHTML = `
          <div class="metrics-grid">
            <div class="metric-box"><div class="k">視覚スコア</div><div class="v">${Math.max(0, Math.round(score))} / 100</div></div>
            <div class="metric-box"><div class="k">解像度</div><div class="v">${img.width}x${img.height}</div></div>
            <div class="metric-box"><div class="k">平均輝度</div><div class="v">${avgL.toFixed(3)}</div></div>
            <div class="metric-box"><div class="k">コントラスト(SD)</div><div class="v">${std.toFixed(3)}</div></div>
            <div class="metric-box"><div class="k">平均彩度</div><div class="v">${avgS.toFixed(3)}</div></div>
            <div class="metric-box"><div class="k">エッジ密度</div><div class="v">${edge.toFixed(3)}</div></div>
          </div>
        `;
      };
      img.src = URL.createObjectURL(file);
    };
    drop.onclick = () => fileInput.click();
    fileInput.onchange = e => handleFile(e.target.files[0]);
    drop.ondragover = e => e.preventDefault();
    drop.ondrop = e => { e.preventDefault(); handleFile(e.dataTransfer.files[0]); };

    if ($('#btnRunVisualDiff')) {
      $('#btnRunVisualDiff').onclick = async () => {
        const f1 = $('#diffBeforeInput')?.files?.[0];
        const f2 = $('#diffAfterInput')?.files?.[0];
        if (!f1 || !f2) return alert('変更前(Before)と変更後(After)の両方の画像を選んでください。');
        const loadImg = file => new Promise((res, rej) => {
          const im = new Image();
          im.onload = () => res(im);
          im.onerror = rej;
          im.src = URL.createObjectURL(file);
        });
        const [img1, img2] = await Promise.all([loadImg(f1), loadImg(f2)]);
        const w = 320, h = Math.max(1, Math.round((img1.height / img1.width) * w));
        const c1 = document.createElement('canvas'); c1.width = w; c1.height = h;
        const c2 = document.createElement('canvas'); c2.width = w; c2.height = h;
        const cd = document.createElement('canvas'); cd.width = w; cd.height = h;
        c1.getContext('2d').drawImage(img1, 0, 0, w, h);
        c2.getContext('2d').drawImage(img2, 0, 0, w, h);
        const d1 = c1.getContext('2d').getImageData(0, 0, w, h).data;
        const d2 = c2.getContext('2d').getImageData(0, 0, w, h).data;
        const outCtx = cd.getContext('2d');
        const outImg = outCtx.createImageData(w, h);
        let changed = 0, sumDiff = 0;
        const n = w * h;
        for (let i = 0; i < n; i++) {
          const idx = i * 4;
          const diff = (Math.abs(d1[idx] - d2[idx]) + Math.abs(d1[idx + 1] - d2[idx + 1]) + Math.abs(d1[idx + 2] - d2[idx + 2])) / 3;
          sumDiff += diff / 255;
          if (diff > 22) {
            changed++;
            outImg.data[idx] = 239; outImg.data[idx + 1] = 68; outImg.data[idx + 2] = 68; outImg.data[idx + 3] = 255;
          } else {
            const g = Math.round((d2[idx] + d2[idx + 1] + d2[idx + 2]) / 6);
            outImg.data[idx] = g; outImg.data[idx + 1] = g; outImg.data[idx + 2] = g; outImg.data[idx + 3] = 255;
          }
        }
        outCtx.putImageData(outImg, 0, 0);
        const changePct = ((changed / n) * 100).toFixed(2);
        const similarity = Math.max(0, (100 - (sumDiff / n) * 100)).toFixed(1);
        $('#visualDiffResult').innerHTML = `
          <div class="metrics-grid" style="margin-bottom:10px">
            <div class="metric-box"><div class="k">類似度スコア</div><div class="v">${similarity}%</div></div>
            <div class="metric-box"><div class="k">ピクセル変化率</div><div class="v">${changePct}%</div></div>
          </div>
        `;
        cd.style.maxWidth = '100%';
        cd.style.borderRadius = '8px';
        cd.style.border = '1px solid var(--border)';
        $('#visualDiffResult').appendChild(cd);
      };
    }
  }

  if (toolId === 'context-manager') {
    const copyBtn = $('#btnCopyHandoff');
    if (copyBtn) {
      copyBtn.onclick = async () => {
        await navigator.clipboard.writeText(state.data.handoffMd || '');
        setStatus('HANDOFF.md をコピーしました', false);
      };
    }
    const form = $('#ctxForm');
    if (form) {
      form.onsubmit = async e => {
        e.preventDefault();
        setStatus('コンテキスト登録中…', true);
        await api('./api/context/add', {
          method: 'POST',
          body: JSON.stringify({
            project: state.registry.activeProjectId,
            type: $('#ctxType').value,
            agent: $('#ctxAgent').value,
            tags: $('#ctxTags').value,
            title: $('#ctxTitle').value,
            body: $('#ctxBody').value,
          }),
        });
        await refreshAll();
      };
    }
    document.querySelectorAll('[data-toggle-ctx]').forEach(btn => {
      btn.onclick = async () => {
        await api('./api/context/status', {
          method: 'POST',
          body: JSON.stringify({ project: state.registry.activeProjectId, id: btn.dataset.toggleCtx, status: btn.dataset.next }),
        });
        await refreshAll();
      };
    });
  }

  if (toolId === 'cost-tracker') {
    if ($('#btnCopyCostRule')) {
      $('#btnCopyCostRule').onclick = async () => {
        const txt = '作業完了時は必ずコストトラッカーへ使用モデルとトークン数を記録してください:\nnode E:\\Unity\\KY-Suite\\ky.mjs cost add --model gpt-5.2-codex --in 50000 --out 12000 --task "作業内容"';
        await navigator.clipboard.writeText(txt);
        setStatus('📋 AI向けコスト記録コマンドをコピーしました', false);
      };
    }
    const syncPlans = async () => {
      const rep = getReport('cost-tracker');
      const cfg = loadLocalCostSettings(rep);
      cfg.selectedPlans = Array.from(document.querySelectorAll('.cost-plan-chk:checked')).map(el => el.value);
      cfg.filterBySelected = Boolean($('#chkCostFilterSelected')?.checked);
      saveLocalCostSettings(cfg);
      if (!state.staticMode) {
        try {
          await api('./api/cost/plans', {
            method: 'POST',
            body: JSON.stringify({ project: state.registry.activeProjectId, selectedPlans: cfg.selectedPlans, usdToJpy: cfg.usdToJpy }),
          });
        } catch {}
      }
      renderMain();
    };
    document.querySelectorAll('.cost-plan-chk').forEach(chk => { chk.onchange = syncPlans; });
    if ($('#chkCostFilterSelected')) $('#chkCostFilterSelected').onchange = syncPlans;
    if ($('#costSetPriceForm')) {
      $('#costSetPriceForm').onsubmit = async e => {
        e.preventDefault();
        const payload = {
          project: state.registry.activeProjectId,
          model: $('#cpModel').value.trim(),
          provider: $('#cpProvider').value,
          inputPer1M: Number($('#cpIn').value),
          cachedInputPer1M: Number($('#cpCachedIn').value),
          outputPer1M: Number($('#cpOut').value),
        };
        if (state.staticMode) {
          const cmd = `node E:\\Unity\\KY-Suite\\ky.mjs cost set-price --model ${payload.model} --provider ${payload.provider} --in ${payload.inputPer1M} --cached-in ${payload.cachedInputPer1M} --out ${payload.outputPer1M}`;
          try { await navigator.clipboard.writeText(cmd); } catch {}
          setStatus(`📋 PC同期用コマンドをコピーしました: ${payload.model}`, false);
        } else {
          await api('./api/cost/set-price', { method: 'POST', body: JSON.stringify(payload) });
          await refreshAll();
        }
      };
    }
    document.querySelectorAll('[data-cost-reset]').forEach(btn => {
      btn.onclick = async () => {
        const provider = btn.dataset.costReset;
        const label = provider === 'all' ? '全AI' : provider;
        if (!confirm(`${label} の契約更新リセットを実行しますか？\n（この時点から 0 円・0 tokens でカウントし直します。過去履歴は残ります）`)) return;
        const rep = getReport('cost-tracker');
        const cfg = loadLocalCostSettings(rep);
        const now = new Date().toISOString();
        cfg.providerResets = { ...(cfg.providerResets || {}) };
        const targets = provider === 'all' ? ['OpenAI', 'Anthropic', 'Google', 'Local'] : [provider];
        for (const p of targets) cfg.providerResets[p] = now;
        saveLocalCostSettings(cfg);
        if (!state.staticMode) {
          try {
            await api('./api/cost/reset', {
              method: 'POST',
              body: JSON.stringify({ project: state.registry.activeProjectId, provider }),
            });
            await refreshAll();
            return;
          } catch {}
        }
        setStatus(`🔄 ${label} を契約更新リセットしました（ここから0円カウント開始）`, false);
        renderMain();
      };
    });
  }

  if (toolId === 'cost-tracker' && $('#costForm')) {
    $('#costForm').onsubmit = async e => {
      e.preventDefault();
      setStatus('コスト記録中…', true);
      await api('./api/cost/add', {
        method: 'POST',
        body: JSON.stringify({
          project: state.registry.activeProjectId,
          model: $('#costModel').value,
          inputTokens: Number($('#costIn').value),
          outputTokens: Number($('#costOut').value),
          durationMin: Number($('#costMin').value),
          task: $('#costTask').value,
        }),
      });
      await refreshAll();
    };
  }

  if (toolId === 'asset-pipeline' && $('#btnImportAssets') && !state.staticMode) {
    $('#btnImportAssets').onclick = async () => {
      setStatus('Unityへアセット取り込み中…', true);
      await api('./api/run', {
        method: 'POST',
        body: JSON.stringify({ toolId: 'asset-pipeline', project: state.registry.activeProjectId, options: { executeImport: true } }),
      });
      await refreshAll();
    };
  }

  if (toolId === 'game-simulator') {
    const bindSlider = (id, labelId, key, fmt) => {
      const el = $(id);
      if (!el) return;
      el.oninput = () => {
        state.simOverrides[key] = Number(el.value);
        if ($(labelId)) $(labelId).textContent = fmt(state.simOverrides[key]);
      };
    };
    bindSlider('#slEconMult', '#valEconMult', 'econMult', v => `${v.toFixed(2)}x`);
    bindSlider('#slUpkeepMult', '#valUpkeepMult', 'upkeepMult', v => `${v.toFixed(2)}x`);
    bindSlider('#slEnemyMult', '#valEnemyMult', 'enemyMult', v => `${v.toFixed(2)}x`);
    bindSlider('#slCavAtk', '#valCavAtk', 'cavAtk', v => String(v));
    bindSlider('#slRangedAtk', '#valRangedAtk', 'rangedAtk', v => String(v));

    if ($('#btnRunWhatIf')) {
      $('#btnRunWhatIf').onclick = () => {
        const iterations = Number($('#simIter').value || 500);
        const seed = Number($('#simSeed').value || 20261214);
        setStatus(`What-If バランスで ${iterations}戦 + 6戦法シミュ実行中…`, true);
        const rep = runBrowserBattleSimulator(iterations, seed, 400, state.simOverrides);
        updateInMemoryReport(rep);
        renderSidebar();
        renderMain();
        setStatus(`What-If 検証完了 (${rep.metrics.elapsedMs}ms)`, false);
      };
    }

    if ($('#btnSendBalanceToAi')) {
      $('#btnSendBalanceToAi').onclick = () => {
        const ov = state.simOverrides;
        const rep = getReport('game-simulator');
        const stylesText = (rep?.details?.campaignPlaystyles || [])
          .map(p => `${p.name}: 勝率${p.winRate}% (平均${p.avgWinTurns || '-'}T)`)
          .join(' / ');
        const unitsText = Object.entries(rep?.details?.unitWinRates || {})
          .map(([id, st]) => `${id}:${st.winRate}%`)
          .join(', ');
        const key = 'KY Game Simulator|warn|BalanceTuning|0|WhatIfTarget';
        state.selectedIssues.set(key, {
          toolName: 'KY Game Simulator (What-If目標バランス)',
          severity: 'warn',
          file: 'Campaign & Unit Balance Config',
          line: '',
          message: `目標バランス倍率: 内政収入=${ov.econMult.toFixed(2)}x, 兵士維持費=${ov.upkeepMult.toFixed(2)}x, 敵成長=${ov.enemyMult.toFixed(2)}x, 騎馬攻撃力=${ov.cavAtk}, 弓鉄砲基準攻撃力=${ov.rangedAtk}`,
          suggestion: `この設定でのシミュ結果 => [${stylesText || '未計測'}] / 兵種勝率 [${unitsText || '未計測'}]。実ゲームの定数テーブルへ段階的に反映し、勝率が極端に偏らないか検証してください。`,
          snippet: '',
        });
        updateSelectedIssueBadge();
        $('#pbOutputText').value = buildAiFixPromptText();
        $('#promptBuilderModal').showModal();
      };
    }

    if ($('#btnRunSim')) {
      $('#btnRunSim').onclick = async () => {
        const iterations = Number($('#simIter').value || 500);
        const seed = Number($('#simSeed').value || 20261214);
        state.simOverrides = { econMult: 1.0, upkeepMult: 1.0, enemyMult: 1.0, cavAtk: 20, rangedAtk: 19 };
        if (state.staticMode) {
          setStatus(`スマホ内で ${iterations} 戦シミュレーション中…`, true);
          const rep = runBrowserBattleSimulator(iterations, seed, 400, state.simOverrides);
          updateInMemoryReport(rep);
          renderSidebar();
          renderMain();
          setStatus(`スマホ自動プレイ完了 (${rep.metrics.elapsedMs}ms)`, false);
          return;
        }
        setStatus('大量自動プレイ実行中…', true);
        await api('./api/run', {
          method: 'POST',
          body: JSON.stringify({
            toolId: 'game-simulator',
            project: state.registry.activeProjectId,
            options: { iterations, seed },
          }),
        });
        await refreshAll();
      };
    }
  }

  if (toolId === 'text-font-checker' && $('#btnCopyTmpCharset')) {
    $('#btnCopyTmpCharset').onclick = async () => {
      const rep = getReport('text-font-checker');
      const cs = rep?.details?.tmpCharset || '';
      if (!cs) return;
      await navigator.clipboard.writeText(cs);
      setStatus(`TMP用 全使用文字セット (${cs.length}字) をコピーしました`, false);
    };
  }

  if (toolId === 'regression-tester') {
    if ($('#btnSetNewBaseline')) {
      $('#btnSetNewBaseline').onclick = async () => {
        const label = 'baseline-' + new Date().toISOString().slice(0, 10);
        if (state.staticMode) {
          const snap = { id: new Date().toISOString().slice(0, 19) + '_' + label, label, overallScore: state.data?.suite?.overallScore ?? 0 };
          if (!state.data.snapshots) state.data.snapshots = [];
          state.data.snapshots.unshift(snap);
          localStorage.setItem('ky_mobile_snapshots_v1', JSON.stringify(state.data.snapshots.slice(0, 20)));
          setStatus(`スマホ内で "${label}" を新ベースラインとして記録しました`, false);
          renderMain();
          return;
        }
        setStatus('新ベースラインを作成して再比較中…', true);
        await api('./api/snapshot/create', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, label }) });
        await api('./api/run', { method: 'POST', body: JSON.stringify({ toolId: 'regression-tester', project: state.registry.activeProjectId }) });
        await refreshAll();
      };
    }
    if ($('#btnCompareSnap') && !state.staticMode) {
      $('#btnCompareSnap').onclick = async () => {
        setStatus('ベースラインと比較中…', true);
        await api('./api/run', {
          method: 'POST',
          body: JSON.stringify({
            toolId: 'regression-tester',
            project: state.registry.activeProjectId,
            options: { baseSnapshotId: $('#baseSnapSelect').value },
          }),
        });
        await refreshAll();
      };
    }
  }

  if (toolId === 'crash-log-analyzer' && $('#btnCopyFixPrompt')) {
    $('#btnCopyFixPrompt').onclick = async () => {
      const rep = getReport('crash-log-analyzer');
      await navigator.clipboard.writeText(rep?.details?.aiFixPrompt || '');
      setStatus('AI修正プロンプトをコピーしました', false);
    };
  }

  if (toolId === 'mobile-profiler') {
    if ($('#btnRunSoldierStress')) {
      $('#btnRunSoldierStress').onclick = async () => {
        const canvas = $('#stressCanvas');
        if (canvas) canvas.style.display = 'block';
        setStatus('兵士数ストレステスト実行中…', true);
        const res = await runSoldierStressTest(canvas, msg => setStatus(msg, true));
        localStorage.setItem('ky_soldier_stress_last_v1', JSON.stringify(res));
        if (!state.staticMode) {
          try {
            await api('./api/mobile-profile/add', {
              method: 'POST',
              body: JSON.stringify({
                project: state.registry.activeProjectId,
                device: res.device,
                viewport: `${window.innerWidth}x${window.innerHeight}`,
                dpr: Number((window.devicePixelRatio || 1).toFixed(2)),
                avgFps: res.steps[res.steps.length - 1]?.avgFps || 0,
                minFps: Math.min(...res.steps.map(s => s.avgFps)),
                p95FrameMs: res.steps[res.steps.length - 1]?.p95Ms || 0,
                gpuRenderer: `${res.backend} (推奨上限 ${res.recommendedMax}体 / 危険 ${res.dangerAt || '3000+'}体)`,
                note: `兵士数ストレステスト: 60fps=${res.max60}体 / 30fps=${res.max30}体`,
              }),
            });
            await refreshAll();
            setStatus(`ストレステスト完了: 推奨上限 ${res.recommendedMax}体`, false);
            return;
          } catch {}
        }
        setStatus(`ストレステスト完了: 推奨上限 ${res.recommendedMax}体`, false);
        renderMain();
      };
    }
    if ($('#btnSendStressToAi')) {
      $('#btnSendStressToAi').onclick = () => {
        const lastStress = (() => {
          try { return JSON.parse(localStorage.getItem('ky_soldier_stress_last_v1') || 'null'); } catch { return null; }
        })();
        if (!lastStress) return;
        const tableStr = (lastStress.steps || []).map(s => `${s.soldiers}体:${s.avgFps}fps(${s.memMB}MB)`).join(' / ');
        state.selectedIssues.set('KY Mobile Profiler|warn|SoldierCountLimit|0|StressResult', {
          toolName: 'KY Mobile Profiler (実機兵士数ストレステスト)',
          severity: 'warn',
          file: 'Mobile Graphics / Max Soldier Count Preset',
          line: '',
          message: `実機 (${lastStress.device}) 計測結果: 推奨最大表示兵士数=${lastStress.recommendedMax}体 (60fps上限=${lastStress.max60}体 / 30fps上限=${lastStress.max30}体 / 危険ライン=${lastStress.dangerAt || '3000+'}体)`,
          suggestion: `詳細推移 [${tableStr}]。モバイル設定のデフォルト最大兵士数プリセット（低/中/高）およびLOD切替距離・自動品質低下(Dynamic Scaling)の閾値をこの実測値に合わせて最適化してください。`,
          snippet: '',
        });
        updateSelectedIssueBadge();
        $('#pbOutputText').value = buildAiFixPromptText();
        $('#promptBuilderModal').showModal();
      };
    }
  }

  if (toolId === 'mobile-profiler' && $('#btnRunMobileBench')) {
    $('#btnRunMobileBench').onclick = async () => {
      setStatus('スマホ実機ベンチマーク計測中 (2秒)…', true);
      const session = await runBrowserMobileBenchmark($('#mpNote')?.value || '');
      if (state.staticMode) {
        if (!state.data.mobileProfiles) state.data.mobileProfiles = { sessions: [] };
        state.data.mobileProfiles.sessions.unshift(session);
        const sList = state.data.mobileProfiles.sessions;
        const sc = session.avgFps < 30 ? 60 : session.avgFps < 50 ? 85 : 100;
        updateInMemoryReport({
          toolId: 'mobile-profiler',
          toolName: 'KY Mobile Profiler',
          timestamp: session.timestamp,
          score: sc,
          grade: sc >= 92 ? 'S' : sc >= 82 ? 'A' : 'B',
          status: sc < 70 ? 'fail' : sc < 90 ? 'warn' : 'pass',
          summary: `[スマホ実機計測] ${session.avgFps}fps (最低 ${session.minFps}fps / GPU: ${session.gpuRenderer})`,
          issueCounts: { error: sc < 70 ? 1 : 0, warn: sc >= 70 && sc < 90 ? 1 : 0, info: 0 },
          metrics: { sessionCount: sList.length, avgFpsAll: session.avgFps, worstMinFps: session.minFps, latestDevice: session.device },
          issues: [],
        });
        renderSidebar();
        renderMain();
        setStatus(`実機計測完了 (${session.avgFps}fps)`, false);
        return;
      }
      await api('./api/mobile-profile/add', {
        method: 'POST',
        body: JSON.stringify({ project: state.registry.activeProjectId, ...session }),
      });
      await refreshAll();
    };
  }

  if (toolId === 'playtest-feedback') {
    if ($('#btnCopyFbToAi')) {
      $('#btnCopyFbToAi').onclick = async () => {
        const items = getMergedPlaytestFeedback().filter(i => i.status === 'open');
        const txt = items.length
          ? '# スマホ実機プレイテスト フィードバック一覧\n' + items.map(i => `- [${i.category}/${i.severity}] ${i.title}: ${i.note || ''}`).join('\n')
          : '未対応のプレイテストフィードバックはありません。';
        await navigator.clipboard.writeText(txt);
        setStatus('🤖 未対応フィードバックをAI向けコピーしました', false);
      };
    }
    const form = $('#fbForm');
    if (form) {
      form.onsubmit = async e => {
        e.preventDefault();
        setStatus('フィードバック保存中…', true);
        const file = $('#fbImage')?.files?.[0];
        const dev = /iPhone|iPad/i.test(navigator.userAgent) ? 'iPhone PWA' : /Android/i.test(navigator.userAgent) ? 'Android PWA' : 'Desktop';
        if (state.staticMode) {
          const imageDataUrl = file ? await compressImageFileToDataUrl(file, 720, 0.72) : null;
          const ov = loadLocalPlaytestOverlay();
          ov.added.unshift({
            id: 'local-fb-' + Date.now(),
            category: $('#fbCategory').value,
            severity: $('#fbSeverity').value,
            title: $('#fbTitle').value.trim(),
            note: $('#fbNote').value.trim(),
            device: dev,
            status: 'open',
            imageDataUrl,
            createdAt: new Date().toISOString(),
          });
          saveLocalPlaytestOverlay(ov);
          setStatus('📱 スマホ端末内へフィードバック（文字＋スクショ）を保存しました！', false);
          renderMain();
          return;
        }
        let imageBase64 = null;
        if (file) {
          imageBase64 = await new Promise(resolve => {
            const reader = new FileReader();
            reader.onload = () => resolve(reader.result);
            reader.readAsDataURL(file);
          });
        }
        await api('./api/feedback/add', {
          method: 'POST',
          body: JSON.stringify({
            project: state.registry.activeProjectId,
            category: $('#fbCategory').value,
            severity: $('#fbSeverity').value,
            title: $('#fbTitle').value,
            note: $('#fbNote').value,
            device: dev,
            imageBase64,
          }),
        });
        await refreshAll();
      };
    }
    document.querySelectorAll('[data-toggle-fb]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.toggleFb;
        const next = btn.dataset.next;
        if (state.staticMode || String(id).startsWith('local-fb-')) {
          const ov = loadLocalPlaytestOverlay();
          const localItem = ov.added.find(x => x.id === id);
          if (localItem) localItem.status = next;
          else ov.patches[id] = { ...(ov.patches[id] || {}), status: next };
          saveLocalPlaytestOverlay(ov);
          setStatus(next === 'resolved' ? '✅ 解決済にしました' : '🔄 再オープンしました', false);
          renderMain();
          return;
        }
        await api('./api/feedback/status', {
          method: 'POST',
          body: JSON.stringify({ project: state.registry.activeProjectId, id, status: next }),
        });
        await refreshAll();
      };
    });
  }
}

function renderMain() {
  if (!state.data) return;
  if (state.activeView === 'overview') renderOverview();
  else renderToolView(state.activeView);
}

// === Mobile & Global Controls ===
if ($('#btnCheckUpdate')) $('#btnCheckUpdate').onclick = async () => {
  if (state.staticMode) await reloadStaticDataInPlace();
  else await refreshAll();
};
if ($('#btnApplyUpdate')) $('#btnApplyUpdate').onclick = applyPwaUpdateNow;
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.staticMode) checkRemoteUpdate(false);
});
$('#btnOpenMenu').onclick = () => $('#sidebar').classList.add('open');
$('#btnCloseMenu').onclick = closeMobileMenu;
$('#tabMenuBtn').onclick = () => $('#sidebar').classList.toggle('open');
document.querySelectorAll('[data-quick-view]').forEach(btn => {
  btn.onclick = () => {
    state.activeView = btn.dataset.quickView;
    closeMobileMenu();
    renderSidebar();
    renderMain();
  };
});

$('#projectSelect').onchange = async e => {
  const id = e.target.value;
  if (state.staticMode) {
    state.registry.activeProjectId = id;
    await refreshAll();
    return;
  }
  await api('./api/projects/activate', { method: 'POST', body: JSON.stringify({ id }) });
  await refreshAll();
};

async function runMobileStaticTool(toolId) {
  if (toolId === 'game-simulator') {
    setStatus('スマホ内で500戦シミュレーション実行中…', true);
    const rep = runBrowserBattleSimulator(500, 20261214);
    updateInMemoryReport(rep);
    renderSidebar();
    renderMain();
    setStatus(`スマホ検証完了 (${rep.metrics.elapsedMs}ms)`, false);
    return;
  }
  if (toolId === 'mobile-profiler') {
    setStatus('スマホ実機ベンチマーク計測中 (2秒)…', true);
    const s = await runBrowserMobileBenchmark('スマホ一括検証');
    if (!state.data.mobileProfiles) state.data.mobileProfiles = { sessions: [] };
    state.data.mobileProfiles.sessions.unshift(s);
    const sc = s.avgFps < 30 ? 60 : s.avgFps < 50 ? 85 : 100;
    updateInMemoryReport({
      toolId: 'mobile-profiler',
      toolName: 'KY Mobile Profiler',
      timestamp: s.timestamp,
      score: sc,
      grade: sc >= 92 ? 'S' : sc >= 82 ? 'A' : 'B',
      status: sc < 70 ? 'fail' : sc < 90 ? 'warn' : 'pass',
      summary: `[スマホ実機計測] ${s.avgFps}fps (最低 ${s.minFps}fps / GPU: ${s.gpuRenderer})`,
      issueCounts: { error: sc < 70 ? 1 : 0, warn: sc >= 70 && sc < 90 ? 1 : 0, info: 0 },
      metrics: { sessionCount: state.data.mobileProfiles.sessions.length, avgFpsAll: s.avgFps, worstMinFps: s.minFps, latestDevice: s.device },
      issues: [],
    });
    renderSidebar();
    renderMain();
    setStatus(`実機計測完了 (${s.avgFps}fps)`, false);
    return;
  }
  if (toolId === 'tech-library') {
    const merged = getMergedLibraryData(getReport('tech-library'));
    updateInMemoryReport({
      toolId: 'tech-library',
      toolName: 'KY Tech Library',
      timestamp: new Date().toISOString(),
      score: 100,
      grade: 'S',
      status: 'pass',
      summary: `[スマホ再集計] 記事 ${merged.articles.length}件 / 検証ノート ${merged.notes.length}件`,
      issueCounts: { error: 0, warn: 0, info: 0 },
      metrics: { totalArticles: merged.articles.length, verificationNoteCount: merged.notes.length },
      issues: [],
      details: { articles: merged.articles, notes: merged.notes },
    });
    renderSidebar();
    renderMain();
    setStatus('図書館データを再集計しました', false);
    return;
  }
  setStatus('この項目は最新PCスナップショットを表示中（スマホ計測は実機/シミュ/視覚/図書館が即時実行可能）', false);
}

$('#btnRunAll').onclick = async () => {
  if (state.staticMode) {
    setStatus('スマホ内で実行可能な検証を一括実行中…', true);
    await runMobileStaticTool('mobile-profiler');
    await runMobileStaticTool('game-simulator');
    await runMobileStaticTool('tech-library');
    setStatus('スマホ一括検証完了（実機FPS + 500戦シミュ + 図書館再集計）', false);
    return;
  }
  setStatus('全20ツールを一括実行中…', true);
  try {
    await api('./api/run', { method: 'POST', body: JSON.stringify({ toolId: 'all', project: state.registry.activeProjectId }) });
    await refreshAll();
  } catch (e) {
    setStatus(`エラー: ${e.message}`, false);
  }
};

$('#btnSnapshot').onclick = async () => {
  const label = prompt('スナップショットのラベル名を入力してください', 'checkpoint');
  if (!label) return;
  if (state.staticMode) {
    const snap = { id: new Date().toISOString().slice(0, 19) + '_' + label, label, overallScore: state.data?.suite?.overallScore ?? 0 };
    if (!state.data.snapshots) state.data.snapshots = [];
    state.data.snapshots.unshift(snap);
    localStorage.setItem('ky_mobile_snapshots_v1', JSON.stringify(state.data.snapshots.slice(0, 20)));
    setStatus(`スマホ内にスナップショット "${label}" を保存しました`, false);
    renderMain();
    return;
  }
  setStatus('スナップショット保存中…', true);
  await api('./api/snapshot/create', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, label }) });
  await refreshAll();
};

$('#btnOpenPromptBuilder').onclick = () => {
  closeMobileMenu();
  $('#pbOutputText').value = buildAiFixPromptText();
  $('#promptBuilderModal').showModal();
};
$('#btnClosePromptModal').onclick = () => $('#promptBuilderModal').close();
$('#pbTargetAi').onchange = () => { $('#pbOutputText').value = buildAiFixPromptText(); };
$('#pbExtraNote').oninput = () => { $('#pbOutputText').value = buildAiFixPromptText(); };
if ($('#btnSelectMustFix')) {
  $('#btnSelectMustFix').onclick = () => {
    const map = loadLocalMustFixMap();
    for (const [k, item] of Object.entries(map)) {
      state.selectedIssues.set(k, { ...item, mustFix: true });
    }
    updateSelectedIssueBadge();
    $('#pbOutputText').value = buildAiFixPromptText();
    renderMain();
  };
}
if ($('#btnSelectErrorAndWarn')) {
  $('#btnSelectErrorAndWarn').onclick = () => {
    for (const r of state.data?.suite?.reports || []) {
      for (const i of r.issues || []) {
        if (i.severity === 'error' || i.severity === 'warn') {
          const key = makeIssueKey(r.toolName, i);
          state.selectedIssues.set(key, {
            toolName: r.toolName,
            severity: i.severity,
            file: i.file || '',
            line: i.line || '',
            message: i.message || '',
            suggestion: i.suggestion || '',
            snippet: i.snippet || '',
          });
        }
      }
    }
    updateSelectedIssueBadge();
    $('#pbOutputText').value = buildAiFixPromptText();
    renderMain();
  };
}
$('#btnSelectAllErrors').onclick = () => {
  for (const r of state.data?.suite?.reports || []) {
    for (const i of r.issues || []) {
      if (i.severity === 'error') {
        const key = makeIssueKey(r.toolName, i);
        state.selectedIssues.set(key, {
          toolName: r.toolName,
          severity: i.severity,
          file: i.file || '',
          line: i.line || '',
          message: i.message || '',
          suggestion: i.suggestion || '',
          snippet: i.snippet || '',
        });
      }
    }
  }
  updateSelectedIssueBadge();
  $('#pbOutputText').value = buildAiFixPromptText();
  renderMain();
};
$('#btnClearSelectedIssues').onclick = () => {
  state.selectedIssues.clear();
  updateSelectedIssueBadge();
  $('#pbOutputText').value = buildAiFixPromptText();
  renderMain();
};
$('#btnCopyBuiltPrompt').onclick = async () => {
  const text = $('#pbOutputText').value;
  await navigator.clipboard.writeText(text);
  setStatus(`AI修正プロンプト (${state.selectedIssues.size}件) をコピーしました`, false);
  $('#promptBuilderModal').close();
};

$('#btnLockVault').onclick = async () => {
  await clearSavedVaultKey();
  location.reload();
};

$('#btnDeployPwa').onclick = async () => {
  const pw = prompt('スマホ固定リンク(GitHub Pages)の暗号化パスワードを入力 (12文字以上):', '');
  if (!pw) return;
  setStatus('全18ツール実行＆暗号化PWAをGitHubへ公開中…', true);
  try {
    await api('./api/deploy-pwa', { method: 'POST', body: JSON.stringify({ project: state.registry.activeProjectId, password: pw }) });
    setStatus('スマホ固定リンクへ暗号化公開しました！', false);
  } catch (e) {
    setStatus(`公開エラー: ${e.message}`, false);
  }
};

$('#btnAddProject').onclick = () => $('#projectModal').showModal();
$('#btnCancelModal').onclick = () => $('#projectModal').close();
$('#projectForm').onsubmit = async e => {
  e.preventDefault();
  setStatus('プロジェクト登録中…', true);
  try {
    await api('./api/projects/register', {
      method: 'POST',
      body: JSON.stringify({ root: $('#newProjRoot').value.trim(), name: $('#newProjName').value.trim() || undefined }),
    });
    $('#projectModal').close();
    $('#newProjRoot').value = '';
    $('#newProjName').value = '';
    await refreshAll();
  } catch (err) {
    setStatus(`登録失敗: ${err.message}`, false);
  }
};

$('#pinForm').onsubmit = async e => {
  e.preventDefault();
  const pin = $('#pinInput').value.trim();
  const res = await fetch('./api/auth', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin }),
  });
  if (res.ok) {
    state.pin = pin;
    sessionStorage.setItem('ky_hub_pin', pin);
    $('#pinModal').close();
    await refreshAll();
  } else {
    $('#pinError').textContent = 'PINが違います';
  }
};

// === PWA Service Worker & Install Prompt ===
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
  navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
}

window.addEventListener('beforeinstallprompt', e => {
  e.preventDefault();
  state.deferredInstallPrompt = e;
  const btn = $('#btnInstallPwa');
  if (btn) {
    btn.hidden = false;
    btn.onclick = async () => {
      state.deferredInstallPrompt.prompt();
      await state.deferredInstallPrompt.userChoice;
      btn.hidden = true;
    };
  }
});

refreshAll();

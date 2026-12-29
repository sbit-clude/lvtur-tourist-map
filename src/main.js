const { app, BrowserWindow, ipcMain, Menu, shell, screen, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const os = require('os');
const { execFileSync } = require('child_process');

const AMAP_HOST = 'https://restapi.amap.com';
const APP_PACKAGE = require('../package.json');

let mainWindow = null;

// 仅用于开发/自动化测试隔离数据目录，正常启动不生效
if (process.env.LVTUR_DATA_DIR) {
  try {
    app.setPath('userData', path.resolve(process.env.LVTUR_DATA_DIR));
  } catch (err) { /* ignore */ }
}

/* ---------- 用户自定义高德 Key（保存在本机用户数据目录，不暴露给页面） ---------- */
function userKeyFilePath() {
  return path.join(app.getPath('userData'), 'amap-key.json');
}

function readCustomKey() {
  try {
    const raw = JSON.parse(fs.readFileSync(userKeyFilePath(), 'utf8'));
    const key = typeof raw.key === 'string' ? raw.key.trim() : '';
    return /^[A-Za-z0-9_-]{16,64}$/.test(key) ? key : '';
  } catch (err) {
    return '';
  }
}

function writeCustomKey(key) {
  const file = userKeyFilePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ key, updatedAt: Date.now() }), 'utf8');
}

function maskKey(key) {
  if (!key) return '';
  if (key.length <= 8) return '••••';
  return `${key.slice(0, 4)}••••${key.slice(-4)}`;
}

function keyStatusPayload() {
  const custom = readCustomKey();
  return { ok: true, bound: !!custom, custom: !!custom, masked: maskKey(custom) };
}

async function validateAmapKey(key) {
  try {
    const url = `${AMAP_HOST}/v3/ip?key=${encodeURIComponent(key)}`;
    const res = await fetch(url, {
      signal: AbortSignal.timeout(10000),
      headers: { 'User-Agent': 'LvTuTravelMap/1.0' }
    });
    if (!res.ok) return { ok: false, error: `验证请求失败（HTTP ${res.status}）` };
    const data = await res.json();
    if (!data || String(data.status) !== '1') {
      const info = (data && data.info) || 'Key 无效或未授权';
      const code = data && data.infocode ? `（${data.infocode}）` : '';
      return { ok: false, error: `Key 验证失败：${info}${code}` };
    }
    return { ok: true };
  } catch (err) {
    const timeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return { ok: false, error: timeout ? '验证超时，请检查网络连接' : `验证失败：${err.message || err}` };
  }
}

ipcMain.handle('amap:keyStatus', () => keyStatusPayload());

ipcMain.handle('amap:setKey', async (_event, rawKey) => {
  const key = String(rawKey || '').trim();
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(key)) {
    return { ok: false, error: '请输入正确的高德 Web 服务 Key（通常为 32 位字母数字）' };
  }
  const check = await validateAmapKey(key);
  if (!check.ok) return check;
  try {
    writeCustomKey(key);
  } catch (err) {
    return { ok: false, error: `保存 Key 失败：${err.message || err}` };
  }
  return { ...keyStatusPayload(), message: '高德 Key 绑定成功' };
});

/* ---------- 离线一机一码授权（设备码 + 签名激活码 + 到期时间） ---------- */
let cachedDeviceCode = null;
let cachedPublicKey = null;

function getDeviceCode() {
  if (cachedDeviceCode) return cachedDeviceCode;
  let machineId = '';
  if (process.platform === 'win32') {
    try {
      const out = execFileSync('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 2500
      });
      const m = out.match(/MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]+)/);
      if (m && m[1]) machineId = m[1].trim();
    } catch (err) { /* 读取失败时回退到主机信息 */ }
  }
  if (!machineId) {
    let user = '';
    try { user = os.userInfo().username || ''; } catch (err) { /* ignore */ }
    machineId = `${os.hostname()}|${os.platform()}|${os.arch()}|${user}`;
  }
  const hash = crypto.createHash('sha256').update(`lvtur-device-v1|${machineId}`).digest('hex').toUpperCase().slice(0, 16);
  cachedDeviceCode = hash.match(/.{1,4}/g).join('-');
  return cachedDeviceCode;
}

function publicKeyPem() {
  if (cachedPublicKey) return cachedPublicKey;
  cachedPublicKey = fs.readFileSync(path.join(__dirname, 'license', 'public-key.pem'), 'utf8');
  return cachedPublicKey;
}

function b64urlDecode(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}

function licenseFilePath() {
  return path.join(app.getPath('userData'), 'license.json');
}

function loadLicenseRecord() {
  try {
    const raw = JSON.parse(fs.readFileSync(licenseFilePath(), 'utf8'));
    return raw && typeof raw === 'object' ? raw : null;
  } catch (err) {
    return null;
  }
}

function saveLicenseRecord(record) {
  const file = licenseFilePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(record, null, 2), 'utf8');
}

function verifyActivationCode(rawCode) {
  const cleaned = String(rawCode || '').replace(/\s+/g, '');
  const m = cleaned.match(/^LVTU1\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/);
  if (!m) return { ok: false, error: '激活码格式不正确，请完整粘贴作者生成的激活码' };
  let payloadBuf;
  let sigBuf;
  try {
    payloadBuf = b64urlDecode(m[1]);
    sigBuf = b64urlDecode(m[2]);
  } catch (err) {
    return { ok: false, error: '激活码内容无法解析' };
  }
  let valid = false;
  try {
    valid = crypto.verify(null, payloadBuf, publicKeyPem(), sigBuf);
  } catch (err) {
    valid = false;
  }
  if (!valid) return { ok: false, error: '激活码无效或已被修改' };
  let payload;
  try {
    payload = JSON.parse(payloadBuf.toString('utf8'));
  } catch (err) {
    return { ok: false, error: '激活码内容损坏' };
  }
  if (!payload || payload.v !== 1 || typeof payload.d !== 'string' || typeof payload.e !== 'string' || typeof payload.n !== 'string' || !payload.n.trim()) {
    return { ok: false, error: '激活码信息不完整' };
  }
  if (payload.d !== getDeviceCode()) {
    return { ok: false, error: '该激活码不适用于当前电脑（设备码不匹配）' };
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(payload.e)) {
    return { ok: false, error: '激活码有效期格式不正确' };
  }
  const timeStr = payload.t === undefined || payload.t === null || payload.t === '' ? '23:59' : String(payload.t);
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(timeStr)) {
    return { ok: false, error: '激活码到期时间格式不正确' };
  }
  const expEnd = new Date(`${payload.e}T${timeStr}:59`);
  if (!isFinite(expEnd.getTime())) return { ok: false, error: '激活码有效期无效' };
  const now = new Date();
  if (/^\d{4}-\d{2}-\d{2}$/.test(payload.i || '')) {
    const issued = new Date(`${payload.i}T00:00:00`);
    if (isFinite(issued.getTime()) && now.getTime() < issued.getTime() - 24 * 3600 * 1000) {
      return { ok: false, error: '系统时间异常（早于激活码签发日期），请校准系统时间后再试' };
    }
  }
  return {
    ok: true,
    payload: {
      ...payload,
      t: timeStr,
      expiresAt: `${payload.e} ${timeStr}`,
      cleanedCode: cleaned
    }
  };
}

function formatRemainingMs(ms) {
  const totalMin = Math.max(0, Math.floor(ms / 60000));
  const days = Math.floor(totalMin / 1440);
  const hours = Math.floor((totalMin % 1440) / 60);
  const mins = totalMin % 60;
  if (days > 0) return `剩余 ${days} 天 ${hours} 小时 ${mins} 分钟`;
  if (hours > 0) return `剩余 ${hours} 小时 ${mins} 分钟`;
  return `剩余 ${mins} 分钟`;
}

function licenseStatus() {
  const deviceCode = getDeviceCode();
  const rec = loadLicenseRecord();
  if (!rec || !rec.code) {
    return { ok: true, activated: false, valid: false, deviceCode, reason: 'not_activated' };
  }
  const verified = verifyActivationCode(rec.code);
  if (!verified.ok) {
    return { ok: true, activated: true, valid: false, deviceCode, reason: 'invalid', error: verified.error };
  }
  const p = verified.payload;
  const now = new Date();
  const expTime = p.t || '23:59';
  const expiresAt = `${p.e} ${expTime}`;
  const expEnd = new Date(`${p.e}T${expTime}:59`);
  const issuedAt = /^\d{4}-\d{2}-\d{2}$/.test(p.i || '') ? p.i : '';
  const lastSeen = rec.lastSeenAt ? new Date(rec.lastSeenAt) : null;
  if (lastSeen && isFinite(lastSeen.getTime()) && now.getTime() + 24 * 3600 * 1000 < lastSeen.getTime()) {
    return {
      ok: true,
      activated: true,
      valid: false,
      deviceCode,
      reason: 'clock_rollback',
      name: p.n,
      exp: p.e,
      expTime,
      expiresAt,
      issuedAt,
      error: '检测到系统时间被调回，请恢复正确的系统时间后再使用'
    };
  }
  if (now.getTime() > expEnd.getTime()) {
    return {
      ok: true,
      activated: true,
      valid: false,
      deviceCode,
      reason: 'expired',
      expired: true,
      name: p.n,
      exp: p.e,
      expTime,
      expiresAt,
      issuedAt,
      error: `体验授权已于 ${expiresAt} 到期，请联系作者获取新的激活码`
    };
  }
  if (!rec.lastSeenAt || !isFinite(new Date(rec.lastSeenAt).getTime()) || now.getTime() - new Date(rec.lastSeenAt).getTime() > 5 * 60 * 1000) {
    rec.lastSeenAt = now.toISOString();
    rec.activatedAt = rec.activatedAt || now.toISOString();
    rec.code = p.cleanedCode || rec.code;
    try { saveLicenseRecord(rec); } catch (err) { /* ignore */ }
  }
  const remainMs = expEnd.getTime() - now.getTime();
  const daysLeft = Math.max(0, Math.ceil(remainMs / 86400000));
  return {
    ok: true,
    activated: true,
    valid: true,
    deviceCode,
    name: p.n,
    exp: p.e,
    expTime,
    expiresAt,
    issuedAt,
    daysLeft,
    remaining: formatRemainingMs(remainMs)
  };
}

ipcMain.handle('license:status', () => licenseStatus());

ipcMain.handle('license:activate', (_event, rawCode) => {
  const verified = verifyActivationCode(rawCode);
  if (!verified.ok) return { ok: false, error: verified.error };
  const p = verified.payload;
  const now = new Date();
  if (now.getTime() > new Date(`${p.e}T${p.t}:59`).getTime()) {
    return { ok: false, error: `这个激活码已于 ${p.expiresAt} 到期，请向作者索取新的激活码` };
  }
  const rec = loadLicenseRecord() || {};
  rec.code = p.cleanedCode;
  rec.activatedAt = now.toISOString();
  rec.lastSeenAt = now.toISOString();
  try {
    saveLicenseRecord(rec);
  } catch (err) {
    return { ok: false, error: `保存激活信息失败：${err.message || err}` };
  }
  return { ...licenseStatus(), message: '激活成功' };
});

/* ---------- 行程导出（路线图 PNG / 手机行程单 HTML） ---------- */
function sanitizeExportFileName(rawName, fallback, ext) {
  let name = String(rawName || '').replace(/[\\/:*?"<>|\r\n\t]+/g, '-').replace(/\s+/g, ' ').trim();
  if (!name) name = fallback;
  if (name.length > 90) name = name.slice(0, 90);
  if (!name.toLowerCase().endsWith(ext)) name += ext;
  return name;
}

ipcMain.handle('export:savePng', async (_event, dataUrl, defaultName) => {
  try {
    const b64 = String(dataUrl || '').replace(/^data:image\/png;base64,/i, '');
    if (!b64) return { ok: false, error: '图片生成失败，请重试' };
    const buf = Buffer.from(b64, 'base64');
    if (!buf.length || buf.length > 30 * 1024 * 1024) return { ok: false, error: '图片数据无效或过大' };
    const fallback = `旅图路线图-${new Date().toISOString().slice(0, 10)}.png`;
    const fileName = sanitizeExportFileName(defaultName, fallback, '.png');
    const res = await dialog.showSaveDialog(mainWindow, {
      title: '保存路线图图片',
      defaultPath: path.join(app.getPath('documents'), fileName),
      filters: [{ name: 'PNG 图片', extensions: ['png'] }]
    });
    if (res.canceled || !res.filePath) return { ok: true, canceled: true };
    const outPath = /\.png$/i.test(res.filePath) ? res.filePath : `${res.filePath}.png`;
    await fs.promises.writeFile(outPath, buf);
    return { ok: true, canceled: false, path: outPath };
  } catch (err) {
    return { ok: false, error: `保存图片失败：${err.message || err}` };
  }
});

ipcMain.handle('export:saveHtml', async (_event, html, defaultName) => {
  try {
    const content = String(html || '');
    if (!content || content.length > 15 * 1024 * 1024) return { ok: false, error: '行程单内容无效或过大' };
    const fallback = `旅图行程单-${new Date().toISOString().slice(0, 10)}.html`;
    const fileName = sanitizeExportFileName(defaultName, fallback, '.html');
    const res = await dialog.showSaveDialog(mainWindow, {
      title: '保存手机行程单文档',
      defaultPath: path.join(app.getPath('documents'), fileName),
      filters: [{ name: 'HTML 网页文档', extensions: ['html', 'htm'] }]
    });
    if (res.canceled || !res.filePath) return { ok: true, canceled: true };
    const outPath = /\.html?$/i.test(res.filePath) ? res.filePath : `${res.filePath}.html`;
    await fs.promises.writeFile(outPath, content, 'utf8');
    return { ok: true, canceled: false, path: outPath };
  } catch (err) {
    return { ok: false, error: `保存行程单失败：${err.message || err}` };
  }
});

/* ---------- 行程文件（.lvtur）本地导入导出与自动保存 ---------- */
const PROJECT_EXT = '.lvtur';
const PROJECT_DIR_NAME = '旅图行程';

function projectDefaultDir() {
  const dir = path.join(app.getPath('documents'), PROJECT_DIR_NAME);
  try {
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  } catch (err) {
    return app.getPath('userData');
  }
}

function localStamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

async function writeJsonFileAtomic(filePath, data) {
  const json = JSON.stringify(data);
  await fs.promises.mkdir(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.tmp`;
  try {
    await fs.promises.writeFile(tmp, json, 'utf8');
    await fs.promises.rename(tmp, filePath);
  } catch (err) {
    try { await fs.promises.unlink(tmp); } catch (e) { /* ignore */ }
    await fs.promises.writeFile(filePath, json, 'utf8');
  }
}

function normalizeProjectFilePath(raw) {
  const p = path.resolve(String(raw || ''));
  if (!p || path.extname(p).toLowerCase() !== PROJECT_EXT) return '';
  return p;
}

ipcMain.handle('project:defaultPath', () => {
  try {
    const dir = projectDefaultDir();
    return { ok: true, path: path.join(dir, `我的行程${PROJECT_EXT}`) };
  } catch (err) {
    return { ok: false, error: `获取默认配置路径失败：${err.message || err}` };
  }
});

ipcMain.handle('project:chooseConfigPath', async (_event, suggestedName) => {
  try {
    const fallback = `我的行程${PROJECT_EXT}`;
    const fileName = sanitizeExportFileName(suggestedName, fallback, PROJECT_EXT);
    const res = await dialog.showSaveDialog(mainWindow, {
      title: '选择配置文件保存位置',
      defaultPath: path.join(projectDefaultDir(), fileName),
      filters: [{ name: '旅图配置文件', extensions: ['lvtur'] }]
    });
    if (res.canceled || !res.filePath) return { ok: true, canceled: true };
    const outPath = path.extname(res.filePath).toLowerCase() === PROJECT_EXT ? res.filePath : `${res.filePath}${PROJECT_EXT}`;
    return { ok: true, canceled: false, path: outPath };
  } catch (err) {
    return { ok: false, error: `选择配置文件位置失败：${err.message || err}` };
  }
});

ipcMain.handle('project:export', async (_event, data, suggestedName) => {
  try {
    if (!data || typeof data !== 'object') return { ok: false, error: '行程内容无效，无法导出' };
    const fallback = `旅图行程-${new Date().toISOString().slice(0, 10)}.lvtur`;
    const fileName = sanitizeExportFileName(suggestedName, fallback, PROJECT_EXT);
    const res = await dialog.showSaveDialog(mainWindow, {
      title: '导出分享副本（不会改变当前配置文件）',
      defaultPath: path.join(projectDefaultDir(), fileName),
      filters: [{ name: '旅图行程文件', extensions: ['lvtur'] }]
    });
    if (res.canceled || !res.filePath) return { ok: true, canceled: true };
    const outPath = path.extname(res.filePath).toLowerCase() === PROJECT_EXT ? res.filePath : `${res.filePath}${PROJECT_EXT}`;
    await writeJsonFileAtomic(outPath, data);
    return { ok: true, canceled: false, path: outPath };
  } catch (err) {
    return { ok: false, error: `导出失败：${err.message || err}` };
  }
});

ipcMain.handle('project:import', async () => {
  try {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: '导入旅图行程文件',
      defaultPath: projectDefaultDir(),
      properties: ['openFile'],
      filters: [
        { name: '旅图行程文件', extensions: ['lvtur'] },
        { name: '所有文件', extensions: ['*'] }
      ]
    });
    if (res.canceled || !res.filePaths || !res.filePaths.length) return { ok: true, canceled: true };
    const filePath = res.filePaths[0];
    const stat = await fs.promises.stat(filePath);
    if (!stat.isFile()) return { ok: false, error: '所选路径不是文件' };
    if (stat.size > 30 * 1024 * 1024) return { ok: false, error: '文件过大（超过 30MB），不像是旅图行程文件' };
    const raw = await fs.promises.readFile(filePath, 'utf8');
    let data;
    try {
      data = JSON.parse(raw.replace(/^\uFEFF/, ''));
    } catch (err) {
      return { ok: false, error: '文件内容不是有效的 JSON，无法导入' };
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return { ok: false, error: '文件格式不正确，请选择旅图导出的 .lvtur 行程文件' };
    }
    return { ok: true, canceled: false, path: filePath, data };
  } catch (err) {
    return { ok: false, error: `导入失败：${err.message || err}` };
  }
});

ipcMain.handle('project:write', async (_event, rawPath, data) => {
  try {
    const filePath = normalizeProjectFilePath(rawPath);
    if (!filePath) return { ok: false, error: '行程文件路径无效' };
    if (!data || typeof data !== 'object') return { ok: false, error: '行程内容无效' };
    await writeJsonFileAtomic(filePath, data);
    return { ok: true, path: filePath };
  } catch (err) {
    return { ok: false, error: `保存行程文件失败：${err.message || err}` };
  }
});

ipcMain.handle('project:backup', async (_event, data) => {
  try {
    if (!data || typeof data !== 'object') return { ok: false, error: '行程内容无效，无法备份' };
    const dir = projectDefaultDir();
    let target = path.join(dir, `我的行程备份-${localStamp()}${PROJECT_EXT}`);
    let idx = 2;
    while (fs.existsSync(target)) {
      target = path.join(dir, `我的行程备份-${localStamp()}-${idx}${PROJECT_EXT}`);
      idx++;
    }
    await writeJsonFileAtomic(target, data);
    return { ok: true, path: target };
  } catch (err) {
    return { ok: false, error: `备份当前行程失败：${err.message || err}` };
  }
});

function createWindow() {
  const iconPath = path.join(__dirname, '..', 'build', 'icon.ico');
  // 根据屏幕可用区域自适应窗口大小，避免在小屏或高缩放下超出屏幕
  const workArea = screen.getPrimaryDisplay().workAreaSize;
  const width = Math.min(1500, Math.max(1000, workArea.width - 36));
  const height = Math.min(940, Math.max(660, workArea.height - 36));
  mainWindow = new BrowserWindow({
    width,
    height,
    minWidth: 1000,
    minHeight: 640,
    title: '旅图 · 旅游地图与行程规划',
    backgroundColor: '#f2f5f7',
    show: false,
    icon: fs.existsSync(iconPath) ? iconPath : undefined,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      spellcheck: false,
      backgroundThrottling: false
    }
  });

  Menu.setApplicationMenu(null);
  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  // 只允许在应用内部页面跳转，外部链接交给系统浏览器
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) {
      event.preventDefault();
      if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    }
  });
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

// 渲染进程通过 IPC 调用高德 Web 服务接口（避免在页面内暴露 key，并统一处理错误）
ipcMain.handle('amap:get', async (_event, apiPath, params = {}) => {
  if (typeof apiPath !== 'string' || !/^\/v[345]\/[a-z0-9/]+$/i.test(apiPath)) {
    return { ok: false, error: '不支持的接口路径' };
  }
  const key = readCustomKey();
  if (!key) {
    return { ok: false, error: '尚未配置高德 Key，请先绑定自己的高德 Web 服务 Key', needKey: true };
  }
  const url = new URL(AMAP_HOST + apiPath);
  url.searchParams.set('key', key);
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
  }
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(15000),
      headers: { 'User-Agent': 'LvTuTravelMap/1.0' }
    });
    if (!res.ok) return { ok: false, error: `高德接口请求失败（HTTP ${res.status}）` };
    const data = await res.json();
    if (data && data.status !== undefined && String(data.status) !== '1') {
      const code = String(data.infocode || '');
      const info = String(data.info || '');
      const keyIssue = /INVALID_USER_KEY|USERKEY_PLAT_NOMATCH|INVALID_USER_SCODE|USER_KEY_RECYCLED/.test(code) || /USERKEY|INVALID_USER_KEY/i.test(info);
      const error = keyIssue
        ? `高德 Key 不可用（${info || code}），请点击右上角「高德 Key」检查或更换`
        : `${info || '高德接口返回异常'}${code ? `（${code}）` : ''}`;
      return { ok: false, error, data };
    }
    return { ok: true, data };
  } catch (err) {
    const timeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return { ok: false, error: timeout ? '请求超时，请检查网络连接' : `网络请求失败：${err.message || err}` };
  }
});

/* ---------- 检查更新（GitHub Releases，方案 A：提示 + 下载入口） ---------- */
function compareVersions(a, b) {
  const norm = (v) => String(v || '').trim().replace(/^v/i, '').split('-')[0].split('.').map((n) => Number(n) || 0);
  const pa = norm(a);
  const pb = norm(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x > y) return 1;
    if (x < y) return -1;
  }
  return 0;
}

ipcMain.handle('app:checkUpdate', async () => {
  const currentVersion = app.getVersion() || APP_PACKAGE.version || '0.0.0';
  const cfg = (APP_PACKAGE && APP_PACKAGE.lvturUpdate) || {};
  const owner = String(cfg.owner || '').trim();
  const repo = String(cfg.repo || '').trim();
  if (!owner || !repo || /^YOUR_/i.test(owner) || /^YOUR_/i.test(repo)) {
    return { ok: false, unconfigured: true, currentVersion, error: '尚未配置 GitHub 更新仓库，请先在 package.json 的 lvturUpdate 中填写 owner 和 repo 后重新打包' };
  }
  try {
    const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/latest`;
    const res = await fetch(url, {
      signal: AbortSignal.timeout(12000),
      headers: {
        'User-Agent': 'LvTuTravelMap/' + currentVersion,
        Accept: 'application/vnd.github+json'
      }
    });
    if (res.status === 404) {
      return { ok: false, currentVersion, error: '未找到 GitHub Release（请确认仓库为公开仓库且已发布版本）' };
    }
    if (res.status === 403) {
      const remain = res.headers.get('x-ratelimit-remaining');
      if (remain === '0') return { ok: false, currentVersion, error: 'GitHub API 请求次数已达上限，请稍后再试' };
      return { ok: false, currentVersion, error: '访问 GitHub Release 被拒绝（HTTP 403）' };
    }
    if (!res.ok) return { ok: false, currentVersion, error: `检查更新失败（HTTP ${res.status}）` };
    const release = await res.json();
    if (!release || typeof release !== 'object' || !release.tag_name) {
      return { ok: false, currentVersion, error: 'GitHub Release 数据格式异常' };
    }
    const latestVersion = String(release.tag_name).replace(/^v/i, '').trim();
    const assets = Array.isArray(release.assets) ? release.assets.filter((a) => a && a.name && a.browser_download_url).map((a) => ({
      name: String(a.name),
      size: Number(a.size) || 0,
      url: String(a.browser_download_url)
    })) : [];
    const exeAssets = assets.filter((a) => /\.exe$/i.test(a.name));
    const installerAsset = exeAssets.find((a) => /安装包/.test(a.name)) || exeAssets.find((a) => /setup|install/i.test(a.name)) || exeAssets[0] || null;
    return {
      ok: true,
      currentVersion,
      latestVersion,
      hasUpdate: compareVersions(latestVersion, currentVersion) > 0,
      releaseName: String(release.name || release.tag_name || ''),
      notes: String(release.body || ''),
      releaseUrl: String(release.html_url || ''),
      publishedAt: String(release.published_at || ''),
      assets,
      installerAsset
    };
  } catch (err) {
    const timeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return { ok: false, currentVersion, error: timeout ? '连接 GitHub 超时，请检查网络或稍后再试' : `检查更新失败：${(err && err.message) || err}` };
  }
});

ipcMain.handle('app:openExternal', async (_event, rawUrl) => {
  const url = String(rawUrl || '').trim();
  if (!/^https:\/\//i.test(url)) return { ok: false, error: '只支持打开 https 链接' };
  try {
    await shell.openExternal(url);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: String((err && err.message) || err) };
  }
});

app.whenReady().then(() => {
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

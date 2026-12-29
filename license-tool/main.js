const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

function localDateStr(d = new Date()) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

function addDaysStr(days) {
  const d = new Date();
  d.setDate(d.getDate() + days);
  return localDateStr(d);
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function normalizeDeviceCode(raw) {
  const cleaned = String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!/^[0-9A-F]{16}$/.test(cleaned)) return '';
  return cleaned.match(/.{1,4}/g).join('-');
}

function generateActivation(options) {
  const deviceCode = normalizeDeviceCode(options && options.deviceCode);
  if (!deviceCode) throw new Error('设备码格式不正确，应为 16 位字母数字（例如 ABCD-1234-EF56-7890）');
  const name = String((options && options.name) || '').trim();
  if (!name) throw new Error('请填写授权给谁（朋友名字或昵称）');
  if (name.length > 30) throw new Error('授权名字过长，请控制在 30 个字以内');
  const expireDate = String((options && options.expireDate) || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(expireDate)) throw new Error('请选择正确的到期日期');
  const expireTime = String((options && options.expireTime) || '23:59').trim();
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(expireTime)) throw new Error('到期时间格式不正确，应为 时:分（例如 23:59）');
  const exp = new Date(`${expireDate}T${expireTime}:59`);
  if (!isFinite(exp.getTime())) throw new Error('到期时间无效');
  if (exp.getTime() < Date.now()) throw new Error('到期时间必须晚于当前时间');
  const today = localDateStr();
  const privateKey = fs.readFileSync(path.join(__dirname, 'private-key.pem'), 'utf8');
  const payload = { v: 1, d: deviceCode, e: expireDate, t: expireTime, n: name, i: today };
  const payloadBuf = Buffer.from(JSON.stringify(payload), 'utf8');
  const signature = crypto.sign(null, payloadBuf, privateKey);
  return {
    code: `LVTU1.${b64url(payloadBuf)}.${b64url(signature)}`,
    payload
  };
}

ipcMain.handle('license:defaults', () => ({
  today: localDateStr(),
  plus7: addDaysStr(7),
  plus30: addDaysStr(30),
  plus90: addDaysStr(90)
}));

ipcMain.handle('license:generate', (_event, options) => {
  try {
    const result = generateActivation(options || {});
    return { ok: true, ...result };
  } catch (err) {
    return { ok: false, error: err.message || String(err) };
  }
});

function createWindow() {
  const win = new BrowserWindow({
    width: 640,
    height: 660,
    minWidth: 560,
    minHeight: 600,
    title: '旅图注册工具',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  });
  win.loadFile(path.join(__dirname, 'index.html'));
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

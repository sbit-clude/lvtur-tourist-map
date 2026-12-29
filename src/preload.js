const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('amapApi', {
  get: (apiPath, params) => ipcRenderer.invoke('amap:get', apiPath, params),
  keyStatus: () => ipcRenderer.invoke('amap:keyStatus'),
  setKey: (key) => ipcRenderer.invoke('amap:setKey', key)
});

contextBridge.exposeInMainWorld('licenseApi', {
  status: () => ipcRenderer.invoke('license:status'),
  activate: (code) => ipcRenderer.invoke('license:activate', code)
});

contextBridge.exposeInMainWorld('exportApi', {
  savePng: (dataUrl, defaultName) => ipcRenderer.invoke('export:savePng', dataUrl, defaultName),
  saveHtml: (html, defaultName) => ipcRenderer.invoke('export:saveHtml', html, defaultName)
});

contextBridge.exposeInMainWorld('projectApi', {
  exportFile: (data, suggestedName) => ipcRenderer.invoke('project:export', data, suggestedName),
  importFile: () => ipcRenderer.invoke('project:import'),
  write: (filePath, data) => ipcRenderer.invoke('project:write', filePath, data),
  backup: (data) => ipcRenderer.invoke('project:backup', data),
  defaultPath: () => ipcRenderer.invoke('project:defaultPath'),
  chooseConfigPath: (suggestedName) => ipcRenderer.invoke('project:chooseConfigPath', suggestedName)
});

contextBridge.exposeInMainWorld('updateApi', {
  check: () => ipcRenderer.invoke('app:checkUpdate'),
  openExternal: (url) => ipcRenderer.invoke('app:openExternal', url)
});

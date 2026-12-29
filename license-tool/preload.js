const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('keygenApi', {
  defaults: () => ipcRenderer.invoke('license:defaults'),
  generate: (options) => ipcRenderer.invoke('license:generate', options)
});

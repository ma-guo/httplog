'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('ec', {
  getConfig: () => ipcRenderer.invoke('config:get'),
  setConfig: (patch) => ipcRenderer.invoke('config:set', patch),
  exportSettings: () => ipcRenderer.invoke('config:export'),
  importSettings: () => ipcRenderer.invoke('config:import'),

  startProxy: () => ipcRenderer.invoke('proxy:start'),
  stopProxy: () => ipcRenderer.invoke('proxy:stop'),
  proxyStatus: () => ipcRenderer.invoke('proxy:status'),

  installCa: () => ipcRenderer.invoke('ca:install'),
  revealCa: () => ipcRenderer.invoke('ca:reveal'),

  listFlows: (query) => ipcRenderer.invoke('flows:list', query),
  getFlow: (id) => ipcRenderer.invoke('flows:get', id),
  stats: () => ipcRenderer.invoke('flows:stats'),
  clearFlows: () => ipcRenderer.invoke('flows:clear'),
  exportFlows: (format) => ipcRenderer.invoke('flows:export', { format }),

  openPath: (p) => ipcRenderer.invoke('app:open-path', p),
  openExternal: (u) => ipcRenderer.invoke('app:open-external', u),

  on: (channel, handler) => {
    const allowed = ['flow:new', 'flows:cleared', 'proxy:status'];
    if (!allowed.includes(channel)) return () => {};
    const listener = (_e, payload) => handler(payload);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  },
});

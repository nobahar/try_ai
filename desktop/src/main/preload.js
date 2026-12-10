/*
 * preload.js — پل امن بین renderer و main (فقط APIهای مجاز در window.mai)
 */
"use strict";
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("mai", {
  // auth
  login: (e, p) => ipcRenderer.invoke("auth:login", e, p),
  register: (e, p) => ipcRenderer.invoke("auth:register", e, p),
  logout: () => ipcRenderer.invoke("auth:logout"),
  info: () => ipcRenderer.invoke("app:info"),
  registerDevice: () => ipcRenderer.invoke("device:register"),
  // DRM
  pickFile: () => ipcRenderer.invoke("dialog:pickPdf"),
  drmCreate: (file, policy, title) => ipcRenderer.invoke("drm:create", file, policy, title),
  drmOpen: (file) => ipcRenderer.invoke("drm:open", file),
  drmDetail: (fid) => ipcRenderer.invoke("drm:detail", fid),
  drmEvents: (fid) => ipcRenderer.invoke("drm:events", fid),
  drmSetStatus: (fid, st) => ipcRenderer.invoke("drm:setStatus", fid, st),
  drmPatchPolicy: (fid, patch) => ipcRenderer.invoke("drm:patchPolicy", fid, patch),
  // Online sharing
  shareCreate: (file, opts) => ipcRenderer.invoke("share:create", file, opts),
  shareList: () => ipcRenderer.invoke("share:list"),
  sharePatch: (sid, patch) => ipcRenderer.invoke("share:patch", sid, patch),
  shareStats: (sid) => ipcRenderer.invoke("share:stats", sid),
  // updates
  updateCheck: () => ipcRenderer.invoke("update:check"),
  updateApply: () => ipcRenderer.invoke("update:apply"),
  onUpdateProgress: (cb) => ipcRenderer.on("update:progress", (_e, d) => cb(d)),
});

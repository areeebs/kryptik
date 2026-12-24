/* Adds "Check with KRYPTIK" to the right click menu of links and selected text, then opens the popup with that value.
   It does no network requests itself. */
"use strict";
var api = typeof browser !== "undefined" ? browser : chrome;
var MENU = "kryptik-check";

function setup() {
  api.contextMenus.removeAll(function () {
    api.contextMenus.create({ id: MENU, title: "Check with KRYPTIK", contexts: ["link", "selection"] });
  });
}
api.runtime.onInstalled.addListener(setup);
if (api.runtime.onStartup) api.runtime.onStartup.addListener(setup);

api.contextMenus.onClicked.addListener(function (info) {
  if (info.menuItemId !== MENU) return;
  // A link wins over selected text. The link is only read, never opened.
  var value = (info.linkUrl || info.selectionText || "").trim().slice(0, 2048);
  if (!value) return;
  api.storage.local.set({ kq_pending: value }).then(function () {
    // openPopup needs a user gesture; the menu click counts. If a browser refuses, fall back to a small window.
    var opened;
    try { opened = api.action.openPopup(); } catch (e) { opened = Promise.reject(e); }
    return Promise.resolve(opened).catch(function () {
      return api.windows.create({ url: api.runtime.getURL("popup.html"), type: "popup", width: 420, height: 640 });
    });
  });
});

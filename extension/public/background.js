// Toolbar click: open the verifier page in its own tab. Creating a tab with
// the extension's own URL needs no permission. Chrome runs this file as the
// service worker, Firefox as the event page (manifest `background` key).
chrome.action.onClicked.addListener(() => {
  void chrome.tabs.create({ url: chrome.runtime.getURL('index.html') });
});

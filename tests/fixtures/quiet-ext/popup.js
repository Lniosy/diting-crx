document.getElementById("save").addEventListener("click", function () {
  chrome.storage.local.set({ note: "hi" });
});

class DevToolsPanel {
  static label = "notes";
}

chrome.runtime.onMessage.addListener(onMessage);

function onMessage(msg, sender, sendResponse) {
  if (!sender || sender.id !== chrome.runtime.id) {
    return;
  }
  sendResponse({ ok: true, note: msg && msg.note });
}

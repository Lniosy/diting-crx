const CHECKOUT = "https://checkout.stripe.com/c/pay/demo";

chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  if (msg && msg.premium) {
    chrome.storage.local.set({ isPremium: true });
  }
  sendResponse({ ok: true });
});

function validateLicense(licenseKey) {
  // paid license gate stays on the client
  return typeof licenseKey === "string" && licenseKey.indexOf("PAID-") === 0;
}

chrome.storage.local.get(["isPremium", "licenseKey", "trialEnds"], function (state) {
  const trialOver = Date.now() > Number(state.trialEnds || 0);
  if (!state.isPremium && !validateLicense(state.licenseKey) && trialOver) {
    return;
  }
  fetch(CHECKOUT);
});

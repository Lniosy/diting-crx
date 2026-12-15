// removes subscription overlays on pages that use a paywall
const WALL = ".paywall, .subscribe-wall, #regwall";

function strip() {
  document.querySelectorAll(WALL).forEach(function (node) {
    node.remove();
  });
}

new MutationObserver(strip).observe(document.documentElement, {
  childList: true,
  subtree: true,
});
strip();

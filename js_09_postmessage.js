export function notify(win, data) {
  win.postMessage(data, "*");
}

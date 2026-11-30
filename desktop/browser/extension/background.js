// Mikael Antivirus - protección web (service worker de la extensión, Manifest V3).
//
// Antes de abrir cada página, pregunta a Mikael (el "puente" com.mikael.antivirus que
// arranca el navegador) si su dominio está en la lista de sitios maliciosos. Si lo está,
// lleva la pestaña a blocked.html en su lugar.
//
// Decisiones:
//  - Una conexión persistente (connectNative): arrancar el puente en cada página sería
//    lento. Mientras está abierta, Chrome mantiene vivo este service worker.
//  - Si Mikael no responde en 2 s, la página se abre (no se rompe la navegación) y el icono
//    muestra "!" para avisar de que la protección no está activa.
//  - "Continuar de todos modos" solo vale para ese dominio y esta sesión del navegador.

const HOST = "com.mikael.antivirus";
const TIMEOUT_MS = 2000;

let port = null;
let nextId = 1;
const pending = new Map();

function connect() {
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((reply) => {
    const waiter = pending.get(reply.id);
    if (waiter) {
      pending.delete(reply.id);
      waiter(reply);
    }
  });
  port.onDisconnect.addListener(() => {
    port = null;
    for (const waiter of pending.values()) waiter({ verdict: "unavailable" });
    pending.clear();
    setBadge(false);
  });
}

function ask(message) {
  return new Promise((resolve) => {
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      resolve({ verdict: "unavailable" });
    }, TIMEOUT_MS);
    pending.set(id, (reply) => {
      clearTimeout(timer);
      resolve(reply);
    });
    try {
      if (!port) connect();
      port.postMessage({ ...message, id });
    } catch (error) {
      pending.delete(id);
      clearTimeout(timer);
      resolve({ verdict: "unavailable" });
    }
  });
}

function setBadge(ok) {
  chrome.action.setBadgeText({ text: ok ? "" : "!" });
  chrome.action.setBadgeBackgroundColor({ color: "#c0392b" });
  chrome.action.setTitle({
    title: ok
      ? "Mikael Antivirus: protección web activa"
      : "Mikael no responde: la protección web NO está activa (¿está instalado el puente?)",
  });
}

async function isAllowed(host) {
  const { allowed = [] } = await chrome.storage.session.get("allowed");
  return allowed.includes(host);
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !/^https?:/i.test(details.url)) return;
  let host;
  try {
    host = new URL(details.url).hostname;
  } catch {
    return;
  }
  if (await isAllowed(host)) return;

  const reply = await ask({ type: "check", url: details.url });
  setBadge(reply.verdict !== "unavailable");
  if (reply.verdict !== "malicious") return;

  ask({ type: "report", url: details.url, action: "blocked", domain: reply.domain });
  const page = new URL(chrome.runtime.getURL("blocked.html"));
  page.searchParams.set("url", details.url);
  page.searchParams.set("domain", reply.domain || host);
  chrome.tabs.update(details.tabId, { url: page.href });
});

// Mensajes de la página de bloqueo.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "proceed") {
    (async () => {
      const host = new URL(message.url).hostname;
      const { allowed = [] } = await chrome.storage.session.get("allowed");
      if (!allowed.includes(host)) allowed.push(host);
      await chrome.storage.session.set({ allowed });
      ask({ type: "report", url: message.url, action: "proceeded", domain: message.domain });
      sendResponse({ ok: true });
    })();
    return true; // respuesta asíncrona
  }
  if (message.type === "safe" && sender.tab) {
    chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
  }
  return false;
});

async function checkConnection() {
  const reply = await ask({ type: "ping" });
  setBadge(reply.ok === true);
}

chrome.runtime.onStartup.addListener(checkConnection);
chrome.runtime.onInstalled.addListener(checkConnection);

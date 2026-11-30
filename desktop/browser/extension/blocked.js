// Página "Sitio bloqueado". Los datos llegan en la URL (?url=...&domain=...).
// textContent (nunca innerHTML): la URL bloqueada la elige un atacante.
const params = new URLSearchParams(location.search);
const url = params.get("url") || "";
const domain = params.get("domain") || "";

document.getElementById("domain").textContent = domain || "Este dominio";
document.getElementById("url").textContent = url;

document.getElementById("back").addEventListener("click", () => {
  if (history.length > 1) history.back();
  else chrome.runtime.sendMessage({ type: "safe" });
});

document.getElementById("proceed").addEventListener("click", async () => {
  if (!/^https?:/i.test(url)) return;
  const ok = confirm(
    `¿Seguro que quieres abrir ${domain}?\n\nNo escribas contraseñas ni datos de pago en ese sitio.`
  );
  if (!ok) return;
  await chrome.runtime.sendMessage({ type: "proceed", url, domain });
  location.href = url;
});

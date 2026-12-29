export const STUDIO_URL = "https://kieselstudio.com";

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function brandMarkup({ href = "/", assetBase = "" } = {}) {
  const base = assetBase.replace(/\/$/, "");
  return `<a class="brand" href="${escapeHtml(href)}" aria-label="Kiesel">
      <img class="stone" src="${escapeHtml(base)}/assets/kiesel.svg" alt="" width="37" height="37" />
      <img class="word" src="${escapeHtml(base)}/assets/wordmark.svg" alt="Kiesel" width="100" height="23" />
    </a>`;
}

export function layout({ title, body, narrow = true }) {
  return `<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} · Kiesel</title>
  <link rel="icon" href="/assets/kiesel.svg" type="image/svg+xml" />
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <header class="top">
    ${brandMarkup({ href: STUDIO_URL })}
    <nav>
      <a href="${STUDIO_URL}">Studio</a>
      <a href="/account">Konto</a>
    </nav>
  </header>
  <main class="${narrow ? "narrow" : "wide"}">
    ${body}
  </main>
  <footer>
    <a href="${STUDIO_URL}">kieselstudio.com</a>
    <span>Ein Konto für alle Kiesel-Studio-Websites.</span>
  </footer>
</body>
</html>`;
}

export function notice(kind, text) {
  if (!text) return "";
  return `<p class="notice ${kind}">${escapeHtml(text)}</p>`;
}

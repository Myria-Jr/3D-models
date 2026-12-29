export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function layout({ title, body, narrow = true }) {
  return `<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} · Kiesel</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <header class="top">
    <a class="brand" href="/">
      <span class="stone" aria-hidden="true"></span>
      <span>Kiesel Account</span>
    </a>
    <nav>
      <a href="/account">Konto</a>
    </nav>
  </header>
  <main class="${narrow ? "narrow" : "wide"}">
    ${body}
  </main>
  <footer>Ein Konto für alle Kiesel-Studio-Websites.</footer>
</body>
</html>`;
}

export function notice(kind, text) {
  if (!text) return "";
  return `<p class="notice ${kind}">${escapeHtml(text)}</p>`;
}

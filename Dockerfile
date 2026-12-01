# syntax=docker/dockerfile:1
# Release image: static musl binary with the dashboard embedded, on scratch.

FROM node:26-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# The words (shared with the server): web/src/lib/i18n.svelte.js reads ../../../locales.
COPY locales/ /locales/
# --- Smart-Solus Home : nom, logo et icone de la marque (le moteur Moli OS est inchange, Apache-2.0)
RUN mkdir -p public && wget -q -O public/smart-solus-logo.jpg \
    "https://www.smart-solus.com/web/image/1428-8299b9cf/Logo%20Smart-Solus%20technologies.jpg" && \
    test -s public/smart-solus-logo.jpg
COPY <<'EOF' /tmp/smart-solus.mjs
// Smart-Solus Home : nom, logo et icone, appliques au tableau de bord avant sa construction.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
const swap = (s) => s.replace(/\bMoli OS\b/g, 'Smart-Solus Home').replace(/\bMoli\b/g, 'Smart-Solus');
let n = 0;
for (const lang of readdirSync('/locales')) {
  for (const f of readdirSync(`/locales/${lang}`).filter((x) => x.endsWith('.json'))) {
    const p = `/locales/${lang}/${f}`; const s = readFileSync(p, 'utf8'); const t = swap(s);
    if (t !== s) { JSON.parse(t); writeFileSync(p, t); n++; }
  }
}
let html = readFileSync('index.html', 'utf8')
  .replace('<title>Moli OS</title>', '<title>Smart-Solus Home</title>')
  .replace(/<link rel="icon"[^>]*>/, '<link rel="icon" href="/smart-solus-logo.jpg" /><link rel="apple-touch-icon" href="/smart-solus-logo.jpg" />');
writeFileSync('index.html', html);
const m = 'src/maison/Maison.svelte'; let sv = readFileSync(m, 'utf8');
const logo = /<svg viewBox="0 0 32 32" aria-hidden="true">\s*<circle cx="16" cy="16" r="15" fill="var\(--sun\)" \/>\s*<circle[^>]*\/>\s*<\/svg>/;
if (!logo.test(sv)) throw new Error('logo Moli introuvable dans Maison.svelte');
sv = sv.replace(logo, '<img src="/smart-solus-logo.jpg" alt="" aria-hidden="true" style="display:block;width:36px;height:36px;border-radius:9px;object-fit:cover" />');
writeFileSync(m, sv);
const fixes = [
  ['src/maison/Maison.svelte', [["name: 'Moli', orb", "name: 'Smart-Solus', orb"], ["?? 'Moli'}", "?? 'Smart-Solus'}"]]],
  ['src/maison/moli/MoliSheet.svelte', [['aria-label="Moli"', 'aria-label="Smart-Solus"'], ['<h2>Moli</h2>', '<h2>Smart-Solus</h2>']]],
  ['src/maison/pages/Infra.svelte', [['/>Moli</h2>', '/>Smart-Solus Home</h2>']]],
  ['src/maison/pages/Automatismes.svelte', [["assistant: 'Moli'", "assistant: 'Smart-Solus'"]]],
  ['src/maison/pages/Moli.svelte', [['<h1>Moli</h1>', '<h1>Smart-Solus</h1>']]],
];
for (const [f, pairs] of fixes) {
  let s = readFileSync(f, 'utf8');
  for (const [a, b] of pairs) { if (s.includes(a)) s = s.split(a).join(b); else console.log(`(absent) ${f} : ${a}`); }
  writeFileSync(f, s);
}
console.log(`Smart-Solus Home : ${n} fichiers de textes, titre, icone et logo`);
EOF
RUN node /tmp/smart-solus.mjs
# --- fin Smart-Solus Home
RUN npm run build

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev binutils
WORKDIR /src
COPY . .
COPY --from=web /web/dist web/dist
# Smart-Solus Home : memes textes cote serveur
RUN sed -i 's/Moli OS/Smart-Solus Home/g; s/Moli/Smart-Solus/g' locales/*/*.json
# Opt-in: smaller runtime, at the cost of symbolized in-process backtraces.
ARG MOLI_STRIP_SYMBOLS=false
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p moli-os && \
    cp target/release/moli-os /moli-os.unstripped && \
    cp /moli-os.unstripped /moli-os && \
    case "$MOLI_STRIP_SYMBOLS" in \
      false) ;; \
      true) strip --strip-all /moli-os ;; \
      *) echo 'MOLI_STRIP_SYMBOLS must be true or false' >&2; exit 2 ;; \
    esac

# Export a matching diagnostic binary without shipping it in the runtime image.
FROM scratch AS diagnostics
COPY --from=build /moli-os.unstripped /moli-os

FROM scratch AS runtime
COPY --from=build /moli-os /moli-os
ENV MOLI_CONFIG=/data/moli.toml
WORKDIR /data
USER 1000:1000
EXPOSE 8790
ENTRYPOINT ["/moli-os"]
CMD ["serve"]

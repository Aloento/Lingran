namespace TsubasaSharp.V1.Cover;

/// <summary>Self-hosted CSS and SVG assets used by <see cref="WelcomeSiteHandler"/>.</summary>
internal static class WelcomeSiteAssets
{
    internal const string SiteCss = """
/* Example Studio public site: self-hosted styles, no external assets. */
:root {
  color-scheme: light dark;
  --font-display: "Iowan Old Style", "Palatino Linotype", "Book Antiqua", Palatino, Georgia, serif;
  --font-body: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --bg: #f5f2ea;
  --surface: #fffdf7;
  --surface-2: #ebe5d8;
  --ink: #18211c;
  --muted: #4a574f;
  --line: #c8c2b3;
  --accent: #1e5a44;
  --accent-ink: #ffffff;
  --accent-wash: #dcebe1;
  --focus: #0a58a6;
  --radius-lg: 2rem;
  --radius-md: 1.25rem;
  --measure: 68rem;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1411;
    --surface: #171e19;
    --surface-2: #243029;
    --ink: #eef2ec;
    --muted: #b3c0b7;
    --line: #39463d;
    --accent: #9ad8b8;
    --accent-ink: #08150e;
    --accent-wash: #1d3127;
    --focus: #a9d1ff;
  }
}
@supports (color: light-dark(#000, #fff)) {
  :root {
    color-scheme: light dark;
    --bg: light-dark(#f5f2ea, #0f1411);
    --surface: light-dark(#fffdf7, #171e19);
    --surface-2: light-dark(#ebe5d8, #243029);
    --ink: light-dark(#18211c, #eef2ec);
    --muted: light-dark(#4a574f, #b3c0b7);
    --line: light-dark(#c8c2b3, #39463d);
    --accent: light-dark(#1e5a44, #9ad8b8);
    --accent-ink: light-dark(#ffffff, #08150e);
    --accent-wash: light-dark(#dcebe1, #1d3127);
    --focus: light-dark(#0a58a6, #a9d1ff);
  }
}
*,
*::before,
*::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
body {
  margin: 0;
  font-family: var(--font-body);
  font-size: 1.0625rem;
  line-height: 1.65;
  color: var(--ink);
  background: var(--bg);
}
img,
svg { display: block; max-width: 100%; }
h1,
h2,
h3,
p { margin-top: 0; }
h1,
h2 {
  font-family: var(--font-display);
  font-weight: 600;
  line-height: 1.1;
  letter-spacing: -0.02em;
}
h1 { font-size: clamp(2.4rem, 5.4vw, 4.1rem); margin-bottom: 1.25rem; text-wrap: balance; }
h2 { font-size: clamp(1.7rem, 3.2vw, 2.4rem); margin-bottom: 0.9rem; text-wrap: balance; }
h3 { font-size: 1.12rem; line-height: 1.35; margin-bottom: 0.5rem; }
p { margin-bottom: 1.1rem; }
a { color: var(--accent); text-underline-offset: 0.18em; text-decoration-thickness: 0.08em; }
a:hover { text-decoration-thickness: 0.14em; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; border-radius: 4px; }
.wrap { width: min(100% - 2.5rem, var(--measure)); margin-inline: auto; }
.skip-link {
  position: absolute;
  left: -999px;
  top: 0;
  z-index: 10;
  padding: 0.75rem 1rem;
  border-radius: 0 0 0.75rem 0;
  background: var(--surface);
  color: var(--ink);
  font-weight: 650;
}
.skip-link:focus { left: 0; }
.site-header { border-bottom: 1px solid var(--line); }
.site-header .wrap {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem 1.5rem;
  padding-block: 1.1rem;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 0.6rem;
  color: var(--ink);
  font-size: 1.12rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  text-decoration: none;
}
.brand svg { width: 2rem; height: 2rem; }
.nav { display: flex; flex-wrap: wrap; gap: 0.2rem; }
.nav a {
  display: inline-flex;
  align-items: center;
  min-height: 2.5rem;
  padding: 0.35rem 0.95rem;
  border-radius: 999px;
  color: var(--ink);
  font-size: 0.95rem;
  font-weight: 600;
  text-decoration: none;
}
.nav a:hover { background: var(--surface-2); text-decoration: underline; text-underline-offset: 0.2em; }
.nav a[aria-current="page"] { background: var(--accent); color: var(--accent-ink); }
.nav a[aria-current="page"]:hover { background: var(--accent); text-decoration: none; }
.hero {
  display: grid;
  grid-template-columns: minmax(0, 1.1fr) minmax(0, 0.9fr);
  gap: clamp(2rem, 5vw, 4.5rem);
  align-items: center;
  padding-block: clamp(3rem, 7vw, 6rem) clamp(2.5rem, 5vw, 4rem);
}
.eyebrow {
  margin-bottom: 0.9rem;
  color: var(--accent);
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.16em;
  text-transform: uppercase;
}
.lead { max-width: 36rem; color: var(--muted); font-size: clamp(1.08rem, 1.4vw, 1.25rem); }
.lead.narrow { max-width: 40rem; }
.actions { display: flex; flex-wrap: wrap; gap: 0.75rem; margin-top: 1.75rem; }
.button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 2.9rem;
  padding: 0.6rem 1.35rem;
  border: 1px solid var(--accent);
  border-radius: 999px;
  font-size: 0.97rem;
  font-weight: 650;
  text-decoration: none;
}
.button:hover { text-decoration: underline; text-underline-offset: 0.2em; }
.button-primary { background: var(--accent); color: var(--accent-ink); }
.button-secondary { background: transparent; color: var(--accent); }
.button-secondary:hover { background: var(--accent-wash); }
.hero-art { width: 100%; height: auto; }
.principles { padding-block: clamp(1rem, 3vw, 2rem) clamp(2.5rem, 5vw, 4rem); }
.section-head { max-width: 40rem; margin-bottom: 1.75rem; }
.card-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1.1rem; }
.card { padding: 1.6rem; border: 1px solid var(--line); border-radius: var(--radius-md); background: var(--surface); }
.card-icon {
  display: inline-grid;
  place-items: center;
  width: 2.6rem;
  height: 2.6rem;
  margin-bottom: 1rem;
  border-radius: 0.85rem;
  background: var(--accent-wash);
  color: var(--accent);
}
.card-icon svg { width: 1.35rem; height: 1.35rem; }
.card p { margin-bottom: 0; color: var(--muted); }
.cta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 1.5rem;
  margin-block: 0 1rem;
  padding: clamp(1.6rem, 4vw, 3rem);
  border: 1px solid var(--line);
  border-radius: var(--radius-lg);
  background: var(--surface);
}
.cta h2 { margin-bottom: 0.5rem; }
.cta-text { max-width: 36rem; margin-bottom: 0; color: var(--muted); }
.page-head { max-width: 50rem; padding-block: clamp(3rem, 7vw, 5.5rem) clamp(1.75rem, 3vw, 2.5rem); }
.page-head .lead { margin-bottom: 0; }
.prose-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.5fr) minmax(16rem, 0.8fr);
  gap: clamp(1.5rem, 4vw, 3.5rem);
  align-items: start;
  padding-bottom: clamp(2.5rem, 5vw, 4rem);
}
.prose p { max-width: 42rem; }
.prose p + p { margin-top: 0.4rem; }
.fact-card { padding: 1.5rem; border: 1px solid var(--line); border-radius: var(--radius-md); background: var(--surface); }
.fact-card h2 {
  margin-bottom: 1rem;
  font-family: var(--font-body);
  font-size: 1.05rem;
  font-weight: 700;
  letter-spacing: normal;
}
.facts { margin: 0; }
.facts div {
  display: flex;
  justify-content: space-between;
  gap: 1rem;
  padding-block: 0.65rem;
  border-top: 1px solid var(--line);
}
.facts div:first-child { border-top: 0; padding-top: 0; }
.facts dt { color: var(--muted); font-size: 0.9rem; }
.facts dd { margin: 0; font-size: 0.92rem; font-weight: 600; text-align: right; }
.values { padding-bottom: clamp(3rem, 6vw, 4.5rem); }
.value-list { display: grid; border-top: 1px solid var(--line); }
.value-item {
  display: grid;
  grid-template-columns: 3rem minmax(0, 1fr);
  gap: 1rem;
  padding-block: 1.4rem;
  border-bottom: 1px solid var(--line);
}
.value-number { color: var(--accent); font-family: var(--font-display); font-size: 1.3rem; font-weight: 600; }
.value-item p { max-width: 46rem; margin-bottom: 0; color: var(--muted); }
.contact-card {
  max-width: 50rem;
  margin-bottom: clamp(3rem, 6vw, 4.5rem);
  padding: clamp(1.5rem, 3vw, 2.25rem);
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  background: var(--surface);
}
.contact-card h2 {
  margin-bottom: 0.4rem;
  font-family: var(--font-body);
  font-size: 1.05rem;
  font-weight: 700;
  letter-spacing: normal;
}
.contact-email { font-family: var(--font-display); font-size: clamp(1.35rem, 3vw, 1.9rem); line-height: 1.25; overflow-wrap: anywhere; }
.contact-note { max-width: 36rem; margin-bottom: 0; color: var(--muted); font-size: 0.95rem; }
.error-page { padding-bottom: clamp(4rem, 9vw, 7rem); }
.site-footer { margin-top: clamp(2rem, 5vw, 4rem); border-top: 1px solid var(--line); }
.footer-inner {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 0.5rem 2rem;
  padding-block: 1.75rem;
  color: var(--muted);
  font-size: 0.88rem;
}
.footer-inner p { margin: 0; }
.footer-brand { color: var(--ink); font-weight: 700; }
@media (max-width: 860px) {
  .hero { grid-template-columns: 1fr; }
  .hero-art { max-width: 28rem; }
  .card-grid { grid-template-columns: 1fr; }
  .prose-layout { grid-template-columns: 1fr; }
}
@media (max-width: 520px) {
  .wrap { width: min(100% - 1.75rem, var(--measure)); }
  .site-header .wrap { align-items: flex-start; }
  .actions .button { flex: 1 1 auto; }
  .cta .button { width: 100%; }
}
@media (forced-colors: active) {
  .button,
  .nav a,
  .card,
  .cta,
  .fact-card,
  .contact-card { border: 1px solid ButtonText; }
  :focus-visible { outline-color: Highlight; }
}
@media print {
  .site-header .nav,
  .actions,
  .site-footer { display: none; }
  body { background: #fff; color: #000; }
}
""";

    internal const string FaviconSvg = """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#1e5a44"/><path d="M15 44c1-17 12-27 34-28-1 21-12 31-30 30Z" fill="#f5f2ea"/><path d="M19 44c5-9 12-15 23-20" fill="none" stroke="#1e5a44" stroke-width="2.5" stroke-linecap="round"/></svg>
""";

    internal const string BrandMarkSvg = """
<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false"><rect width="32" height="32" rx="9" fill="var(--accent)"/><path d="M7 22c.6-8.6 6-13.6 17-14-.5 10.5-6 15.5-15 15Z" fill="var(--accent-ink)"/><path d="M9.5 22c2.4-4.5 6-7.5 11.5-10" fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-linecap="round"/></svg>
""";

    internal const string HeroArtSvg = """
<svg class="hero-art" viewBox="0 0 440 380" role="img" aria-labelledby="hero-art-title"><title id="hero-art-title">Abstract illustration of a single leaf with gentle arcs.</title><rect x="1" y="1" width="438" height="378" rx="36" fill="var(--surface)" stroke="var(--line)" stroke-width="2"/><circle cx="326" cy="92" r="58" fill="var(--accent-wash)"/><path d="M92 304C92 190 190 96 348 84c-2 142-98 236-256 220Z" fill="var(--accent)"/><path d="M116 292c54-66 124-122 212-178" fill="none" stroke="var(--accent-ink)" stroke-width="5" stroke-linecap="round"/><path d="M174 238c-8-32-2-60 16-86M232 188c26 2 50-6 70-26M150 270c-26 0-50-10-68-30" fill="none" stroke="var(--accent-ink)" stroke-width="4" stroke-linecap="round" opacity=".85"/><path d="M58 82h74M58 104h48" stroke="var(--line)" stroke-width="7" stroke-linecap="round"/><circle cx="368" cy="302" r="14" fill="var(--accent)"/><circle cx="398" cy="302" r="14" fill="var(--accent-wash)" stroke="var(--accent)" stroke-width="2"/><path d="M60 332h128" stroke="var(--line)" stroke-width="7" stroke-linecap="round"/></svg>
""";

    internal const string CompassIconSvg = """
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5"/><path d="M15.5 8.5 13.6 13.6 8.5 15.5l1.9-5.1 5.1-1.9Z"/></svg>
""";

    internal const string FeatherIconSvg = """
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M19 5c-6 .3-10 3.2-11 9l-2 5 5-2c5.8-1 8.7-5 8-12Z"/><path d="M6 18 15 9"/></svg>
""";

    internal const string PencilIconSvg = """
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M4 20l1-4L16 5l3 3L8 19l-4 1Z"/><path d="M14 7l3 3"/></svg>
""";
}

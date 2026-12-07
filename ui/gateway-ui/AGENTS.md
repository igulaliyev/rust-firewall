# Gateway Web UI (`ui/gateway-ui`) Agent Guidelines

## Mandatory Language Policy: English Only

- **All user-facing text in the admin panel (`ui/gateway-ui/`) MUST be written strictly in English.**
- This applies to every new feature, modification, bug fix, modal, label, heading, placeholder, tooltip, table header, empty state, badge, toast notification, error message, HTML attribute (`<html lang="en">`, `title`, `aria-label`), date/time formatting (`en-US` / UTC), and source comment inside `ui/gateway-ui/`.
- **Even if the user writes a prompt or feature request in Russian (or any other language), all UI copy and code added to `ui/gateway-ui/` must remain 100% English** unless the user explicitly asks to introduce multi-language i18n or change this policy.
- This invariant is also enforced automatically at build time by `scripts/bundle_assets.mjs`, which fails the build if `<html lang="en">` is missing or if any Cyrillic characters appear in `dist/index.html`, `dist/styles.css`, or `dist/app.js`.

## Additional UI Invariants

- **Air-Gap & Strict CSP:** No external resource URLs (`src=`, `<link>`, CSS `url()`, `fetch`), CDN links, `<style>`, inline `style=`, inline event handlers, `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `DOMParser`, `eval`, or `element.style.*`. Only explicitly allowlisted static `<a href="https://..." rel="noopener noreferrer">` navigation links in the footer are permitted by `scripts/bundle_assets.mjs`. Use pure DOM helpers in `src/dom.ts`.
- **Verification:** Always run `pnpm --dir ui/gateway-ui run typecheck` and `pnpm --dir ui/gateway-ui run build` (or `just ui-build`) after editing UI files so `ui/gateway-ui/dist/` stays up to date and audited.

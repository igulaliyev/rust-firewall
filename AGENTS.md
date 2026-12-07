# `rust-firewall` Agent Guidelines

## Admin Panel (`ui/gateway-ui`) — Strictly English Only

- All user-facing text, labels, navigation items, buttons, modals, placeholders, tooltips, error messages, toast notifications, HTML metadata (`<html lang="en">`), and comments in the admin panel (`ui/gateway-ui/`) **MUST be strictly in English**.
- When adding any new features, views, controls, or fixes to the admin panel, **always write UI text in English even if the user's request is in Russian or another language** (unless explicitly instructed otherwise).
- After any change in `ui/gateway-ui/`, run `just ui-build` (or `pnpm --dir ui/gateway-ui run typecheck && pnpm --dir ui/gateway-ui run build`). The bundler (`ui/gateway-ui/scripts/bundle_assets.mjs`) enforces both Strict CSP / Air-Gap and the English-only UI audit (no Cyrillic in built assets).
- See [ui/gateway-ui/AGENTS.md](ui/gateway-ui/AGENTS.md) for UI-specific invariants.

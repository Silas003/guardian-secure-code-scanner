---
name: xss
applies_to:
  - "**/*.tsx"
  - "**/*.jsx"
  - "**/*.vue"
  - "**/*.html"
  - "**/*.ejs"
  - "**/*.hbs"
  - "**/*.erb"
  - "**/templates/**"
  - "**/views/**"
  - "**/components/**"
---

# Cross-Site Scripting (XSS)

## What to inspect

Any point where data that originated from a user, another user, or an
external source is rendered into HTML, inserted into the DOM, or written into
a client-side script context, without the rendering layer's normal
auto-escaping.

## What constitutes a vulnerability (CWE-79)

- React/Next.js: `dangerouslySetInnerHTML` set from data that includes
  user-controlled content without sanitization.
- Vue: `v-html` bound to user-controlled content.
- Vanilla JS/DOM: `.innerHTML`, `.outerHTML`, `document.write()`, or
  `insertAdjacentHTML()` assigned from user-controlled content.
- Server-rendered templates (EJS/Handlebars/ERB/Jinja and similar) using an
  "unescaped" output tag (e.g. EJS `<%- %>` instead of `<%= %>`, Handlebars
  triple-stache `{{{ }}}`, Jinja `|safe`) on user-controlled content.
- Building a `<script>` tag's contents, an inline event handler
  (`onclick="..."`), or a `javascript:` URL from user-controlled content.
- Reflecting a value from the URL (query string, fragment, path segment) into
  the page without escaping — reflected XSS doesn't require a persisted
  value, only an attacker-crafted link.
- Setting `window.location`, `document.domain`, or `postMessage` target
  origin from user-controlled or unchecked input in a way that allows script
  execution or cross-origin leakage.

## Evidence required

Quote the exact rendering call or JSX/template expression, identify the data
source and confirm it is user-controlled (request param, DB field populated
from user input, another user's profile/content field), and state what
payload would execute as script in a victim's browser.

## Acceptable remediation patterns

- Use the framework's normal escaping output (`{variable}` in JSX, `{{
  variable }}` in Vue, `<%= %>` in EJS) instead of the raw/unescaped variant,
  unless the content is genuinely meant to be HTML and is sanitized first.
- When HTML rendering is genuinely required (e.g. a rich-text field), run the
  content through a dedicated HTML sanitizer (e.g. DOMPurify) configured with
  an allowlist of safe tags/attributes immediately before rendering — not a
  custom regex-based filter.
- Set a Content-Security-Policy that restricts script sources as defense in
  depth (see the `web-security-config` skill) — this does not replace
  escaping, it's a second layer.
- Validate and allowlist `postMessage` origins; never trust `event.origin`
  implicitly.

## Examples

Vulnerable (React — unsanitized HTML from user content):
```tsx
function Comment({ body }: { body: string }) {
  return <div dangerouslySetInnerHTML={{ __html: body }} />; // body is user-submitted
}
```
Fixed:
```tsx
function Comment({ body }: { body: string }) {
  return <div>{body}</div>; // React escapes by default
}
// or, if rich text is genuinely required:
function Comment({ body }: { body: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(body) }} />;
}
```

Vulnerable (reflected XSS from a query parameter):
```js
app.get("/search", (req, res) => {
  res.send(`<h1>Results for: ${req.query.q}</h1>`); // unescaped reflection
});
```
Fixed:
```js
app.get("/search", (req, res) => {
  res.send(`<h1>Results for: ${escapeHtml(req.query.q)}</h1>`);
});
```

## False-positive conditions

- The rendered value is a fixed, developer-controlled constant, never derived
  from user input at any point.
- The content is already sanitized by a dedicated HTML sanitizer **in the
  same code path you can see**, immediately before the unescaped render call
  — not merely sanitized "somewhere upstream" that you can't see.
- The framework's templating syntax used is actually its default-escaping
  form, not the raw/unescaped variant (verify the exact tag/attribute
  syntax — don't assume based on the file extension alone).

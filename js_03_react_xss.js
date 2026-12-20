export function view(html) {
  return { dangerouslySetInnerHTML: { __html: html } };
}

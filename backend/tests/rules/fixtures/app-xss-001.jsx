export function Comment({ body }) {
  // ruleid: APP-XSS-001.jsx
  return <div dangerouslySetInnerHTML={{__html: body}} />;
}

export function Static() {
  // ok: APP-XSS-001.jsx
  return <div dangerouslySetInnerHTML={{__html: "<b>hi</b>"}} />;
}

export function Safe({ body }) {
  // ok: APP-XSS-001.jsx
  return <div>{body}</div>;
}

function render(el, html) {
  // ruleid: APP-XSS-001.jsx
  el.innerHTML = html;
  // ok: APP-XSS-001.jsx
  el.innerHTML = "";
  // ok: APP-XSS-001.jsx
  el.textContent = html;
}

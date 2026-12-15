// Close codes: only send codes that RFC 6455 §7.4 allows in a Close frame.
//
// We often echo a peer's close code as-is (Room.webSocketClose). But some codes only "describe" how a connection ended
// and can never go into a Close frame: 1004 (reserved), 1005 (no status received), 1006 (connection closed without a Close frame),
// 1015 (TLS handshake failure). We used to block only 1005/1006/1015 and missed 1004; values in ranges the spec does not define
// (0–999, 1016–2999, 5000 and above), or non-integers, should not be echoed either.
//
// Sendable codes: 1000–1003, 1007–1014, 3000–4999. Anything else becomes 1000 (normal closure).
// Note: this is the most conservative set the spec allows; which codes the Cloudflare runtime actually accepts is not verified here.
export function safeCloseCode(code) {
  if (!Number.isInteger(code)) return 1000;
  if (code >= 1000 && code <= 1003) return code;
  if (code >= 1007 && code <= 1014) return code;
  if (code >= 3000 && code <= 4999) return code;
  return 1000;
}

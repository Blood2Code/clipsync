// Pairing QR content, identical to the Mac agent: clipsync://pair?s=<server>&c=<one-time code>&k=<key base64url>

function enc(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

export function pairUri(server: string, code: string, keyB64Url: string): string {
  return `clipsync://pair?s=${enc(server)}&c=${enc(code)}&k=${keyB64Url}`;
}

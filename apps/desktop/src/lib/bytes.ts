const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function textToBytes(text: string): Uint8Array {
  return encoder.encode(text);
}

/** UTF-8 decode, replacing invalid sequences with U+FFFD. For display only. */
export function bytesToText(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array, separator = " "): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(separator);
}

/** Parse hex written compact, spaced, or as `0x41` / `\x41` tokens. */
export function hexToBytes(text: string): Uint8Array {
  const clean = text
    .split(/[\s:,]+/)
    .map((token) => token.replace(/^0x/i, "").replace(/\\x/gi, ""))
    .join("");
  if (clean.length % 2 !== 0) {
    throw new Error("Invalid hex input: odd number of hexadecimal characters");
  }
  if (clean.length > 0 && !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex input: contains non-hexadecimal characters");
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** True when the bytes are valid UTF-8 without control characters other than tab, CR, LF. */
export function isPrintableText(bytes: Uint8Array): boolean {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return false;
  }
  // biome-ignore lint/suspicious/noControlCharactersInRegex: detecting control characters is the point
  return !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text);
}

/** Offset-prefixed hex dump rows of `width` bytes. */
export function hexDumpRows(
  bytes: Uint8Array,
  width = 16,
): Array<{ offset: number; bytes: Uint8Array }> {
  const rows: Array<{ offset: number; bytes: Uint8Array }> = [];
  for (let offset = 0; offset < bytes.length; offset += width) {
    rows.push({ offset, bytes: bytes.subarray(offset, offset + width) });
  }
  return rows;
}

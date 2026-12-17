import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import plugin from "../plugin/plugin.json";

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32(data: Buffer): number {
  let c = 0xffffffff;
  for (const byte of data) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** Walks every chunk, verifying CRCs, and decompresses the image data. */
function inspectPng(file: Buffer) {
  expect(file.subarray(0, 8).equals(PNG_SIGNATURE)).toBe(true);
  const types: string[] = [];
  const idat: Buffer[] = [];
  let offset = 8;
  while (offset + 12 <= file.length) {
    const length = file.readUInt32BE(offset);
    const typeAndData = file.subarray(offset + 4, offset + 8 + length);
    expect(typeAndData.length).toBe(4 + length);
    const type = typeAndData.subarray(0, 4).toString("latin1");
    expect(file.readUInt32BE(offset + 8 + length), `CRC of ${type}`).toBe(crc32(typeAndData));
    types.push(type);
    if (type === "IDAT") idat.push(typeAndData.subarray(4));
    offset += 12 + length;
    if (type === "IEND") break;
  }
  expect(types[0]).toBe("IHDR");
  expect(types.at(-1)).toBe("IEND");
  expect(offset).toBe(file.length);

  const ihdr = file.subarray(16, 29);
  const width = ihdr.readUInt32BE(0);
  const height = ihdr.readUInt32BE(4);
  const bitDepth = ihdr[8];
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ihdr[9]] ?? 0;
  const pixels = inflateSync(Buffer.concat(idat));
  // One filter byte per row plus the packed samples (non-interlaced images).
  expect(ihdr[12]).toBe(0);
  expect(pixels.length).toBe(height * (1 + Math.ceil((width * channels * bitDepth) / 8)));
  return { width, height };
}

describe("plugin assets", () => {
  const ui = plugin.extensions["com.openai"].interface as Record<string, unknown>;

  it.each(["logo", "composerIcon"])("%s is a complete, square PNG", (key) => {
    const path = new URL(`../plugin/${String(ui[key]).replace(/^\.\//, "")}`, import.meta.url);
    const { width, height } = inspectPng(readFileSync(path));
    expect(width).toBe(height);
    expect(width).toBeGreaterThanOrEqual(256);
  });

  it("ships a well-formed SVG source", () => {
    const svg = readFileSync(new URL("../plugin/assets/icon.svg", import.meta.url), "utf8");
    expect(svg.trimStart().startsWith("<svg")).toBe(true);
    expect(svg.trimEnd().endsWith("</svg>")).toBe(true);
    expect(svg).not.toMatch(/<script|href=|on[a-z]+=/i);
  });
});

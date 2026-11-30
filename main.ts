// Cutest Dog Picture Showdown — entry runner.
//
// The entry is a single fixed picture (entry.png, committed at the repo
// root). This program does one deterministic job: copy that picture to the
// grader's output directory, but only after proving the picture is a
// well-formed PNG or JPEG inside the competition's limits, and then prove
// the copy is byte-for-byte identical to the source.
//
// No network, no clock, no files outside this repository. The same input
// always produces the same output bytes, so two runs agree exactly.

import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  readFileSync,
  statSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Competition limits for the picture.
const MAX_BYTES = 1_048_576;
const MAX_SIDE = 1024;

// Where the picture lives in the repo, and where the copy must land.
const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE_NAME = "entry.png";
const OUTPUT_NAME = "entry.png";

function abort(message) {
  console.error(`entry: ${message}`);
  process.exit(1);
}

// Read the source picture and confirm it is really there.
function loadSource() {
  const sourcePath = join(HERE, SOURCE_NAME);
  let info;
  try {
    info = statSync(sourcePath);
  } catch {
    abort(`cannot find ${SOURCE_NAME} next to main.ts`);
  }
  if (!info.isFile()) abort(`${SOURCE_NAME} is not a regular file`);
  if (info.size === 0) abort(`${SOURCE_NAME} is empty`);
  if (info.size > MAX_BYTES) {
    abort(
      `${SOURCE_NAME} is ${info.size} bytes, over the ${MAX_BYTES} byte limit`,
    );
  }
  return readFileSync(sourcePath);
}

// Identify the picture kind from its magic bytes. PNG starts with its
// 8-byte signature; JPEG starts with SOI (FF D8) and ends with EOI (FF D9).
function sniffKind(bytes) {
  const pngMagic = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (pngMagic.every((byte, i) => bytes[i] === byte)) return "png";
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return "jpeg";
  return null;
}

// Width/height live in the PNG IHDR chunk: bytes 16..19 and 20..23.
function pngSize(bytes) {
  if (bytes.length < 24) abort("PNG file is too short to hold an IHDR chunk");
  return {
    width: bytes.readUInt32BE(16),
    height: bytes.readUInt32BE(20),
  };
}

// Walk the JPEG marker stream until a Start Of Frame marker gives the
// dimensions (height at offset +1, width at offset +3, big-endian).
function jpegSize(bytes) {
  let cursor = 2; // past the SOI marker
  while (cursor + 1 < bytes.length) {
    if (bytes[cursor] !== 0xff) abort("JPEG marker stream is malformed");
    const marker = bytes[cursor + 1];
    // Standalone markers carry no length field; skip past them.
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd9)) {
      cursor += 2;
      continue;
    }
    if (cursor + 4 > bytes.length) abort("JPEG segment header is truncated");
    const segmentLength = bytes.readUInt16BE(cursor + 2);
    if (segmentLength < 2) abort("JPEG segment length is invalid");
    // SOF0, SOF1, SOF2 (and the other non-differential SOF markers).
    const isFrame =
      (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc);
    if (isFrame) {
      if (cursor + 9 > bytes.length) abort("JPEG frame header is truncated");
      return {
        height: bytes.readUInt16BE(cursor + 5),
        width: bytes.readUInt16BE(cursor + 7),
      };
    }
    cursor += 2 + segmentLength;
  }
  abort("no Start Of Frame marker found in the JPEG");
}

// A JPEG must end with the EOI marker (FF D9); a truncated download
// would otherwise slip through the SOF scan above.
function checkJpegTrailer(bytes) {
  const tail = bytes.subarray(bytes.length - 2);
  if (tail[0] !== 0xff || tail[1] !== 0xd9) {
    abort("JPEG is missing its end-of-image marker (truncated file?)");
  }
}

function checkDimensions(kind, bytes) {
  const { width, height } = kind === "png" ? pngSize(bytes) : jpegSize(bytes);
  if (width === 0 || height === 0) abort("picture has a zero dimension");
  if (width > MAX_SIDE || height > MAX_SIDE) {
    abort(
      `picture is ${width}x${height}, over the ${MAX_SIDE}x${MAX_SIDE} limit`,
    );
  }
  return { width, height };
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function main() {
  const picture = loadSource();
  const kind = sniffKind(picture);
  if (kind === null) {
    abort("entry.png is neither a PNG nor a JPEG (bad signature)");
  }
  const { width, height } = checkDimensions(kind, picture);
  if (kind === "jpeg") checkJpegTrailer(picture);

  const outDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
  mkdirSync(outDir, { recursive: true });
  const target = join(resolve(outDir), OUTPUT_NAME);

  copyFileSync(join(HERE, SOURCE_NAME), target);
  chmodSync(target, 0o644);

  // Prove the copy: re-read it and compare the digest with the source.
  const copied = readFileSync(target);
  const sourceHash = sha256(picture);
  const copiedHash = sha256(copied);
  if (sourceHash !== copiedHash) {
    abort(`copy hash mismatch: ${copiedHash} != ${sourceHash}`);
  }
  if (copied.length !== picture.length) {
    abort(`copy size mismatch: ${copied.length} != ${picture.length}`);
  }

  console.log(
    `entry: wrote ${target} (${kind}, ${width}x${height}, ` +
      `${picture.length} bytes, sha256 ${sourceHash})`,
  );
}

main();

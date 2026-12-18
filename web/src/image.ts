// Turns a picked/pasted image into what gets encrypted: the original bytes when they are already small and
// efficient (JPEG, WebP), WebP when that is smaller (PNG screenshots), plus a tiny preview.
import { type ImageMeta } from './blob.js';

export const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const THUMB_SIDE = 240;

export interface PreparedImage { bytes: Uint8Array<ArrayBuffer>; meta: Omit<ImageMeta, 'blob'> }

function canvasBlob(c: HTMLCanvasElement, type: string, quality?: number): Promise<Blob | null> {
  return new Promise((resolve) => c.toBlob(resolve, type, quality));
}

function draw(bmp: ImageBitmap, w: number, h: number): HTMLCanvasElement {
  const c = document.createElement('canvas');
  c.width = w; c.height = h;
  c.getContext('2d')!.drawImage(bmp, 0, 0, w, h);
  return c;
}

export async function prepareImage(file: Blob): Promise<PreparedImage> {
  if (!/^image\/(png|jpeg|webp|gif)$/.test(file.type)) throw new Error('Only PNG, JPEG, WebP and GIF images are supported');
  if (file.size > MAX_IMAGE_BYTES) throw new Error('This image is larger than 10 MB');
  const bmp = await createImageBitmap(file);
  let blob: Blob = file;
  if (file.type === 'image/png') {
    // screenshots shrink a lot as WebP; keep the PNG if WebP does not help (or the browser cannot encode it)
    const webp = await canvasBlob(draw(bmp, bmp.width, bmp.height), 'image/webp', 1);
    if (webp && webp.type === 'image/webp' && webp.size < file.size * 0.9) blob = webp;
  }
  const s = Math.min(1, THUMB_SIDE / Math.max(bmp.width, bmp.height));
  const thumbBlob = await canvasBlob(draw(bmp, Math.max(1, Math.round(bmp.width * s)), Math.max(1, Math.round(bmp.height * s))), 'image/jpeg', 0.7);
  const thumb = thumbBlob ? btoa(String.fromCharCode(...new Uint8Array(await thumbBlob.arrayBuffer()))) : undefined;
  const meta = { mime: blob.type, w: bmp.width, h: bmp.height, size: blob.size, thumb, thumbMime: thumb ? 'image/jpeg' : undefined };
  bmp.close();
  return { bytes: new Uint8Array(await blob.arrayBuffer()), meta };
}

/** Clipboards only accept PNG for images, whatever the original was. */
export async function toPng(blob: Blob): Promise<Blob> {
  if (blob.type === 'image/png') return blob;
  const bmp = await createImageBitmap(blob);
  const png = await canvasBlob(draw(bmp, bmp.width, bmp.height), 'image/png');
  bmp.close();
  if (!png) throw new Error('Could not convert the image');
  return png;
}

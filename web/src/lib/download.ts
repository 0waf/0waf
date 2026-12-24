export interface BlobDownload {
  content: string | Blob;
  contentType: string;
  filename: string;
}

/** Returns a clear reason when the browser cannot create a Blob download. */
export function browserDownloadUnavailableReason(): string | null {
  if (
    typeof Blob === 'undefined'
    || typeof document === 'undefined'
    || !document.body
    || typeof window === 'undefined'
  ) {
    return '当前浏览器不支持 Blob 文件下载（缺少 Blob 或 DOM API）。';
  }
  if (
    typeof URL === 'undefined'
    || typeof URL.createObjectURL !== 'function'
    || typeof URL.revokeObjectURL !== 'function'
  ) {
    return '当前浏览器不支持 Blob URL 下载（缺少 URL.createObjectURL 或 URL.revokeObjectURL）。';
  }
  return null;
}

/**
 * Triggers a browser download via a temporary anchor and always cleans up the
 * object URL and anchor, including when the click fails.
 */
export function triggerBlobDownload({ content, contentType, filename }: BlobDownload): void {
  const unsupported = browserDownloadUnavailableReason();
  if (unsupported) throw new Error(unsupported);

  const blob = typeof content === 'string'
    ? new Blob([content], { type: contentType })
    : content;
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  try {
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.rel = 'noopener';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
  } finally {
    anchor.remove();
    // Let the browser start the download before releasing the object URL.
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 0);
  }
}

export interface ClipboardDeps {
  clipboard?: { writeText(text: string): Promise<void> };
  execCopy: (text: string) => boolean;
}

/** Legacy hidden-textarea copy used when the async Clipboard API is missing or denied. */
export function legacyExecCopy(text: string): boolean {
  if (typeof document === 'undefined') return false;
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

/**
 * Copies text and resolves `true` ONLY if a copy actually succeeded, so the UI never
 * shows a fake "Copied!" confirmation.
 */
export async function copyTextToClipboard(
  text: string,
  deps: ClipboardDeps = {
    clipboard: typeof navigator !== 'undefined' ? navigator.clipboard : undefined,
    execCopy: legacyExecCopy,
  }
): Promise<boolean> {
  if (deps.clipboard && typeof deps.clipboard.writeText === 'function') {
    try {
      await deps.clipboard.writeText(text);
      return true;
    } catch {
      // Permission denied / insecure context -> try legacy path below
    }
  }
  try {
    return deps.execCopy(text);
  } catch {
    return false;
  }
}

/**
 * Decides whether the SPA should probe `/api/health` for the optional Node backend.
 *
 * Static zero-cost hosts (GitHub Pages, Vercel static) have no backend: probing there
 * produces a failed 404 request (GitHub Pages) or an HTML rewrite (Vercel). The Node
 * server injects `<meta name="sentineldag-runtime" content="node">` into index.html, and
 * the Vite dev server proxies `/api`, so only those two cases are probed.
 */
export interface BackendProbeEnv {
  devServer: boolean;
  runtimeMarker: string | null;
}

export function shouldProbeBackend(env: BackendProbeEnv): boolean {
  return env.devServer || env.runtimeMarker === 'node';
}

interface MetaQueryable {
  querySelector(selector: string): { getAttribute(name: string): string | null } | null;
}

export function readRuntimeMarker(doc: MetaQueryable | undefined): string | null {
  if (!doc) return null;
  const el = doc.querySelector('meta[name="sentineldag-runtime"]');
  return el?.getAttribute('content') ?? null;
}

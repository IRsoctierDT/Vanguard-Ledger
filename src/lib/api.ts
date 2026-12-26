/**
 * API access layer.
 *
 * Normal mode: requests go to the Express backend (server.ts).
 *
 * Static preview mode (VITE_STATIC_PREVIEW=true): there is no backend, so
 * requests are answered from preview-snapshot.json, which
 * scripts/build-preview-snapshot.ts records by running the real lab engine at
 * build time. Only the built-in payload presets are recorded; custom payloads
 * need the local server.
 */

export const IS_STATIC_PREVIEW = import.meta.env.VITE_STATIC_PREVIEW === 'true';

export const STATIC_PREVIEW_NOTICE =
  'Static preview: lab results are recorded output from the real engine, captured at build time. ' +
  'Clone the repository and run `npm run dev` for live execution and custom payloads.';

interface PreviewSnapshot {
  generatedAt: string;
  verifyAll: unknown;
  tests: Record<string, unknown>;
  files: Record<string, string>;
}

/** Key format shared with scripts/build-preview-snapshot.ts. */
export function labTestKey(
  vulnId: string,
  mode: string,
  payload: string,
  secondaryPayload: string,
): string {
  return JSON.stringify([vulnId, mode, payload, secondaryPayload]);
}

let snapshotPromise: Promise<PreviewSnapshot> | null = null;

function loadSnapshot(): Promise<PreviewSnapshot> {
  if (!snapshotPromise) {
    snapshotPromise = fetch(`${import.meta.env.BASE_URL}preview-snapshot.json`).then((res) => {
      if (!res.ok) {
        throw new Error(`Preview snapshot unavailable (HTTP ${res.status})`);
      }
      return res.json() as Promise<PreviewSnapshot>;
    });
  }
  return snapshotPromise;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function answerFromSnapshot(path: string, init?: RequestInit): Promise<Response> {
  const url = new URL(path, 'http://preview.invalid');

  if (url.pathname === '/api/health') {
    return jsonResponse({ status: 'preview' });
  }

  const snapshot = await loadSnapshot();

  if (url.pathname === '/api/audit/verify-all') {
    return jsonResponse(snapshot.verifyAll);
  }

  if (url.pathname === '/api/audit/test') {
    let body: { vulnId?: unknown; mode?: unknown; payload?: unknown; secondaryPayload?: unknown };
    try {
      body = JSON.parse(typeof init?.body === 'string' ? init.body : '{}');
    } catch {
      return jsonResponse({ error: 'Invalid audit test request payload.' }, 400);
    }
    const key = labTestKey(
      String(body.vulnId ?? ''),
      String(body.mode ?? ''),
      String(body.payload ?? ''),
      String(body.secondaryPayload ?? ''),
    );
    const recorded = snapshot.tests[key];
    if (recorded === undefined) {
      return jsonResponse(
        {
          error:
            'Custom payloads are not available in the static preview. Choose a preset, or run the project locally (`npm run dev`) to execute custom payloads against the live engine.',
        },
        400,
      );
    }
    return jsonResponse(recorded);
  }

  if (url.pathname === '/api/repo/file') {
    const requested = url.searchParams.get('path') ?? '';
    if (!Object.prototype.hasOwnProperty.call(snapshot.files, requested)) {
      return jsonResponse({ error: 'Requested repository file is not available.' }, 404);
    }
    return jsonResponse({ path: requested, content: snapshot.files[requested] });
  }

  return jsonResponse({ error: 'Not available in the static preview.' }, 404);
}

export function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  if (IS_STATIC_PREVIEW) {
    return answerFromSnapshot(path, init);
  }
  return fetch(path, init);
}

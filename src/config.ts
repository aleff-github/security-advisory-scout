export interface UpstreamConfigSource {
  NVD_API_KEY?: string;
}

let nvdApiKey: string | undefined;

/**
 * Applies deployment configuration. Worker bindings are identical for every
 * request served by an isolate, so module-level state is safe here.
 * Malformed keys are ignored rather than forwarded upstream.
 */
export function configureUpstreams(env: UpstreamConfigSource | undefined): void {
  const key = env?.NVD_API_KEY?.trim();
  nvdApiKey = key && /^[A-Za-z0-9-]{8,64}$/.test(key) ? key : undefined;
}

export function getNvdApiKey(): string | undefined {
  return nvdApiKey;
}

export function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

export function problemResponse(
  status: number,
  title: string,
  detail: string,
  options: string | { instance?: string; headers?: Record<string, string> } = {},
): Response {
  const normalized = typeof options === 'string' ? { instance: options } : options;
  return new Response(JSON.stringify({
    type: 'about:blank',
    title,
    status,
    detail,
    ...(normalized.instance ? { instance: normalized.instance } : {}),
  }), {
    status,
    headers: {
      'content-type': 'application/problem+json',
      ...normalized.headers,
    },
  });
}

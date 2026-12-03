// Response envelope (SPEC section 9).
export const ERRORS = {
  bad_request: [400, "Bad request. | Solicitud inválida."],
  unauthorized: [401, "Missing or invalid API key. | Falta la clave de API o no es válida."],
  forbidden_scope: [403, "This API key lacks the required scope. | Esta clave de API no tiene el permiso requerido."],
  not_found: [404, "Not found. | No encontrado."],
  rate_limited: [429, "Rate limit exceeded. Retry later. | Límite de ritmo excedido. Reintentá más tarde."],
  quota_exceeded: [429, "Monthly quota exceeded. | Cuota mensual excedida."],
  upstream_unavailable: [503, "Upstream source unavailable; try again later. | La fuente no está disponible; probá más tarde."],
  internal: [500, "Internal error. | Error interno."],
} as const;

export type ErrorCode = keyof typeof ERRORS;

export const statusFor = (code: ErrorCode): number => ERRORS[code][0];

export const successBody = (data: unknown, meta: Record<string, unknown> = {}) => ({ data, meta });

/** Never pass upstream or internal text as `message`. */
export const errorBody = (code: ErrorCode, message?: string) => ({
  error: { code, status: ERRORS[code][0], message: message ?? ERRORS[code][1] },
});

export const errorHeaders = (code: ErrorCode): Record<string, string> =>
  code === "unauthorized" ? { "WWW-Authenticate": "Bearer" } : {};

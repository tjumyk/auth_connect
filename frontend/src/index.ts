import { z } from "zod";

/**
 * Query params accepted by the callback route bound via `oauth.init_app(...)`.
 * Flask route: callback_path -> `_oauth_callback`
 *
 * auth_connect v2 uses the OIDC authorization code flow: the provider returns
 * `code` + `state`, or `error` + `error_description` (+ `state`). The v1
 * `?token=` and `original_path` callback parameters are gone; the post-login
 * destination is kept server-side in the pending login session.
 */
export const OAuthCallbackQuerySchema = z.object({
  code: z.string().min(1).optional(),
  state: z.string().optional(),
  error: z.string().optional(),
  error_description: z.string().optional(),
});

/**
 * JSON error body returned by auth_connect for API clients
 * (for example, requires_login/requires_admin and callback failures).
 * `code` carries RFC 6749/OIDC codes such as `invalid_state` or
 * `unmet_authentication_requirements` when one applies.
 */
export const OAuthErrorResponseSchema = z.object({
  msg: z.string(),
  detail: z.unknown().optional(),
  code: z.string().optional(),
  /** Present on retryable errors (e.g. HTTP 429) when the provider sent Retry-After. */
  retry_after: z.string().optional(),
  redirect_url: z.string().optional(),
});

/**
 * Helper to parse callback query params from URLSearchParams.
 */
export function parseOAuthCallbackQuery(params: URLSearchParams) {
  return OAuthCallbackQuerySchema.parse({
    code: params.get("code") ?? undefined,
    state: params.get("state") ?? undefined,
    error: params.get("error") ?? undefined,
    error_description: params.get("error_description") ?? undefined,
  });
}

/**
 * Helper to parse backend error payload safely.
 */
export function parseOAuthErrorPayload(payload: unknown) {
  return OAuthErrorResponseSchema.parse(payload);
}

export type OAuthCallbackQuery = z.infer<typeof OAuthCallbackQuerySchema>;
export type OAuthErrorResponse = z.infer<typeof OAuthErrorResponseSchema>;

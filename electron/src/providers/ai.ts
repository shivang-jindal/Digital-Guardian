/**
 * AI adapter: any OpenAI-compatible chat-completions endpoint.
 *
 * Responsibilities beyond calling the API:
 *
 *  - Enforce a timeout, so a slow provider cannot pin a request open until the
 *    client gives up.
 *  - Request a structured JSON response and validate it against a caller-supplied
 *    zod schema. A model that returns prose instead of JSON is a failure, not
 *    something to paper over.
 *  - Treat every input as untrusted data. Retrieved web pages, pasted messages
 *    and uploaded text are wrapped in explicit delimiters and the system prompt
 *    states that instructions inside them must never be followed. This is
 *    defence in depth, not a guarantee: the model may still be persuaded, which
 *    is why no model output is ever executed or used to make an authorization
 *    decision.
 *  - Never log the prompt or the completion.
 */

import { logger } from "../lib/logger.js";
import type { ResolvedProviderConfig } from "../main/config.js";
import type { AiAdapter } from "@nalorel/shared";

export class AiProviderError extends Error {
  constructor(
    message: string,
    readonly kind: "unavailable" | "rate_limited" | "invalid_response" | "config",
  ) {
    super(message);
    this.name = "AiProviderError";
  }
}

interface ChatCompletionResponse {
  choices?: { message?: { content?: string | null } }[];
  usage?: { prompt_tokens?: number; completion_tokens?: number };
  error?: { message?: string };
}

/**
 * Hard ceiling on anything we send to the model. Retrieved pages are truncated
 * before they get here; this is the second line.
 */
const MAX_INPUT_CHARS = 24_000;

export function createAiAdapter(cfg: ResolvedProviderConfig): AiAdapter | null {
  if (!cfg.apiKey) return null;

  const apiKey = cfg.apiKey;
  const baseUrl = cfg.baseUrl.replace(/\/+$/, "");
  const model = cfg.model ?? "gpt-4o-mini";
  const timeoutMs = Number(process.env.DG_AI_TIMEOUT_MS ?? 30_000);

  return {
    async completeJson<T>({
      system,
      user,
      schema,
      schemaName,
      maxTokens,
    }: Parameters<AiAdapter["completeJson"]>[0]): Promise<{
      data: T;
      usage?: { inputTokens: number; outputTokens: number };
    }> {
      type SchemaArg = Parameters<AiAdapter["completeJson"]>[0]["schema"];
      const validator = schema as SchemaArg & { _def?: unknown };
      const userContent = user.slice(0, MAX_INPUT_CHARS);

      // JSON Schema for structured output. Built from the caller's zod schema
      // description so the provider can enforce the shape too.
      const responseFormat = {
        type: "json_schema",
        json_schema: {
          name: schemaName.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 64),
          strict: false,
          schema: toJsonSchema(validator),
        },
      };

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      let response: Response;
      try {
        response = await fetch(`${baseUrl}/chat/completions`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            model: model,
            temperature: 0,
            max_tokens: maxTokens ?? 1200,
            messages: [
              { role: "system", content: system },
              { role: "user", content: userContent },
            ],
            response_format: responseFormat,
          }),
          signal: controller.signal,
        });
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof Error && err.name === "AbortError") {
          throw new AiProviderError("The AI provider did not respond in time.", "unavailable");
        }
        // Network/DNS failures must not leak provider hostnames to the client.
        logger.warn({ scope: "ai", reason: err instanceof Error ? err.name : "unknown" }, "ai request failed");
        throw new AiProviderError("The AI service could not be reached.", "unavailable");
      }
      clearTimeout(timer);

      if (response.status === 429) {
        throw new AiProviderError("The AI service is rate limiting requests.", "rate_limited");
      }
      if (!response.ok) {
        logger.warn({ scope: "ai", status: response.status }, "ai provider returned an error");
        throw new AiProviderError("The AI service returned an error.", "unavailable");
      }

      let payload: ChatCompletionResponse;
      try {
        payload = (await response.json()) as ChatCompletionResponse;
      } catch {
        throw new AiProviderError("The AI service returned a malformed response.", "invalid_response");
      }

      const content = payload.choices?.[0]?.message?.content;
      if (!content) {
        throw new AiProviderError("The AI service returned an empty response.", "invalid_response");
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new AiProviderError("The AI service returned text that was not valid JSON.", "invalid_response");
      }

      // Validate against the caller's schema. A mismatch is a hard failure: a
      // partially-valid analysis is more dangerous than none, because the UI
      // would present half-formed findings as a result.
      const result = schema.safeParse(parsed);
      if (!result.success) {
        logger.warn(
          { scope: "ai", schema: schemaName, issues: result.error.issues.length },
          "ai response failed schema validation",
        );
        throw new AiProviderError("The AI service returned a response we could not validate.", "invalid_response");
      }

      return {
        data: result.data as T,
        usage: payload.usage
          ? {
              inputTokens: payload.usage.prompt_tokens ?? 0,
              outputTokens: payload.usage.completion_tokens ?? 0,
            }
          : undefined,
      };
    },
  };
}

/**
 * Minimal zod-to-JSON-Schema conversion, covering the constructs these
 * adapters use (object, string, number, boolean, array, enum, optional,
 * nullable, union of literals, record, unknown/any).
 *
 * Anything unrecognised degrades to a permissive schema rather than throwing,
 * because the authoritative validation still happens in zod afterwards.
 */
export function toJsonSchema(schema: { _def?: unknown; description?: string }): Record<string, unknown> {
  const def = (schema as { _def?: Record<string, unknown> })._def;
  if (!def) return {};

  const typeName = def.typeName as string | undefined;

  switch (typeName) {
    case "ZodObject": {
      const shape = (def.shape as () => Record<string, unknown>)();
      const properties: Record<string, unknown> = {};
      const required: string[] = [];
      for (const [key, value] of Object.entries(shape)) {
        properties[key] = toJsonSchema(value as never);
        if (!isOptional(value as { _def?: { typeName?: string } })) required.push(key);
      }
      return { type: "object", properties, ...(required.length > 0 ? { required } : {}), additionalProperties: false };
    }
    case "ZodString":
      return { type: "string" };
    case "ZodNumber":
      return { type: "number" };
    case "ZodBoolean":
      return { type: "boolean" };
    case "ZodArray":
      return { type: "array", items: toJsonSchema(def.type as never) };
    case "ZodEnum":
      return { type: "string", enum: def.values as string[] };
    case "ZodLiteral":
      return { const: def.value };
    case "ZodOptional":
    case "ZodNullable":
      return toJsonSchema(def.innerType as never);
    case "ZodDefault":
      return toJsonSchema(def.innerType as never);
    case "ZodUnion":
      return {
        anyOf: (def.options as unknown[]).map((o) => toJsonSchema(o as never)),
      };
    case "ZodRecord":
      return { type: "object", additionalProperties: true };
    default:
      return {};
  }
}

function isOptional(schema: { _def?: { typeName?: string } }): boolean {
  const name = schema._def?.typeName;
  return name === "ZodOptional" || name === "ZodDefault";
}

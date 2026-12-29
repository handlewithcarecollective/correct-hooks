import { parseArgs } from "node:util";

import { serve } from "@hono/node-server";
import { Hono } from "hono";

import {
  CreatePublicVerifyingKeySetError,
  JoinSignaturesError,
  PublicVerifyingKeySet,
  SecretSigningKey,
  SignError,
  Verifier,
  VerifyError,
  createPublicVerifyingKeySet,
  decodeBase64,
  generateSecretSigningKey,
  joinSignatures,
  sign,
  verifyWithTime,
  type Algorithm,
  type VerifierConfig,
} from "../src/index.ts";

interface GenerateSecretSigningKeyRequest {
  algorithm?: Algorithm | null;
}

interface ApiResponse<T> {
  output: T | null;
  error: string | null;
}

interface CreatePublicVerifyingKeySetRequest {
  keys: unknown[];
}

interface SignRequest {
  webhookId: string;
  targetId: string;
  method: string;
  body: string;
  signingKey: unknown;
}

interface JoinSignaturesRequest {
  signatures: string[];
}

interface VerifyWithTimeRequest {
  targetId: string;
  method: string;
  correctHooksSignature: string;
  body: string;
  signatureTtlSeconds: number;
  publicVerifyingKeySet: unknown;
  now: number;
}

interface RegisterPublicVerifyingKeySetRequest {
  publicVerifyingKeySet?: unknown;
  delayMillis?: number | null;
  error?: boolean | null;
}

interface VerifyWithTimeWithVerifierRequest {
  targetId: string;
  method: string;
  correctHooksSignature: string;
  body: string;
  now: number;
}

interface KeySetData {
  keySet: unknown;
  fetchCount: number;
  delayMillis: number | null;
  error: boolean;
}

const publicVerifyingKeySets = new Map<string, KeySetData>();
const verifiers = new Map<string, Verifier>();

function ok<T>(output: T): ApiResponse<T> {
  return { output, error: null };
}

function fail<T>(error: string): ApiResponse<T> {
  return { output: null, error };
}

const app = new Hono();

app.get("/health", (c) => c.body(null, 200));

app.post("/generate_secret_signing_key", async (c) => {
  const request = await c.req.json<GenerateSecretSigningKeyRequest>();
  return c.json(generateSecretSigningKey(request.algorithm ?? undefined));
});

app.post("/create_public_verifying_key_set", async (c) => {
  const request = await c.req.json<CreatePublicVerifyingKeySetRequest>();
  try {
    const keys = request.keys.map((key) => SecretSigningKey.fromJson(key));
    const result = createPublicVerifyingKeySet(keys);
    return c.json(ok(result));
  } catch (err) {
    if (err instanceof CreatePublicVerifyingKeySetError) {
      return c.json(fail(err.name));
    }
    throw err;
  }
});

app.post("/sign", async (c) => {
  const request = await c.req.json<SignRequest>();
  const signingKey = SecretSigningKey.fromJson(request.signingKey);
  try {
    const body = decodeBase64(request.body);
    const result = sign({
      webhookId: request.webhookId,
      targetId: request.targetId,
      method: request.method,
      requestBody: body,
      secretSigningKey: signingKey,
    });
    return c.json(ok(result));
  } catch (err) {
    if (err instanceof SignError) {
      return c.json(fail(err.name));
    }
    throw err;
  }
});

app.post("/join_signatures", async (c) => {
  const request = await c.req.json<JoinSignaturesRequest>();
  try {
    return c.json(ok(joinSignatures(request.signatures)));
  } catch (err) {
    if (err instanceof JoinSignaturesError) {
      return c.json(fail(err.name));
    }
    throw err;
  }
});

app.post("/verify_with_time", async (c) => {
  const request = await c.req.json<VerifyWithTimeRequest>();
  const publicVerifyingKeySet = PublicVerifyingKeySet["fromJson"](request.publicVerifyingKeySet);
  try {
    const body = decodeBase64(request.body);
    const result = verifyWithTime(
      {
        targetId: request.targetId,
        method: request.method,
        correctHooksSignature: request.correctHooksSignature,
        requestBody: body,
      },
      request.signatureTtlSeconds,
      publicVerifyingKeySet,
      request.now,
    );
    return c.json(ok(result));
  } catch (err) {
    if (err instanceof VerifyError) {
      return c.json(fail(err.name));
    }
    throw err;
  }
});

app.post("/register_public_verifying_key_set/:id", async (c) => {
  const request = await c.req.json<RegisterPublicVerifyingKeySetRequest>();
  const id = c.req.param("id");
  if (request.publicVerifyingKeySet) {
    publicVerifyingKeySets.set(id, {
      keySet: request.publicVerifyingKeySet,
      fetchCount: publicVerifyingKeySets.get(id)?.fetchCount ?? 0,
      delayMillis: request.delayMillis ?? null,
      error: request.error === true,
    });
  } else {
    publicVerifyingKeySets.delete(id);
  }
  return c.body(null, 200);
});

app.get("/get_public_verifying_key_set/:id", async (c) => {
  const id = c.req.param("id");
  const keySetData = publicVerifyingKeySets.get(id);
  if (keySetData === undefined) {
    return c.body(null, 404);
  }
  if (keySetData.delayMillis !== null) {
    await new Promise((resolve) => setTimeout(resolve, keySetData.delayMillis!));
  }
  keySetData.fetchCount += 1;
  if (keySetData.error) {
    return c.body(null, 500);
  }
  return c.json(keySetData.keySet);
});

app.get("/get_public_verifying_key_set_fetch_count/:id", (c) => {
  const keySetData = publicVerifyingKeySets.get(c.req.param("id"));
  if (keySetData === undefined) {
    return c.body(null, 404);
  }
  return c.json({ fetchCount: keySetData.fetchCount });
});

app.post("/register_new_verifier/:id", async (c) => {
  const request = await c.req.json<VerifierConfig>();
  const id = c.req.param("id");
  verifiers.set(id, new Verifier(request));
  return c.body(null, 200);
});

app.post("/verify_with_time_with_verifier/:id", async (c) => {
  const request = await c.req.json<VerifyWithTimeWithVerifierRequest>();
  const id = c.req.param("id");
  const verifier = verifiers.get(id);
  if (verifier === undefined) {
    console.error(`No verifier for id ${id}`);
    throw `No verifier for id ${id}`;
  }
  try {
    const body = decodeBase64(request.body);
    const result = await verifier.verifyWithTime(
      {
        targetId: request.targetId,
        method: request.method,
        correctHooksSignature: request.correctHooksSignature,
        requestBody: body,
      },
      request.now,
    );
    return c.json(ok(result));
  } catch (err) {
    console.error(err);
    if (err instanceof VerifyError) {
      return c.json(fail(err.name));
    }
    throw err;
  }
});

function parsePort(): number {
  const { values } = parseArgs({ options: { port: { type: "string" } } });
  const portString = values.port ?? process.env["TYPESCRIPT_CORRECT_HOOKS_TEST_SERVER_PORT"];
  const port = Number(portString);
  if (!port) {
    throw new Error(
      "Missing or invalid port: pass --port or set TYPESCRIPT_CORRECT_HOOKS_TEST_SERVER_PORT",
    );
  }
  return port;
}

serve({ fetch: app.fetch, port: parsePort(), hostname: "0.0.0.0" });

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";

import { Buffer } from "node:buffer";
import { types } from "node:util";
import { Mutex } from "async-mutex";

import { z } from "zod";

import { SIGNATURE_VERSION as V1_SIGNATURE_VERSION } from "./v1.js";
import { SIGNATURE_VERSION as V2_SIGNATURE_VERSION } from "./v2.js";

/** The signature version produced by this version of the library. */
export const SIGNATURE_VERSION = "v3";
const DEFAULT_SIGNATURE_TTL_SECONDS = 300;
const DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS = 300;
const PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS = 5;

const VALID_HTTP_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "DELETE",
  "CONNECT",
  "OPTIONS",
  "TRACE",
  "PATCH",
]);

/**
 * Key types that can be generated with {@link generateSecretSigningKey}.
 *
 * The key type corresponds to the algorithm {@link sign} uses to create a signature.
 * {@link Verifier} will automatically verify a signature with the appropriate algorithm.
 */
export type Algorithm = "Ed25519" | "MlDsa44";

interface SecretSigningJwk {
  kid: string;
  kty: string;
  crv?: string | undefined;
  alg?: string | undefined;
  x?: string | undefined;
  y?: string | undefined;
  d?: string | undefined;
  pub?: string | undefined;
  priv?: string | undefined;
}

interface PublicVerifyingJwk {
  kid: string;
  kty: string;
  crv?: string | undefined;
  alg?: string | undefined;
  x?: string | undefined;
  y?: string | undefined;
  pub?: string | undefined;
}

interface PublicVerifyingJwks {
  keys: PublicVerifyingJwk[];
}

const UuidSchema = z.uuid().toLowerCase();
const UuidV4Schema = z.uuidv4().toLowerCase();

const OptionalStringSchema = z
  .string()
  .nullish()
  .transform((value) => value ?? undefined);

const SecretSigningJwkSchema = z.object({
  kid: UuidSchema,
  kty: z.string(),
  crv: OptionalStringSchema,
  alg: OptionalStringSchema,
  x: OptionalStringSchema,
  y: OptionalStringSchema,
  d: OptionalStringSchema,
  pub: OptionalStringSchema,
  priv: OptionalStringSchema,
});

const PublicVerifyingJwkSchema = z.strictObject({
  kid: UuidSchema,
  kty: z.string(),
  crv: OptionalStringSchema,
  alg: OptionalStringSchema,
  x: OptionalStringSchema,
  y: OptionalStringSchema,
  pub: OptionalStringSchema,
});

/**
 * A key used to sign requests.
 *
 * Must be kept secret and should only be held by the signer.
 */
export class SecretSigningKey {
  private constructor(
    private readonly kid: string,
    private readonly type: Algorithm,
    private readonly key: KeyObject,
  ) {}

  get keyId(): string {
    return this.kid;
  }

  private static fromKey(kid: string, type: Algorithm, key: KeyObject): SecretSigningKey {
    return new SecretSigningKey(kid, type, key);
  }

  private toJson(): SecretSigningJwk {
    const jwk: SecretSigningJwk = {
      kid: this.kid,
      kty: "",
      crv: undefined,
      alg: undefined,
      x: undefined,
      y: undefined,
      d: undefined,
      pub: undefined,
      priv: undefined,
    };
    const exported = this.key.export({ format: "jwk" });
    switch (this.type) {
      case "Ed25519":
        jwk.kty = "OKP";
        jwk.crv = "Ed25519";
        jwk.x = exported.x;
        jwk.d = exported.d;
        break;
      case "MlDsa44":
        jwk.kty = "AKP";
        jwk.alg = "ML-DSA-44";
        jwk.pub = exported["pub"] as string;
        jwk.priv = exported["priv"] as string;
        break;
    }

    return jwk;
  }

  static fromJson(json: unknown): SecretSigningKey {
    let jwk: SecretSigningJwk;
    try {
      jwk = SecretSigningJwkSchema.parse(json);
    } catch {
      throw new ParseSecretSigningKeyError("InvalidJson");
    }
    let claimedVerifyingKey: PublicVerifyingKey;
    try {
      claimedVerifyingKey = PublicVerifyingKey.fromJwk({
        kid: jwk.kid,
        kty: jwk.kty,
        crv: jwk.crv,
        alg: jwk.alg,
        x: jwk.x,
        y: jwk.y,
        pub: jwk.pub,
      });
    } catch {
      throw new ParseSecretSigningKeyError("InvalidKey");
    }

    const { kty, crv, alg } = jwk;

    let type: Algorithm;
    let key: KeyObject;
    try {
      if (kty === "OKP" && crv === "Ed25519" && alg === undefined) {
        const { x, d } = jwk;
        if (x === undefined || d === undefined) {
          throw new ParseSecretSigningKeyError("InvalidKey");
        }
        const signingKey = createPrivateKey({ key: { kty, crv, x, d }, format: "jwk" });
        if (
          claimedVerifyingKey.type !== "Ed25519" ||
          !claimedVerifyingKey.key.equals(createPublicKey(signingKey))
        ) {
          throw new ParseSecretSigningKeyError("InvalidKey");
        }
        type = "Ed25519";
        key = signingKey;
      } else if (kty === "AKP" && crv === undefined && alg === "ML-DSA-44") {
        const { pub, priv } = jwk;
        if (pub === undefined || priv === undefined) {
          throw new ParseSecretSigningKeyError("InvalidKey");
        }
        const signingKey = createPrivateKey({ key: { kty, alg, pub, priv }, format: "jwk" });
        if (
          claimedVerifyingKey.type !== "MlDsa44" ||
          !claimedVerifyingKey.key.equals(createPublicKey(signingKey))
        ) {
          throw new ParseSecretSigningKeyError("InvalidKey");
        }
        type = "MlDsa44";
        key = signingKey;
      } else {
        throw new ParseSecretSigningKeyError("InvalidKey");
      }
    } catch {
      throw new ParseSecretSigningKeyError("InvalidKey");
    }

    return new SecretSigningKey(jwk.kid, type, key);
  }

  toJSON(): unknown {
    return this.toJson();
  }

  private publicVerifyingKey(): PublicVerifyingKey {
    return new PublicVerifyingKey(this.kid, this.type, createPublicKey(this.key));
  }
}

type VerifyingKeyType = Algorithm | "Ed448" | "Es384" | "Es512";

/** A key used to verify requests. */
class PublicVerifyingKey {
  constructor(
    readonly kid: string,
    readonly type: VerifyingKeyType,
    readonly key: KeyObject,
  ) {}

  toJwk(): PublicVerifyingJwk {
    const jwk: PublicVerifyingJwk = {
      kid: this.kid,
      kty: "",
      crv: undefined,
      alg: undefined,
      x: undefined,
      y: undefined,
      pub: undefined,
    };
    const exported = this.key.export({ format: "jwk" });
    switch (this.type) {
      case "Ed25519":
        jwk.kty = "OKP";
        jwk.crv = "Ed25519";
        jwk.x = exported.x;
        break;
      case "MlDsa44":
        jwk.kty = "AKP";
        jwk.alg = "ML-DSA-44";
        jwk.pub = exported["pub"] as string;
        break;
      case "Ed448":
        jwk.kty = "OKP";
        jwk.crv = "Ed448";
        jwk.x = exported.x;
        break;
      case "Es384":
        jwk.kty = "EC";
        jwk.crv = "P-384";
        jwk.x = exported.x;
        jwk.y = exported.y;
        break;
      case "Es512":
        jwk.kty = "EC";
        jwk.crv = "P-521";
        jwk.x = exported.x;
        jwk.y = exported.y;
        break;
    }
    return jwk;
  }

  static fromJwk(json: unknown): PublicVerifyingKey {
    const parsedJwk = PublicVerifyingJwkSchema.safeParse(json);
    if (!parsedJwk.success) {
      throw new ParsePublicVerifyingKeyError("InvalidKey");
    }
    const jwk: PublicVerifyingJwk = parsedJwk.data;

    const { kty, crv, alg } = jwk;

    let type: VerifyingKeyType;
    let key: KeyObject;
    try {
      if (kty === "OKP" && crv === "Ed25519" && alg === undefined) {
        const { x } = jwk;
        if (x === undefined) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        type = "Ed25519";
        key = createPublicKey({ key: { kty, crv, x }, format: "jwk" });
      } else if (kty === "AKP" && crv === undefined && alg === "ML-DSA-44") {
        const { pub } = jwk;
        if (pub === undefined) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        type = "MlDsa44";
        key = createPublicKey({ key: { kty, alg, pub }, format: "jwk" });
      } else if (kty === "OKP" && crv === "Ed448" && alg === undefined) {
        const { x } = jwk;
        if (x === undefined) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        type = "Ed448";
        key = createPublicKey({ key: { kty, crv, x }, format: "jwk" });
      } else if (kty === "EC" && crv === "P-384" && alg === undefined) {
        const { x, y } = jwk;
        if (x === undefined || y === undefined) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        if (decodeBase64(x).length !== 48 || decodeBase64(y).length !== 48) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        type = "Es384";
        key = createPublicKey({ key: { kty, crv, x, y }, format: "jwk" });
      } else if (kty === "EC" && crv === "P-521" && alg === undefined) {
        const { x, y } = jwk;
        if (x === undefined || y === undefined) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        if (decodeBase64(x).length !== 66 || decodeBase64(y).length !== 66) {
          throw new ParsePublicVerifyingKeyError("InvalidKey");
        }
        type = "Es512";
        key = createPublicKey({ key: { kty, crv, x, y }, format: "jwk" });
      } else {
        throw new ParsePublicVerifyingKeyError("InvalidKey");
      }
    } catch {
      throw new ParsePublicVerifyingKeyError("InvalidKey");
    }

    return new PublicVerifyingKey(jwk.kid, type, key);
  }
}

const PublicVerifyingKeySetPartialParseSchema = z.strictObject({
  keys: z.array(z.unknown()),
});

/** A set of public keys used to verify signed requests. */
export class PublicVerifyingKeySet {
  private constructor(private readonly keys: PublicVerifyingKey[]) {}

  private static fromKeys(keys: PublicVerifyingKey[]): PublicVerifyingKeySet {
    return new PublicVerifyingKeySet(keys);
  }

  private toJson(): PublicVerifyingJwks {
    return {
      keys: this.keys.map((key) => key.toJwk()),
    };
  }

  private static fromJson(json: unknown): PublicVerifyingKeySet {
    let partiallyParsedKeySet: z.infer<typeof PublicVerifyingKeySetPartialParseSchema>;
    try {
      partiallyParsedKeySet = PublicVerifyingKeySetPartialParseSchema.parse(json);
    } catch {
      throw new ParsePublicVerifyingKeySetError("InvalidKeySet");
    }

    // Keys that have fields not in PublicVerifyingJwk or that are otherwise unsupported give
    // an error and are excluded.
    const parsedKeys: PublicVerifyingKey[] = [];
    for (const jwk of partiallyParsedKeySet.keys) {
      try {
        parsedKeys.push(PublicVerifyingKey.fromJwk(jwk));
      } catch {}
    }

    // Duplicate key ids in a key set are not allowed
    const keyIds = new Set<string>();
    for (const key of parsedKeys) {
      if (keyIds.has(key.kid)) {
        throw new ParsePublicVerifyingKeySetError("DuplicateKeyId");
      }
      keyIds.add(key.kid);
    }

    return new PublicVerifyingKeySet(parsedKeys);
  }

  toJSON(): unknown {
    return this.toJson();
  }
}

/**
 * The possible error names of a {@link ParsePublicVerifyingKeySetError}.
 *
 * - `InvalidKeySet`: The key set could not be parsed.
 * - `DuplicateKeyId`: A duplicate key id was found in the key set.
 */
export type ParsePublicVerifyingKeySetErrorName = "InvalidKeySet" | "DuplicateKeyId";

/** Errors that can be thrown when parsing a {@link PublicVerifyingKeySet}. */
export class ParsePublicVerifyingKeySetError extends Error {
  constructor(override readonly name: ParsePublicVerifyingKeySetErrorName) {
    super(name);
  }
}

type ParsePublicVerifyingKeyErrorName = "InvalidKey";

class ParsePublicVerifyingKeyError extends Error {
  constructor(override readonly name: ParsePublicVerifyingKeyErrorName) {
    super(name);
  }
}

/**
 * The possible error names of a {@link ParseSecretSigningKeyError}.
 *
 * - `InvalidJson`: The json for the key could not be parsed
 * - `InvalidKey`: The key contains invalid data
 */
export type ParseSecretSigningKeyErrorName = "InvalidJson" | "InvalidKey";

/** Errors that can be thrown when parsing a {@link SecretSigningKey}. */
export class ParseSecretSigningKeyError extends Error {
  constructor(override readonly name: ParseSecretSigningKeyErrorName) {
    super(name);
  }
}

interface SignatureMessageComponents {
  webhookId: string;
  keyId: string;
  signedAt: number;
  targetId: string;
  method: string;
  requestBody: Buffer;
}

interface SignatureHeaderComponents {
  webhookId: string;
  keyId: string;
  signedAt: number;
  signature: Buffer;
}

const SignatureHeaderComponentsSchema = z.object({
  webhookId: UuidSchema,
  keyId: UuidSchema,
  signedAt: z.coerce.number().int().nonnegative(),
});

/**
 * The possible error names of a {@link CreatePublicVerifyingKeySetError}.
 *
 * - `DuplicateKeyId`: More than one key with the same id was found.
 */
export type CreatePublicVerifyingKeySetErrorName = "DuplicateKeyId";

/** Errors that can be thrown from {@link createPublicVerifyingKeySet}. */
export class CreatePublicVerifyingKeySetError extends Error {
  constructor(override readonly name: CreatePublicVerifyingKeySetErrorName) {
    super(name);
  }
}

/** The arguments to the {@link sign} function. */
export interface SignArgs {
  /**
   * An id for the webhook.
   *
   * This id should be unique for the event triggering the webhook, and should
   * be reused for any delivery retries.
   */
  webhookId: string;
  /**
   * The target id for the webhook.
   *
   * This is a unique id assigned to a target endpoint when a user registers it for webhook delivery. If the same
   * endpoint is registered more than once, a new unique id should be assigned every time. This is similar to how an auth
   * system using hmac signatures assigns a unique secret key to every target endpoint, except that the target id is not secret.
   * This id must be controlled by the webhook producer and not taken as an input from the webhook consumer.
   */
  targetId: string;
  /** The HTTP method the webhook will be sent with. */
  method: string;
  /** The exact body of the webhook request as bytes. */
  requestBody: Uint8Array;
  /** The {@link SecretSigningKey} the signature will be signed with. */
  secretSigningKey: SecretSigningKey;
}

const SignArgsSchema = z.object({
  webhookId: UuidV4Schema,
  targetId: UuidV4Schema,
  method: z.string().refine(isValidHttpMethod),
  requestBody: z.custom<Uint8Array>(types.isUint8Array),
  secretSigningKey: z.custom<SecretSigningKey>((value) => value instanceof SecretSigningKey),
});

/**
 * The possible error names of a {@link SignError}.
 *
 * - `InvalidArgs`: The arguments provided for signing are not valid.
 */
export type SignErrorName = "InvalidArgs";

/** Errors thrown by the {@link sign} function. */
export class SignError extends Error {
  constructor(override readonly name: SignErrorName) {
    super(name);
  }
}

export type JoinSignaturesErrorName = "InvalidSignature" | "DuplicateSignature";

export class JoinSignaturesError extends Error {
  constructor(override readonly name: JoinSignaturesErrorName) {
    super(name);
  }
}

/** The arguments to {@link Verifier.verify} and {@link Verifier.verifyWithTime}. */
export interface VerifyArgs {
  /** The target id assigned to a webhook target by the webhook producer. */
  targetId: string;
  /** The HTTP method the request was sent with. Can be extracted from the request. */
  method: string;
  /** The value from the request's `correct-hooks-signature` header. */
  correctHooksSignature: string;
  /** The raw unparsed request body as bytes. */
  requestBody: Uint8Array;
}

const VerifyArgsSchema = z.object({
  targetId: UuidSchema,
  method: z.string(),
  correctHooksSignature: z.string(),
  requestBody: z.custom<Uint8Array>(types.isUint8Array),
});

/** Validated request data. */
export interface VerifiedSignatureData {
  /**
   * The validated `webhookId` for the request. These ids can be put in a shared cache
   * by the webhook consumer and checked against for the highest level of replay protection.
   */
  webhookId: string;
}

/**
 * The possible error names of a {@link VerifyError}.
 *
 * - `PublicVerifyingKeyNotFound`: The key needed to verify the request was not found in the
 *   verifying key set provided by the webhook provider. If you receive this error consistently,
 *   the webhook provider may need to update their published public verifying key set. In some
 *   specific cases, this error can also be returned due to an invalid signature.
 * - `PublicVerifyingKeyRetrievalFailed`: The webhook provider's public verifying key set could
 *   not be retrieved. If you get this error, likely either the `publicVerifyingKeySetUrl` the
 *   {@link Verifier} was created with is incorrect, or the webhook producer's endpoint is
 *   unavailable.
 * - `InvalidSignature`: The request's signature is invalid.
 * - `InvalidPublicVerifyingKey`: The public verifying key set retrieved from
 *   `publicVerifyingKeySetUrl` could not be parsed and likely needs to be updated by the
 *   webhook producer.
 */
export type VerifyErrorName =
  | "PublicVerifyingKeyNotFound"
  | "PublicVerifyingKeyRetrievalFailed"
  | "InvalidSignature"
  | "InvalidPublicVerifyingKey";

/**
 * Errors thrown by {@link Verifier.verify}. Receiving any error from {@link Verifier.verify} indicates that the
 * request is invalid and should be rejected with a 4xx error code.
 */
export class VerifyError extends Error {
  constructor(override readonly name: VerifyErrorName) {
    super(name);
  }
}

/**
 * Generate a new {@link SecretSigningKey}.
 *
 * @param algorithm - The type of signing key to generate. Defaults to Ed25519 if `algorithm` is `undefined`.
 */
export function generateSecretSigningKey(algorithm?: Algorithm): SecretSigningKey {
  const kid = randomUUID();
  const type = algorithm ?? "Ed25519";
  let key: KeyObject;
  switch (type) {
    case "Ed25519":
      key = generateKeyPairSync("ed25519").privateKey;
      break;
    case "MlDsa44":
      key = generateKeyPairSync("ml-dsa-44").privateKey;
      break;
  }

  return SecretSigningKey["fromKey"](kid, type, key);
}

/**
 * Creates a {@link PublicVerifyingKeySet} from a list of {@link SecretSigningKey}.
 *
 * The returned {@link PublicVerifyingKeySet} can be used to verify requests signed
 * by any of the `secretSigningKeys`.
 *
 * @throws {@link CreatePublicVerifyingKeySetError} if more than one key with the same id was found.
 */
export function createPublicVerifyingKeySet(
  secretSigningKeys: readonly SecretSigningKey[],
): PublicVerifyingKeySet {
  const keyIds = new Set<string>();
  const keys: PublicVerifyingKey[] = [];
  for (const secretSigningKey of secretSigningKeys) {
    if (keyIds.has(secretSigningKey["kid"])) {
      throw new CreatePublicVerifyingKeySetError("DuplicateKeyId");
    }
    keyIds.add(secretSigningKey["kid"]);
    keys.push(secretSigningKey["publicVerifyingKey"]());
  }
  return PublicVerifyingKeySet["fromKeys"](keys);
}

function signMessage(secretSigningKey: SecretSigningKey, signatureMessage: Buffer): Buffer {
  return cryptoSign(null, signatureMessage, secretSigningKey["key"]);
}

/**
 * Returns the signature for a webhook request.
 *
 * You must set the request header `correct-hooks-signature` to the returned value.
 * Webhook consumers will pass the header value to the verify function. Future versions of Correct Hooks with
 * convenience functions that verify specific framework's request objects will expect the exact header name
 * `correct-hooks-signature` to be set.
 *
 * `sign` should be called every time a webhook delivery is attempted. The signed headers should not be reused
 * between delivery retries.
 *
 * @throws {@link SignError} if the arguments are invalid.
 */
export function sign(args: SignArgs): string {
  let parsedArgs: SignArgs;
  try {
    parsedArgs = SignArgsSchema.parse(args);
  } catch {
    throw new SignError("InvalidArgs");
  }
  const { webhookId, targetId, method, requestBody, secretSigningKey } = parsedArgs;

  const keyId = secretSigningKey["kid"];
  const signedAt = secondsSinceUnixEpoch();

  const signatureMessage = constructSignatureMessage({
    webhookId,
    keyId,
    signedAt,
    targetId,
    method,
    requestBody: Buffer.from(requestBody),
  });

  const signature = signMessage(secretSigningKey, signatureMessage);

  return encodeSignatureHeader({ webhookId, keyId, signedAt, signature });
}

export function joinSignatures(signatures: readonly string[]): string {
  const joinedSignatures = signatures.join(" ");
  const splitSignatures = splitVersionedHeader(joinedSignatures);
  let parsedCount = 0;
  for (const values of splitSignatures.values()) {
    parsedCount += values.length;
  }
  if (parsedCount !== joinedSignatures.split(" ").length) {
    throw new JoinSignaturesError("InvalidSignature");
  }
  return joinedSignatures;
}

/** Arguments for creating a {@link Verifier}. */
export interface VerifierConfig {
  /**
   * The url serving the webhook provider's verifying key set.
   *
   * The webhook provider should give you this url.
   */
  publicVerifyingKeySetUrl: URL;
  /**
   * How long a signature is considered valid. Defaults to 300 seconds (5 minutes).
   *
   * In most cases, the default parameter should be used.
   * This parameter should not be set to a value larger than 300 (may be enforced in the future).
   */
  signatureTtlSeconds?: number;
  /**
   * How long a retrieved `publicVerifyingKeySet` can be used before it is considered stale. Defaults to 300 seconds (5 minutes).
   *
   * In most cases, the default parameter should be used.
   * This parameter should not be set to a value larger than 300 (may be enforced in the future).
   */
  publicVerifyingKeySetTtlSeconds?: number;
}

/**
 * Verifier for signed webhook requests.
 *
 * The {@link Verifier} handles retrieving and refreshing the webhook producer's verifying key set for you.
 *
 * Ideally you should create one {@link Verifier} when your backend instance starts and reuse it for all requests sent to that backend instance.
 */
export class Verifier {
  private readonly publicVerifyingKeySetUrl: URL;
  private readonly signatureTtlSeconds: number;
  private readonly publicVerifyingKeySetTtlSeconds: number;
  private publicVerifyingKeySet: PublicVerifyingKeySet;
  private publicVerifyingKeySetRefreshedAt: number;
  private publicVerifyingKeySetRefreshId: string;
  private publicVerifyingKeySetRefreshError: VerifyError | null;
  private publicVerifyingKeySetRefreshLock: Mutex;

  /** Create a new {@link Verifier}. */
  constructor(config: VerifierConfig) {
    this.publicVerifyingKeySetUrl = config.publicVerifyingKeySetUrl;
    this.signatureTtlSeconds = config.signatureTtlSeconds ?? DEFAULT_SIGNATURE_TTL_SECONDS;
    this.publicVerifyingKeySetTtlSeconds =
      config.publicVerifyingKeySetTtlSeconds ?? DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS;
    this.publicVerifyingKeySet = PublicVerifyingKeySet["fromKeys"]([]);
    this.publicVerifyingKeySetRefreshedAt = 0;
    this.publicVerifyingKeySetRefreshId = randomUUID();
    this.publicVerifyingKeySetRefreshError = null;
    this.publicVerifyingKeySetRefreshLock = new Mutex();
  }

  /**
   * Verifies a request and returns validated information from the Correct Hooks request headers.
   *
   * This function confirms that the provided request signature is valid, that the signature has not expired, and that the request was sent to the intended endpoint.
   *
   * @throws {@link VerifyError} Any thrown error indicates that the signature could not be verified and the request should be immediately rejected with a 4xx error.
   */
  async verify(args: VerifyArgs): Promise<VerifiedSignatureData> {
    const now = secondsSinceUnixEpoch();
    return await this.verifyWithTime(args, now);
  }

  /**
   * The same as {@link Verifier.verify} but with the current time provided by the caller, which
   * can be useful for testing.
   *
   * @param args - The request data to verify.
   * @param now - The current time in seconds since Unix epoch.
   */
  async verifyWithTime(args: VerifyArgs, now: number): Promise<VerifiedSignatureData> {
    if (now > this.publicVerifyingKeySetRefreshedAt + this.publicVerifyingKeySetTtlSeconds) {
      try {
        await this.refreshJwks(this.publicVerifyingKeySetRefreshId);
      } catch {}
    }
    try {
      return verifyWithTime(args, this.signatureTtlSeconds, this.publicVerifyingKeySet, now);
    } catch (error) {
      if (!(error instanceof VerifyError && error.name === "PublicVerifyingKeyNotFound")) {
        throw error;
      }
    }

    try {
      await this.refreshJwks(this.publicVerifyingKeySetRefreshId);
    } catch {
      throw new VerifyError("PublicVerifyingKeyRetrievalFailed");
    }

    return verifyWithTime(args, this.signatureTtlSeconds, this.publicVerifyingKeySet, now);
  }

  private async refreshJwks(oldRefreshId: string): Promise<void> {
    const release = await this.publicVerifyingKeySetRefreshLock.acquire();
    try {
      if (this.publicVerifyingKeySetRefreshId !== oldRefreshId) {
        if (this.publicVerifyingKeySetRefreshError !== null) {
          throw this.publicVerifyingKeySetRefreshError;
        }
        return;
      }

      let keySet: PublicVerifyingKeySet;
      try {
        keySet = await this.fetchJwks();
      } catch (error) {
        this.publicVerifyingKeySetRefreshError =
          error instanceof VerifyError
            ? error
            : new VerifyError("PublicVerifyingKeyRetrievalFailed");
        this.publicVerifyingKeySetRefreshId = randomUUID();
        throw this.publicVerifyingKeySetRefreshError;
      }

      this.publicVerifyingKeySet = keySet;
      this.publicVerifyingKeySetRefreshedAt = secondsSinceUnixEpoch();
      this.publicVerifyingKeySetRefreshError = null;
      this.publicVerifyingKeySetRefreshId = randomUUID();
    } finally {
      release();
    }
  }

  private async fetchJwks(): Promise<PublicVerifyingKeySet> {
    let response: Response;
    try {
      response = await fetch(this.publicVerifyingKeySetUrl, {
        signal: AbortSignal.timeout(PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS * 1000),
      });
    } catch {
      throw new VerifyError("PublicVerifyingKeyRetrievalFailed");
    }

    if (response.status !== 200) {
      throw new VerifyError("PublicVerifyingKeyRetrievalFailed");
    }
    let keySetJson: string;
    try {
      keySetJson = await response.text();
    } catch {
      throw new VerifyError("PublicVerifyingKeyRetrievalFailed");
    }

    try {
      return PublicVerifyingKeySet["fromJson"](JSON.parse(keySetJson));
    } catch {
      throw new VerifyError("InvalidPublicVerifyingKey");
    }
  }
}

/**
 * This function is only public for internal testing purposes and will be made private in a future version of this library.
 */
export function verifyWithTime(
  args: VerifyArgs,
  signatureTtlSeconds: number,
  publicVerifyingKeySet: PublicVerifyingKeySet,
  now: number,
): VerifiedSignatureData {
  let parsedArgs: VerifyArgs;
  try {
    parsedArgs = VerifyArgsSchema.parse(args);
  } catch {
    throw new VerifyError("InvalidSignature");
  }

  let signatures: string[] | undefined;
  try {
    signatures = splitVersionedHeader(parsedArgs.correctHooksSignature).get(SIGNATURE_VERSION);
  } catch {
    throw new VerifyError("InvalidSignature");
  }
  if (signatures === undefined) {
    throw new VerifyError("InvalidSignature");
  }

  let verifiedData: VerifiedSignatureData | undefined;
  for (const encodedComponents of signatures) {
    const current = verifySignature(
      parsedArgs,
      encodedComponents,
      signatureTtlSeconds,
      publicVerifyingKeySet,
      now,
    );
    if (verifiedData !== undefined && verifiedData.webhookId !== current.webhookId) {
      throw new VerifyError("InvalidSignature");
    }
    verifiedData = current;
  }
  if (verifiedData === undefined) {
    throw new VerifyError("InvalidSignature");
  }
  return verifiedData;
}

function verifySignature(
  args: VerifyArgs,
  encodedComponents: string,
  signatureTtlSeconds: number,
  publicVerifyingKeySet: PublicVerifyingKeySet,
  now: number,
): VerifiedSignatureData {
  const { targetId, method, requestBody } = args;
  let signatureComponents: SignatureHeaderComponents;
  try {
    signatureComponents = decodeSignatureHeader(encodedComponents);
  } catch {
    throw new VerifyError("InvalidSignature");
  }

  const signatureExpiry = signatureComponents.signedAt + signatureTtlSeconds;
  const maxValidSignedAt = now + signatureTtlSeconds;
  if (!Number.isSafeInteger(signatureExpiry) || !Number.isSafeInteger(maxValidSignedAt)) {
    throw new VerifyError("InvalidSignature");
  }
  if (now > signatureExpiry || signatureComponents.signedAt > maxValidSignedAt) {
    throw new VerifyError("InvalidSignature");
  }

  const verifyingKey = publicVerifyingKeySet["keys"].find(
    (key) => key.kid === signatureComponents.keyId,
  );
  if (verifyingKey === undefined) {
    throw new VerifyError("PublicVerifyingKeyNotFound");
  }

  const signatureMessage = constructSignatureMessage({
    webhookId: signatureComponents.webhookId,
    keyId: signatureComponents.keyId,
    signedAt: signatureComponents.signedAt,
    targetId,
    method,
    requestBody: Buffer.from(requestBody),
  });

  const signatureIsValid = verifyMessage(
    verifyingKey,
    signatureMessage,
    signatureComponents.signature,
  );
  if (!signatureIsValid) {
    throw new VerifyError("InvalidSignature");
  }

  return { webhookId: signatureComponents.webhookId };
}

function verifyMessage(
  publicVerifyingKey: PublicVerifyingKey,
  signatureMessage: Buffer,
  signature: Buffer,
): boolean {
  const { type, key } = publicVerifyingKey;
  try {
    switch (type) {
      case "Ed25519":
      case "MlDsa44":
      case "Ed448":
        return cryptoVerify(null, signatureMessage, key, signature);
      case "Es384":
        return cryptoVerify(
          "sha384",
          signatureMessage,
          { key, dsaEncoding: "ieee-p1363" },
          signature,
        );
      case "Es512":
        return cryptoVerify(
          "sha512",
          signatureMessage,
          { key, dsaEncoding: "ieee-p1363" },
          signature,
        );
    }
  } catch {
    return false;
  }
}

function constructSignatureMessage(components: SignatureMessageComponents): Buffer {
  const webhookIdBase64 = encodeBase64FromString(components.webhookId);
  const keyIdBase64 = encodeBase64FromString(components.keyId);
  const signedAtBase64 = encodeBase64FromString(components.signedAt.toString());
  const targetIdBase64 = encodeBase64FromString(components.targetId);
  const methodBase64 = encodeBase64FromString(components.method);
  const prefix = Buffer.from(
    `${webhookIdBase64}.${keyIdBase64}.${signedAtBase64}.${targetIdBase64}.${methodBase64}.`,
    "utf-8",
  );
  return Buffer.concat([prefix, components.requestBody]);
}

function splitVersionedHeader(header: string): Map<string, string[]> {
  const splitSignatures = new Map<string, string[]>();
  for (const versionedSignature of header.split(" ")) {
    const separatorIndex = versionedSignature.indexOf(",");
    if (separatorIndex === -1) {
      continue;
    }
    const version = versionedSignature.slice(0, separatorIndex);
    const signature = versionedSignature.slice(separatorIndex + 1);
    const existing = splitSignatures.get(version);
    if (version === V1_SIGNATURE_VERSION || version === V2_SIGNATURE_VERSION) {
      if (existing !== undefined) {
        throw new JoinSignaturesError("DuplicateSignature");
      }
      splitSignatures.set(version, [signature]);
    } else if (version === SIGNATURE_VERSION) {
      if (existing === undefined) {
        splitSignatures.set(version, [signature]);
      } else {
        existing.push(signature);
      }
    }
  }
  return splitSignatures;
}

function encodeSignatureHeader(components: SignatureHeaderComponents): string {
  const webhookIdBase64 = encodeBase64FromString(components.webhookId);
  const keyIdBase64 = encodeBase64FromString(components.keyId);
  const signedAtBase64 = encodeBase64FromString(components.signedAt.toString());
  const signatureBase64 = encodeBase64(components.signature);
  return `${SIGNATURE_VERSION},${webhookIdBase64}.${keyIdBase64}.${signedAtBase64}.${signatureBase64}`;
}

function decodeSignatureHeader(encodedSignatureComponents: string): SignatureHeaderComponents {
  const components = encodedSignatureComponents.split(".");
  if (components.length !== 4) {
    throw "Invalid component count";
  }
  const { webhookId, keyId, signedAt } = SignatureHeaderComponentsSchema.parse({
    webhookId: decodeBase64ToString(components[0] as string),
    keyId: decodeBase64ToString(components[1] as string),
    signedAt: decodeBase64ToString(components[2] as string),
  });
  const signature = decodeBase64(components[3] as string);
  return { webhookId, keyId, signedAt, signature };
}

function isValidHttpMethod(method: string): boolean {
  return VALID_HTTP_METHODS.has(method);
}

function encodeBase64(bytes: Buffer): string {
  return bytes.toString("base64url");
}

/**
 * This function is only public for internal testing purposes and will be made private in a future version of this library.
 */
export function decodeBase64(value: string): Buffer {
  return Buffer.from(value, "base64url");
}

function encodeBase64FromString(data: string): string {
  return encodeBase64(Buffer.from(data, "utf-8"));
}

function decodeBase64ToString(base64_string: string): string {
  return decodeBase64(base64_string).toString("utf-8");
}

function secondsSinceUnixEpoch(): number {
  return Math.floor(Date.now() / 1000);
}

import type * as vscode from 'vscode';
import {
  EXPECTED_PRODUCT_ID,
  EXPECTED_STORE_ID,
  LICENSE_ACTIVATE_URL,
  LICENSE_SECRET_STORAGE_KEY,
  LICENSE_VALIDATE_URL,
} from './config';

export type PlanTier = 'free' | 'pro';

export interface LicenseEntitlement {
  readonly plan: PlanTier;
  readonly licenseKeyMasked?: string;
  readonly activatedAt?: string;
  readonly customerEmail?: string;
  readonly instanceId?: string;
}

export interface LicenseHttpResponse {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
}

export type LicenseFetchFn = (
  url: string,
  init: {
    method: 'POST';
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  }
) => Promise<LicenseHttpResponse>;

export interface LicenseActivationResult {
  readonly success: boolean;
  readonly entitlement: LicenseEntitlement;
  readonly message: string;
}

/**
 * Store & product ID pins enforced on Lemon Squeezy activation/validation responses.
 * Defaults to {@link EXPECTED_STORE_ID} and {@link EXPECTED_PRODUCT_ID} from `config.ts`.
 * Note: Populate both IDs in `config.ts` prior to Marketplace release so keys from
 * unrelated Lemon Squeezy stores/products are strictly rejected.
 */
export interface LicensePinConfig {
  readonly expectedStoreId?: number;
  readonly expectedProductId?: number;
}

export const FREE_ENTITLEMENT: LicenseEntitlement = Object.freeze({ plan: 'free' });

const LICENSE_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_INSTANCE_NAME = 'ShipSafe VS Code';

type SecretStorageAdapter = Pick<vscode.SecretStorage, 'get' | 'store' | 'delete'>;

interface LemonSqueezyLicensePayload {
  readonly activated?: unknown;
  readonly valid?: unknown;
  readonly error?: unknown;
  readonly license_key?: {
    readonly status?: unknown;
  };
  readonly instance?: {
    readonly id?: unknown;
  };
  readonly meta?: {
    readonly store_id?: unknown;
    readonly product_id?: unknown;
    readonly customer_email?: unknown;
  };
}

interface ParsedApiOutcome {
  readonly ok: boolean;
  readonly definitiveRejection: boolean;
  readonly message: string;
  readonly customerEmail?: string;
  readonly instanceId?: string;
}

/**
 * Masks a raw license key so full keys are never stored in UI state, logs,
 * or error messages.
 */
export function maskLicenseKey(rawKey: string): string {
  const trimmed = rawKey.trim();
  if (trimmed.length < 10) {
    return '****';
  }
  return `${trimmed.slice(0, 4)}-...-${trimmed.slice(-4)}`;
}

function createMemorySecretStorage(): SecretStorageAdapter {
  const store = new Map<string, string>();
  return {
    get: async (key: string): Promise<string | undefined> => store.get(key),
    store: async (key: string, value: string): Promise<void> => {
      store.set(key, value);
    },
    delete: async (key: string): Promise<void> => {
      store.delete(key);
    },
  };
}

const defaultLicenseFetch: LicenseFetchFn = async (url, init) => {
  if (typeof globalThis.fetch !== 'function') {
    throw new Error('Fetch API is unavailable in this runtime.');
  }
  const response = await globalThis.fetch(url, init);
  return {
    ok: response.ok,
    status: response.status,
    json: () => response.json(),
  };
};

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function sanitizeMessage(message: string, rawKey: string): string {
  if (!rawKey) {
    return message;
  }
  const masked = maskLicenseKey(rawKey);
  return message.split(rawKey).join(masked);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseStoredEntitlement(rawJson: string | undefined): LicenseEntitlement {
  if (!rawJson) {
    return FREE_ENTITLEMENT;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return FREE_ENTITLEMENT;
  }

  if (!isPlainRecord(parsed) || parsed.plan !== 'pro') {
    return FREE_ENTITLEMENT;
  }

  const licenseKeyMasked = asNonEmptyString(parsed.licenseKeyMasked);
  const activatedAt = asNonEmptyString(parsed.activatedAt);
  const customerEmail = asNonEmptyString(parsed.customerEmail);
  const instanceId = asNonEmptyString(parsed.instanceId);

  return Object.freeze({
    plan: 'pro' as const,
    ...(licenseKeyMasked ? { licenseKeyMasked } : {}),
    ...(activatedAt ? { activatedAt } : {}),
    ...(customerEmail ? { customerEmail } : {}),
    ...(instanceId ? { instanceId } : {}),
  });
}

function entitlementsEqual(a: LicenseEntitlement, b: LicenseEntitlement): boolean {
  return (
    a.plan === b.plan &&
    a.licenseKeyMasked === b.licenseKeyMasked &&
    a.activatedAt === b.activatedAt &&
    a.customerEmail === b.customerEmail &&
    a.instanceId === b.instanceId
  );
}

function matchesExpectedId(actual: unknown, expected: number | undefined): boolean {
  if (expected === undefined) {
    return true;
  }
  if (!Number.isSafeInteger(expected) || expected <= 0) {
    return false;
  }
  return typeof actual === 'number' && Number.isSafeInteger(actual) && actual === expected;
}

function evaluateLicenseResponse(
  response: LicenseHttpResponse,
  payload: unknown,
  rawKey: string,
  mode: 'activate' | 'validate',
  pins: LicensePinConfig
): ParsedApiOutcome {
  if (!isPlainRecord(payload)) {
    return {
      ok: false,
      definitiveRejection: false,
      message: `Unexpected response from licensing server (HTTP ${response.status}).`,
    };
  }

  const data = payload as LemonSqueezyLicensePayload;
  const apiError = asNonEmptyString(data.error);
  const safeApiError = apiError ? sanitizeMessage(apiError, rawKey) : undefined;
  const isClientRejectionStatus =
    response.status >= 400 && response.status < 500 && response.status !== 429;

  if (!response.ok) {
    return {
      ok: false,
      definitiveRejection: isClientRejectionStatus,
      message:
        safeApiError ??
        `License server rejected the request (HTTP ${response.status}).`,
    };
  }

  const licenseStatusRaw = isPlainRecord(data.license_key)
    ? data.license_key.status
    : undefined;
  if (licenseStatusRaw !== undefined && licenseStatusRaw !== 'active') {
    const statusLabel =
      typeof licenseStatusRaw === 'string' && licenseStatusRaw.trim().length > 0
        ? licenseStatusRaw.trim()
        : 'inactive';
    return {
      ok: false,
      definitiveRejection: true,
      message:
        safeApiError ??
        `License key status is "${statusLabel}" and cannot be used.`,
    };
  }

  const isFlagValid =
    mode === 'activate'
      ? data.activated === true || data.valid === true
      : data.valid === true || data.activated === true;

  if (!isFlagValid) {
    return {
      ok: false,
      definitiveRejection: true,
      message:
        safeApiError ??
        (mode === 'activate'
          ? 'License key could not be activated.'
          : 'License key is no longer valid.'),
    };
  }

  const meta = isPlainRecord(data.meta) ? data.meta : undefined;
  if (!matchesExpectedId(meta?.store_id, pins.expectedStoreId)) {
    return {
      ok: false,
      definitiveRejection: true,
      message: 'License key does not belong to the expected ShipSafe store.',
    };
  }

  if (!matchesExpectedId(meta?.product_id, pins.expectedProductId)) {
    return {
      ok: false,
      definitiveRejection: true,
      message: 'License key is not valid for ShipSafe Pro.',
    };
  }

  const instance = isPlainRecord(data.instance) ? data.instance : undefined;
  return {
    ok: true,
    definitiveRejection: false,
    message:
      mode === 'activate'
        ? 'ShipSafe Pro license activated.'
        : 'ShipSafe Pro license validated.',
    customerEmail: asNonEmptyString(meta?.customer_email),
    instanceId: asNonEmptyString(instance?.id),
  };
}

/**
 * Manages ShipSafe Pro license entitlement persistence (via VS Code SecretStorage)
 * and explicit activation/validation calls against Lemon Squeezy's license API.
 * Never performs network requests on construction, startup load, or scanning.
 */
export class LicenseService implements vscode.Disposable {
  private readonly secretStorage: SecretStorageAdapter;
  private readonly fetchImpl: LicenseFetchFn;
  private readonly pins: LicensePinConfig;
  private readonly listeners = new Set<(entitlement: LicenseEntitlement) => void>();
  private entitlement: LicenseEntitlement = FREE_ENTITLEMENT;
  private disposed = false;

  constructor(
    secretStorage?: vscode.SecretStorage,
    fetchImpl?: LicenseFetchFn,
    pins?: LicensePinConfig
  ) {
    this.secretStorage = secretStorage ?? createMemorySecretStorage();
    this.fetchImpl = fetchImpl ?? defaultLicenseFetch;
    this.pins = {
      expectedStoreId: pins?.expectedStoreId ?? EXPECTED_STORE_ID,
      expectedProductId: pins?.expectedProductId ?? EXPECTED_PRODUCT_ID,
    };
  }

  getEntitlement(): LicenseEntitlement {
    return this.entitlement;
  }

  isPro(): boolean {
    return this.entitlement.plan === 'pro';
  }

  onDidChangeEntitlement(
    listener: (entitlement: LicenseEntitlement) => void
  ): vscode.Disposable {
    if (this.disposed) {
      return { dispose: () => undefined };
    }
    this.listeners.add(listener);
    return {
      dispose: () => {
        this.listeners.delete(listener);
      },
    };
  }

  async loadEntitlement(): Promise<LicenseEntitlement> {
    let raw: string | undefined;
    try {
      raw = await this.secretStorage.get(LICENSE_SECRET_STORAGE_KEY);
    } catch {
      raw = undefined;
    }

    const loaded = parseStoredEntitlement(raw);
    this.updateEntitlement(loaded);
    return this.entitlement;
  }

  async activateLicenseKey(rawKey: string): Promise<LicenseActivationResult> {
    const key = rawKey.trim();
    if (!key) {
      return {
        success: false,
        entitlement: this.entitlement,
        message: 'Enter a valid ShipSafe Pro license key.',
      };
    }

    const requestResult = await this.postLicenseRequest(
      LICENSE_ACTIVATE_URL,
      {
        license_key: key,
        instance_name: DEFAULT_INSTANCE_NAME,
      },
      key,
      'activate'
    );

    if (!requestResult.ok) {
      return {
        success: false,
        entitlement: this.entitlement,
        message: requestResult.message,
      };
    }

    const nextEntitlement: LicenseEntitlement = Object.freeze({
      plan: 'pro',
      licenseKeyMasked: maskLicenseKey(key),
      activatedAt: new Date().toISOString(),
      ...(requestResult.customerEmail
        ? { customerEmail: requestResult.customerEmail }
        : {}),
      ...(requestResult.instanceId ? { instanceId: requestResult.instanceId } : {}),
    });

    const persisted = await this.persistEntitlement(nextEntitlement);
    if (!persisted) {
      return {
        success: false,
        entitlement: this.entitlement,
        message: 'License verified, but storing entitlement securely failed.',
      };
    }

    this.updateEntitlement(nextEntitlement);
    return {
      success: true,
      entitlement: this.entitlement,
      message: requestResult.message,
    };
  }

  async validateStoredLicense(rawKey?: string): Promise<LicenseActivationResult> {
    if (rawKey === undefined) {
      if (this.entitlement.plan !== 'pro') {
        return {
          success: false,
          entitlement: this.entitlement,
          message: 'No active ShipSafe Pro license found to validate.',
        };
      }
      return {
        success: false,
        entitlement: this.entitlement,
        message: 'Provide your license key to re-validate with the licensing server.',
      };
    }

    const key = rawKey.trim();
    if (!key) {
      return {
        success: false,
        entitlement: this.entitlement,
        message: 'Enter a valid license key to validate.',
      };
    }

    const payloadBody: Record<string, string> = { license_key: key };
    if (this.entitlement.instanceId) {
      payloadBody.instance_id = this.entitlement.instanceId;
    }

    const requestResult = await this.postLicenseRequest(
      LICENSE_VALIDATE_URL,
      payloadBody,
      key,
      'validate'
    );

    if (!requestResult.ok) {
      if (requestResult.definitiveRejection) {
        await this.deactivateLicense();
        return {
          success: false,
          entitlement: FREE_ENTITLEMENT,
          message: requestResult.message,
        };
      }
      return {
        success: false,
        entitlement: this.entitlement,
        message: requestResult.message,
      };
    }

    const customerEmail = requestResult.customerEmail ?? this.entitlement.customerEmail;
    const instanceId = requestResult.instanceId ?? this.entitlement.instanceId;
    const nextEntitlement: LicenseEntitlement = Object.freeze({
      plan: 'pro',
      licenseKeyMasked: maskLicenseKey(key),
      activatedAt: this.entitlement.activatedAt ?? new Date().toISOString(),
      ...(customerEmail ? { customerEmail } : {}),
      ...(instanceId ? { instanceId } : {}),
    });

    await this.persistEntitlement(nextEntitlement);
    this.updateEntitlement(nextEntitlement);

    return {
      success: true,
      entitlement: this.entitlement,
      message: requestResult.message,
    };
  }

  async deactivateLicense(): Promise<LicenseEntitlement> {
    try {
      await this.secretStorage.delete(LICENSE_SECRET_STORAGE_KEY);
    } catch {
      // Ignore storage deletion failure so local entitlement always resets cleanly.
    }
    this.updateEntitlement(FREE_ENTITLEMENT);
    return this.entitlement;
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.listeners.clear();
  }

  private async postLicenseRequest(
    url: string,
    body: Record<string, string>,
    rawKey: string,
    mode: 'activate' | 'validate'
  ): Promise<ParsedApiOutcome> {
    let response: LicenseHttpResponse;
    try {
      response = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(LICENSE_REQUEST_TIMEOUT_MS),
      });
    } catch (err: unknown) {
      const isTimeout =
        err instanceof Error &&
        (err.name === 'TimeoutError' || err.name === 'AbortError');
      if (isTimeout) {
        return {
          ok: false,
          definitiveRejection: false,
          message: 'License server request timed out. Please try again.',
        };
      }
      const rawMessage = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        definitiveRejection: false,
        message: `Unable to contact licensing server: ${sanitizeMessage(rawMessage, rawKey)}`,
      };
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      return {
        ok: false,
        definitiveRejection: false,
        message: `Invalid JSON response from licensing server (HTTP ${response.status}).`,
      };
    }

    return evaluateLicenseResponse(response, payload, rawKey, mode, this.pins);
  }

  private async persistEntitlement(entitlement: LicenseEntitlement): Promise<boolean> {
    try {
      await this.secretStorage.store(
        LICENSE_SECRET_STORAGE_KEY,
        JSON.stringify(entitlement)
      );
      return true;
    } catch {
      return false;
    }
  }

  private updateEntitlement(next: LicenseEntitlement): void {
    if (entitlementsEqual(this.entitlement, next)) {
      return;
    }
    this.entitlement = next;
    if (this.disposed) {
      return;
    }
    for (const listener of [...this.listeners]) {
      try {
        listener(this.entitlement);
      } catch {
        // Never allow a listener error to break entitlement propagation.
      }
    }
  }
}

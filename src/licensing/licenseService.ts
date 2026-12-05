import * as os from 'node:os';
import type * as vscode from 'vscode';
import {
  EXPECTED_PRODUCT_ID,
  LICENSE_ACTIVATE_URL,
  LICENSE_DEACTIVATE_URL,
  LICENSE_KEY_SECRET_STORAGE_KEY,
  LICENSE_SECRET_STORAGE_KEY,
  LICENSE_VALIDATE_URL,
  OFFLINE_GRACE_PERIOD_MS,
} from './config';

export type PlanTier = 'free' | 'pro';

export interface LicenseEntitlement {
  readonly plan: PlanTier;
  readonly licenseKeyMasked?: string;
  readonly activatedAt?: string;
  readonly lastValidatedAt?: string;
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
  readonly offlineGraceActive?: boolean;
}

/**
 * Product ID pin enforced on Dodo Payments license responses.
 * Defaults to {@link EXPECTED_PRODUCT_ID} derived from `DODO_PRODUCT_ID` in `config.ts`.
 * Note: Populate `DODO_PRODUCT_ID` in `config.ts` prior to release so license keys
 * from unrelated Dodo Payments products are strictly rejected on activation.
 */
export interface LicensePinConfig {
  readonly expectedProductId?: string;
  readonly activateUrl?: string;
  readonly validateUrl?: string;
  readonly deactivateUrl?: string;
}

export const FREE_ENTITLEMENT: LicenseEntitlement = Object.freeze({ plan: 'free' });

const LICENSE_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_DEVICE_NAME = 'ShipSafe VS Code';

type SecretStorageAdapter = Pick<vscode.SecretStorage, 'get' | 'store' | 'delete'>;

interface DodoLicensePayload {
  readonly id?: unknown;
  readonly valid?: unknown;
  readonly product_id?: unknown;
  readonly product?: {
    readonly product_id?: unknown;
    readonly name?: unknown;
  };
  readonly status?: unknown;
  readonly disabled?: unknown;
  readonly customer_email?: unknown;
  readonly customer?: {
    readonly email?: unknown;
  };
  readonly message?: unknown;
  readonly error?: unknown;
  readonly detail?: unknown;
  readonly code?: unknown;
}

interface ParsedApiOutcome {
  readonly ok: boolean;
  readonly definitiveRejection: boolean;
  readonly message: string;
  readonly customerEmail?: string;
  readonly instanceId?: string;
}

/**
 * Masks a raw license key so full keys are never stored in entitlement metadata,
 * UI state, logs, or error messages.
 */
export function maskLicenseKey(rawKey: string): string {
  const trimmed = rawKey.trim();
  if (trimmed.length < 10) {
    return '****';
  }
  return `${trimmed.slice(0, 4)}-...-${trimmed.slice(-4)}`;
}

/**
 * Returns true if the Pro entitlement has a cached validation/activation
 * timestamp within the 7-day offline grace window.
 */
export function isWithinOfflineGracePeriod(
  entitlement: LicenseEntitlement,
  nowMs: number = Date.now()
): boolean {
  if (entitlement.plan !== 'pro') {
    return false;
  }
  const timestamp = entitlement.lastValidatedAt ?? entitlement.activatedAt;
  if (!timestamp) {
    return false;
  }
  const parsedMs = Date.parse(timestamp);
  if (!Number.isFinite(parsedMs)) {
    return false;
  }
  return nowMs - parsedMs <= OFFLINE_GRACE_PERIOD_MS;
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

function resolveDefaultDeviceName(): string {
  try {
    const host = asNonEmptyString(os.hostname());
    if (host) {
      return `ShipSafe (${host})`.slice(0, 64);
    }
  } catch {
    // Fallback cleanly if hostname lookup is unavailable.
  }
  return DEFAULT_DEVICE_NAME;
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
  const lastValidatedAt = asNonEmptyString(parsed.lastValidatedAt);
  const customerEmail = asNonEmptyString(parsed.customerEmail);
  const instanceId = asNonEmptyString(parsed.instanceId);

  return Object.freeze({
    plan: 'pro' as const,
    ...(licenseKeyMasked ? { licenseKeyMasked } : {}),
    ...(activatedAt ? { activatedAt } : {}),
    ...(lastValidatedAt ? { lastValidatedAt } : {}),
    ...(customerEmail ? { customerEmail } : {}),
    ...(instanceId ? { instanceId } : {}),
  });
}

function entitlementsEqual(a: LicenseEntitlement, b: LicenseEntitlement): boolean {
  return (
    a.plan === b.plan &&
    a.licenseKeyMasked === b.licenseKeyMasked &&
    a.activatedAt === b.activatedAt &&
    a.lastValidatedAt === b.lastValidatedAt &&
    a.customerEmail === b.customerEmail &&
    a.instanceId === b.instanceId
  );
}

function extractResponseProductId(data: DodoLicensePayload): string | undefined {
  const productObj = isPlainRecord(data.product) ? data.product : undefined;
  return asNonEmptyString(productObj?.product_id) ?? asNonEmptyString(data.product_id);
}

function matchesExpectedProductId(
  actual: unknown,
  expected: string | undefined,
  requirePresent: boolean
): boolean {
  if (expected === undefined) {
    return true;
  }
  const normalizedExpected = expected.trim();
  if (!normalizedExpected) {
    return false;
  }
  const actualStr = asNonEmptyString(actual);
  if (actualStr === undefined) {
    return !requirePresent;
  }
  return actualStr === normalizedExpected;
}

function formatDodoRejectionMessage(
  status: number,
  data: DodoLicensePayload,
  rawKey: string,
  mode: 'activate' | 'validate'
): string {
  const rawServerText =
    asNonEmptyString(data.message) ??
    asNonEmptyString(data.error) ??
    asNonEmptyString(data.detail);
  const codeText = asNonEmptyString(data.code);
  const combined = `${codeText ?? ''} ${rawServerText ?? ''}`.trim();

  if (
    codeText?.toUpperCase() === 'LICENSE_KEY_LIMIT_REACHED' ||
    /activation[_\s-]*limit|max(?:imum)?\s+activations?|device\s+limit|no\s+activation\s+slots|limit[_\s-]+(?:has\s+been\s+)?reached/i.test(
      combined
    )
  ) {
    return 'This license key has reached the 3-device activation limit. Deactivate an existing device in VS Code/Cursor to free a slot.';
  }

  if (
    status === 404 ||
    codeText?.toUpperCase() === 'NOT_FOUND' ||
    /not[_\s-]*found|invalid[_\s-]*(?:license|key)|does\s+not\s+exist/i.test(combined)
  ) {
    return 'License key is invalid or not found. Double-check the key from your Dodo Payments receipt.';
  }

  if (/expired|revoked|disabled|suspended|inactive/i.test(combined)) {
    return 'This license key has expired or been revoked.';
  }

  if (rawServerText) {
    return sanitizeMessage(rawServerText, rawKey);
  }

  if (status >= 400) {
    return `Dodo Payments rejected the license request (HTTP ${status}).`;
  }

  return mode === 'activate'
    ? 'License key could not be activated.'
    : 'License key is no longer valid.';
}

function evaluateDodoResponse(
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
      message: `Unexpected response from Dodo Payments (HTTP ${response.status}).`,
    };
  }

  const data = payload as DodoLicensePayload;
  const isClientRejectionStatus =
    response.status >= 400 && response.status < 500 && response.status !== 429;

  if (!response.ok) {
    return {
      ok: false,
      definitiveRejection: isClientRejectionStatus,
      message: formatDodoRejectionMessage(response.status, data, rawKey, mode),
    };
  }

  const statusField = asNonEmptyString(data.status);
  if (
    data.disabled === true ||
    (statusField !== undefined && statusField.toLowerCase() !== 'active')
  ) {
    const statusLabel = statusField ?? 'disabled';
    return {
      ok: false,
      definitiveRejection: true,
      message: `License key status is "${sanitizeMessage(statusLabel, rawKey)}" and cannot be used.`,
    };
  }

  const responseProductId = extractResponseProductId(data);

  if (mode === 'validate') {
    // Dodo Payments /licenses/validate strictly returns HTTP 200 with { valid: true }
    if (response.status !== 200 || data.valid !== true) {
      return {
        ok: false,
        definitiveRejection: true,
        message: formatDodoRejectionMessage(response.status, data, rawKey, mode),
      };
    }

    if (!matchesExpectedProductId(responseProductId, pins.expectedProductId, false)) {
      return {
        ok: false,
        definitiveRejection: true,
        message: 'License key is not valid for ShipSafe Pro.',
      };
    }

    const customerObj = isPlainRecord(data.customer) ? data.customer : undefined;
    return {
      ok: true,
      definitiveRejection: false,
      message: 'ShipSafe Pro license validated.',
      customerEmail:
        asNonEmptyString(data.customer_email) ?? asNonEmptyString(customerObj?.email),
      instanceId: asNonEmptyString(data.id),
    };
  }

  // Activate mode: Dodo returns { id, license_key_id, product: { product_id }, ... } on 200/201
  const instanceId = asNonEmptyString(data.id);
  if (!instanceId) {
    return {
      ok: false,
      definitiveRejection: true,
      message: formatDodoRejectionMessage(response.status, data, rawKey, mode),
    };
  }

  if (!matchesExpectedProductId(responseProductId, pins.expectedProductId, true)) {
    return {
      ok: false,
      definitiveRejection: true,
      message: 'License key is not valid for ShipSafe Pro.',
    };
  }

  const customerObj = isPlainRecord(data.customer) ? data.customer : undefined;
  return {
    ok: true,
    definitiveRejection: false,
    message: 'ShipSafe Pro license activated.',
    customerEmail:
      asNonEmptyString(data.customer_email) ?? asNonEmptyString(customerObj?.email),
    instanceId,
  };
}

/**
 * Manages ShipSafe Pro license entitlement persistence (via VS Code SecretStorage)
 * and explicit activation/validation/deactivation calls against Dodo Payments'
 * public License Key API. Never performs network requests on construction, startup load,
 * or workspace scanning.
 */
export class LicenseService implements vscode.Disposable {
  private readonly secretStorage: SecretStorageAdapter;
  private readonly fetchImpl: LicenseFetchFn;
  private readonly pins: LicensePinConfig;
  private readonly activateUrl: string;
  private readonly validateUrl: string;
  private readonly deactivateUrl: string;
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
      expectedProductId: pins?.expectedProductId ?? EXPECTED_PRODUCT_ID,
    };
    this.activateUrl = pins?.activateUrl ?? LICENSE_ACTIVATE_URL;
    this.validateUrl = pins?.validateUrl ?? LICENSE_VALIDATE_URL;
    this.deactivateUrl = pins?.deactivateUrl ?? LICENSE_DEACTIVATE_URL;
  }

  getEntitlement(): LicenseEntitlement {
    return this.entitlement;
  }

  isPro(nowMs: number = Date.now()): boolean {
    return isWithinOfflineGracePeriod(this.entitlement, nowMs);
  }

  /**
   * True when an active Pro entitlement's cached validation timestamp is older than
   * 7 days and should be re-validated online with Dodo Payments.
   */
  needsRevalidation(nowMs: number = Date.now()): boolean {
    return (
      this.entitlement.plan === 'pro' &&
      !isWithinOfflineGracePeriod(this.entitlement, nowMs)
    );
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

  async activateLicenseKey(
    rawKey: string,
    deviceName?: string
  ): Promise<LicenseActivationResult> {
    const key = rawKey.trim();
    if (!key) {
      return {
        success: false,
        entitlement: this.entitlement,
        message: 'Enter a valid ShipSafe Pro license key.',
      };
    }

    const name = asNonEmptyString(deviceName) ?? resolveDefaultDeviceName();
    const requestResult = await this.postLicenseRequest(
      this.activateUrl,
      {
        license_key: key,
        name,
      },
      key,
      'activate'
    );

    if (!requestResult.ok || !requestResult.instanceId) {
      return {
        success: false,
        entitlement: this.entitlement,
        message: requestResult.message,
      };
    }

    const nowIso = new Date().toISOString();
    const nextEntitlement: LicenseEntitlement = Object.freeze({
      plan: 'pro',
      licenseKeyMasked: maskLicenseKey(key),
      activatedAt: nowIso,
      lastValidatedAt: nowIso,
      instanceId: requestResult.instanceId,
      ...(requestResult.customerEmail
        ? { customerEmail: requestResult.customerEmail }
        : {}),
    });

    const persisted = await this.persistEntitlement(nextEntitlement, key);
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
    const explicitKey = asNonEmptyString(rawKey);
    const storedKey = explicitKey ?? (await this.readStoredLicenseKey());

    if (!storedKey) {
      if (this.entitlement.plan !== 'pro') {
        return {
          success: false,
          entitlement: this.entitlement,
          message: 'No active ShipSafe Pro license found to validate.',
        };
      }
      if (isWithinOfflineGracePeriod(this.entitlement)) {
        return {
          success: false,
          entitlement: this.entitlement,
          offlineGraceActive: true,
          message:
            'Provide your license key to re-validate online; Pro features remain active under the 7-day offline cache.',
        };
      }
      return {
        success: false,
        entitlement: this.entitlement,
        message: 'Provide your license key to re-validate with Dodo Payments.',
      };
    }

    const payloadBody: Record<string, string> = { license_key: storedKey };
    if (this.entitlement.instanceId) {
      payloadBody.license_key_instance_id = this.entitlement.instanceId;
    }

    const requestResult = await this.postLicenseRequest(
      this.validateUrl,
      payloadBody,
      storedKey,
      'validate'
    );

    if (!requestResult.ok) {
      if (requestResult.definitiveRejection) {
        await this.clearLocalStorage();
        this.updateEntitlement(FREE_ENTITLEMENT);
        return {
          success: false,
          entitlement: FREE_ENTITLEMENT,
          message: requestResult.message,
        };
      }

      const offlineGraceActive = isWithinOfflineGracePeriod(this.entitlement);
      return {
        success: false,
        entitlement: this.entitlement,
        offlineGraceActive,
        message: offlineGraceActive
          ? `${requestResult.message} Pro features remain active offline for up to 7 days.`
          : requestResult.message,
      };
    }

    const nowIso = new Date().toISOString();
    const customerEmail = requestResult.customerEmail ?? this.entitlement.customerEmail;
    const instanceId = requestResult.instanceId ?? this.entitlement.instanceId;
    const nextEntitlement: LicenseEntitlement = Object.freeze({
      plan: 'pro',
      licenseKeyMasked: maskLicenseKey(storedKey),
      activatedAt: this.entitlement.activatedAt ?? nowIso,
      lastValidatedAt: nowIso,
      ...(customerEmail ? { customerEmail } : {}),
      ...(instanceId ? { instanceId } : {}),
    });

    await this.persistEntitlement(nextEntitlement, storedKey);
    this.updateEntitlement(nextEntitlement);

    return {
      success: true,
      entitlement: this.entitlement,
      message: requestResult.message,
    };
  }

  async deactivateLicense(rawKeyOverride?: string): Promise<LicenseEntitlement> {
    const key = asNonEmptyString(rawKeyOverride) ?? (await this.readStoredLicenseKey());
    const instanceId = this.entitlement.instanceId;

    if (key && instanceId) {
      await this.postBestEffortDeactivate(key, instanceId);
    }

    await this.clearLocalStorage();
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

  private async postBestEffortDeactivate(
    licenseKey: string,
    instanceId: string
  ): Promise<void> {
    try {
      await this.fetchImpl(this.deactivateUrl, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          license_key: licenseKey,
          license_key_instance_id: instanceId,
        }),
        signal: AbortSignal.timeout(LICENSE_REQUEST_TIMEOUT_MS),
      });
    } catch {
      // Never block local license reset if the user is offline or server times out.
    }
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
        message: `Unable to contact Dodo Payments licensing server: ${sanitizeMessage(rawMessage, rawKey)}`,
      };
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      return {
        ok: false,
        definitiveRejection: false,
        message: `Invalid JSON response from Dodo Payments (HTTP ${response.status}).`,
      };
    }

    return evaluateDodoResponse(response, payload, rawKey, mode, this.pins);
  }

  private async readStoredLicenseKey(): Promise<string | undefined> {
    try {
      return asNonEmptyString(
        await this.secretStorage.get(LICENSE_KEY_SECRET_STORAGE_KEY)
      );
    } catch {
      return undefined;
    }
  }

  private async persistEntitlement(
    entitlement: LicenseEntitlement,
    rawKey?: string
  ): Promise<boolean> {
    try {
      await this.secretStorage.store(
        LICENSE_SECRET_STORAGE_KEY,
        JSON.stringify(entitlement)
      );
      if (rawKey) {
        await this.secretStorage.store(LICENSE_KEY_SECRET_STORAGE_KEY, rawKey);
      }
      return true;
    } catch {
      return false;
    }
  }

  private async clearLocalStorage(): Promise<void> {
    try {
      await this.secretStorage.delete(LICENSE_SECRET_STORAGE_KEY);
    } catch {
      // Ignore storage deletion failure so local entitlement always resets cleanly.
    }
    try {
      await this.secretStorage.delete(LICENSE_KEY_SECRET_STORAGE_KEY);
    } catch {
      // Ignore storage deletion failure so local entitlement always resets cleanly.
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

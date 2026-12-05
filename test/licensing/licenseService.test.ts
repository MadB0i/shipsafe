import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type * as vscode from 'vscode';
import {
  CHECKOUT_URL,
  DODO_API_BASE_URL,
  DODO_CHECKOUT_URL,
  DODO_LIVE_API_BASE_URL,
  DODO_LIVE_MODE,
  DODO_PRODUCT_ID,
  DODO_TEST_API_BASE_URL,
  EXPECTED_PRODUCT_ID,
  LICENSE_ACTIVATE_URL,
  LICENSE_API_BASE_URL,
  LICENSE_DEACTIVATE_URL,
  LICENSE_KEY_SECRET_STORAGE_KEY,
  LICENSE_SECRET_STORAGE_KEY,
  LICENSE_VALIDATE_URL,
  OFFLINE_GRACE_PERIOD_MS,
  PRO_PRICE_LABEL,
  resolveDodoApiBaseUrl,
  resolveExpectedProductId,
} from '../../src/licensing/config';
import {
  FREE_ENTITLEMENT,
  type LicenseEntitlement,
  type LicenseFetchFn,
  LicenseService,
  isWithinOfflineGracePeriod,
  maskLicenseKey,
} from '../../src/licensing/licenseService';

function createMockSecretStorage(initial?: Record<string, string>): {
  storage: vscode.SecretStorage;
  backingMap: Map<string, string>;
} {
  const backingMap = new Map<string, string>(Object.entries(initial ?? {}));
  const storage = {
    get: async (key: string) => backingMap.get(key),
    store: async (key: string, value: string) => {
      backingMap.set(key, value);
    },
    delete: async (key: string) => {
      backingMap.delete(key);
    },
    keys: async () => [...backingMap.keys()],
    onDidChange: (() => ({ dispose: () => undefined })) as unknown as vscode.SecretStorage['onDidChange'],
  } as unknown as vscode.SecretStorage;

  return { storage, backingMap };
}

describe('licensing config & maskLicenseKey', () => {
  it('exposes expected Dodo Payments URLs, product/checkout values, test/live switcher, and 7-day offline cache', () => {
    assert.equal(DODO_PRODUCT_ID, 'pdt_0Nt9InqdpgmKe1cbe0d8R');
    assert.equal(
      DODO_CHECKOUT_URL,
      'https://test.checkout.dodopayments.com/buy/pdt_0Nt9InqdpgmKe1cbe0d8R?quantity=1'
    );
    assert.equal(CHECKOUT_URL, DODO_CHECKOUT_URL);
    assert.equal(EXPECTED_PRODUCT_ID, 'pdt_0Nt9InqdpgmKe1cbe0d8R');
    assert.equal(PRO_PRICE_LABEL, '$19 One-Time');
    assert.equal(DODO_LIVE_MODE, false);
    assert.equal(DODO_TEST_API_BASE_URL, 'https://test.dodopayments.com');
    assert.equal(DODO_LIVE_API_BASE_URL, 'https://live.dodopayments.com');
    assert.equal(DODO_API_BASE_URL, 'https://test.dodopayments.com');
    assert.equal(LICENSE_API_BASE_URL, 'https://test.dodopayments.com');
    assert.equal(resolveDodoApiBaseUrl(false), 'https://test.dodopayments.com');
    assert.equal(resolveDodoApiBaseUrl(true), 'https://live.dodopayments.com');
    assert.equal(LICENSE_ACTIVATE_URL, 'https://test.dodopayments.com/licenses/activate');
    assert.equal(LICENSE_VALIDATE_URL, 'https://test.dodopayments.com/licenses/validate');
    assert.equal(LICENSE_DEACTIVATE_URL, 'https://test.dodopayments.com/licenses/deactivate');
    assert.equal(LICENSE_SECRET_STORAGE_KEY, 'shipsafe.pro.license.v1');
    assert.equal(LICENSE_KEY_SECRET_STORAGE_KEY, 'shipsafe.pro.licenseKey.v1');
    assert.equal(OFFLINE_GRACE_PERIOD_MS, 7 * 24 * 60 * 60 * 1000);
    assert.equal(resolveExpectedProductId('<PASTE_PRODUCT_ID_HERE>'), undefined);
    assert.equal(resolveExpectedProductId('pdt_shipsafe_123'), 'pdt_shipsafe_123');
  });

  it('masks keys >= 10 chars with prefix/suffix and shorter keys with ****', () => {
    assert.equal(maskLicenseKey('  ABCD-1234-5678-WXYZ  '), 'ABCD-...-WXYZ');
    assert.equal(maskLicenseKey('1234567890'), '1234-...-7890');
    assert.equal(maskLicenseKey('short-key'), '****');
    assert.equal(maskLicenseKey('   '), '****');
  });
});

describe('LicenseService (Dodo Payments)', () => {
  it('starts as free without making network calls during construction or loadEntitlement', async () => {
    let fetchCalls = 0;
    const fetchSpy: LicenseFetchFn = async () => {
      fetchCalls += 1;
      throw new Error('Unexpected network call');
    };

    const service = new LicenseService(undefined, fetchSpy);
    assert.deepEqual(service.getEntitlement(), FREE_ENTITLEMENT);
    assert.equal(service.isPro(), false);

    const loaded = await service.loadEntitlement();
    assert.deepEqual(loaded, FREE_ENTITLEMENT);
    assert.equal(fetchCalls, 0);
    service.dispose();
  });

  it('loads valid pro entitlement within 7-day offline cache and enforces 7-day expiration cleanly', async () => {
    const now = Date.now();
    const recentIso = new Date(now - 2 * 24 * 60 * 60 * 1000).toISOString();
    const validMock = createMockSecretStorage({
      [LICENSE_SECRET_STORAGE_KEY]: JSON.stringify({
        plan: 'pro',
        licenseKeyMasked: 'ABCD-...-WXYZ',
        activatedAt: recentIso,
        lastValidatedAt: recentIso,
        customerEmail: 'dev@shipsafe.dev',
        instanceId: 'lki_1',
      }),
    });

    const validService = new LicenseService(validMock.storage);
    const changes: LicenseEntitlement[] = [];
    const sub = validService.onDidChangeEntitlement((e) => changes.push(e));

    const loaded = await validService.loadEntitlement();
    assert.equal(loaded.plan, 'pro');
    assert.equal(validService.isPro(now), true);
    assert.equal(validService.needsRevalidation(now), false);
    assert.equal(loaded.licenseKeyMasked, 'ABCD-...-WXYZ');
    assert.equal(loaded.customerEmail, 'dev@shipsafe.dev');
    assert.equal(loaded.instanceId, 'lki_1');
    assert.equal(changes.length, 1);

    // Offline cache works at day 6.5 and expires cleanly after 7 days without throwing
    const daySixHalf = now + 4.5 * 24 * 60 * 60 * 1000;
    const dayEight = now + 8 * 24 * 60 * 60 * 1000;
    assert.equal(validService.isPro(daySixHalf), true);
    assert.equal(validService.isPro(dayEight), false);
    assert.equal(validService.needsRevalidation(dayEight), true);
    assert.equal(isWithinOfflineGracePeriod(loaded, dayEight), false);

    sub.dispose();
    validService.dispose();

    const malformedMock = createMockSecretStorage({
      [LICENSE_SECRET_STORAGE_KEY]: '{not-valid-json',
    });
    const malformedService = new LicenseService(malformedMock.storage);
    const fallback = await malformedService.loadEntitlement();
    assert.deepEqual(fallback, FREE_ENTITLEMENT);
    assert.equal(malformedService.isPro(), false);
    malformedService.dispose();
  });

  it('rejects empty/whitespace keys without hitting fetchImpl', async () => {
    let fetchCalls = 0;
    const fetchSpy: LicenseFetchFn = async () => {
      fetchCalls += 1;
      return { ok: true, status: 201, json: async () => ({ id: 'lki_unused' }) };
    };

    const service = new LicenseService(undefined, fetchSpy);
    const res = await service.activateLicenseKey('   ');
    assert.equal(res.success, false);
    assert.equal(res.entitlement.plan, 'free');
    assert.equal(fetchCalls, 0);
    service.dispose();
  });

  it('activates via Dodo POST /licenses/activate, saves id & key securely, and masks entitlement JSON', async () => {
    const rawKey = 'SHIP-9988-7766-SAFE';
    const { storage, backingMap } = createMockSecretStorage();
    let capturedUrl = '';
    let capturedBody = '';

    const fetchMock: LicenseFetchFn = async (url, init) => {
      capturedUrl = url;
      capturedBody = init.body;
      assert.equal(init.method, 'POST');
      assert.equal(init.headers.Accept, 'application/json');
      assert.equal(init.headers['Content-Type'], 'application/json');
      assert.ok(init.signal);
      return {
        ok: true,
        status: 201,
        json: async () => ({
          id: 'lki_42',
          license_key_id: 'lic_42',
          product: {
            product_id: EXPECTED_PRODUCT_ID ?? 'pdt_shipsafe_pro',
            name: 'ShipSafe Pro — Lifetime License',
          },
          name: 'Dev Laptop',
          customer: { email: 'founder@shipsafe.dev' },
        }),
      };
    };

    const service = new LicenseService(storage, fetchMock);
    const events: LicenseEntitlement[] = [];
    service.onDidChangeEntitlement((e) => events.push(e));

    const result = await service.activateLicenseKey(`  ${rawKey}  `, 'Dev Laptop');
    assert.equal(result.success, true);
    assert.equal(result.entitlement.plan, 'pro');
    assert.equal(result.entitlement.licenseKeyMasked, 'SHIP-...-SAFE');
    assert.equal(result.entitlement.customerEmail, 'founder@shipsafe.dev');
    assert.equal(result.entitlement.instanceId, 'lki_42');
    assert.ok(result.entitlement.activatedAt);
    assert.ok(result.entitlement.lastValidatedAt);
    assert.equal(service.isPro(), true);
    assert.equal(capturedUrl, LICENSE_ACTIVATE_URL);

    const parsedReq = JSON.parse(capturedBody) as Record<string, string>;
    assert.equal(parsedReq.license_key, rawKey);
    assert.equal(parsedReq.name, 'Dev Laptop');
    assert.equal(events.length, 1);

    // Public entitlement metadata never contains raw key; raw key stays isolated in LICENSE_KEY_SECRET_STORAGE_KEY
    const persistedMetadata = backingMap.get(LICENSE_SECRET_STORAGE_KEY) ?? '';
    assert.equal(persistedMetadata.includes(rawKey), false);
    assert.equal(persistedMetadata.includes('SHIP-...-SAFE'), true);
    assert.equal(backingMap.get(LICENSE_KEY_SECRET_STORAGE_KEY), rawKey);
    assert.equal(result.message.includes(rawKey), false);

    service.dispose();
  });

  it('shows clear 3-device limit & invalid key errors and sanitizes leaked raw keys in errors', async () => {
    const rawKey = 'BADK-1111-2222-EXPD';

    const limitFetch: LicenseFetchFn = async () => ({
      ok: false,
      status: 422,
      json: async () => ({
        message: 'Activation limit reached for this license key.',
      }),
    });
    const serviceLimit = new LicenseService(undefined, limitFetch);
    const limitRes = await serviceLimit.activateLicenseKey(rawKey);
    assert.equal(limitRes.success, false);
    assert.equal(serviceLimit.isPro(), false);
    assert.match(limitRes.message, /3-device activation limit/i);
    serviceLimit.dispose();

    const limitCodeFetch: LicenseFetchFn = async () => ({
      ok: false,
      status: 422,
      json: async () => ({
        code: 'LICENSE_KEY_LIMIT_REACHED',
        message: 'Too many instances.',
      }),
    });
    const serviceLimitCode = new LicenseService(undefined, limitCodeFetch);
    const limitCodeRes = await serviceLimitCode.activateLicenseKey(rawKey);
    assert.equal(limitCodeRes.success, false);
    assert.match(limitCodeRes.message, /3-device activation limit/i);
    serviceLimitCode.dispose();

    const invalidFetch: LicenseFetchFn = async () => ({
      ok: false,
      status: 404,
      json: async () => ({
        message: `License key ${rawKey} not found`,
      }),
    });
    const serviceInvalid = new LicenseService(undefined, invalidFetch);
    const invalidRes = await serviceInvalid.activateLicenseKey(rawKey);
    assert.equal(invalidRes.success, false);
    assert.match(invalidRes.message, /invalid or not found/i);
    assert.equal(invalidRes.message.includes(rawKey), false);
    serviceInvalid.dispose();

    const leakyCustomFetch: LicenseFetchFn = async () => ({
      ok: false,
      status: 400,
      json: async () => ({
        error: `Rejected token ${rawKey} unexpectedly`,
      }),
    });
    const serviceCustom = new LicenseService(undefined, leakyCustomFetch);
    const customRes = await serviceCustom.activateLicenseKey(rawKey);
    assert.equal(customRes.success, false);
    assert.equal(customRes.message.includes(rawKey), false);
    assert.equal(customRes.message.includes('BADK-...-EXPD'), true);
    serviceCustom.dispose();

    const networkErrorFetch: LicenseFetchFn = async () => {
      throw new Error(`request failed for ${rawKey}`);
    };
    const serviceNet = new LicenseService(undefined, networkErrorFetch);
    const netRes = await serviceNet.activateLicenseKey(rawKey);
    assert.equal(netRes.success, false);
    assert.equal(netRes.message.includes(rawKey), false);
    assert.equal(netRes.message.includes('BADK-...-EXPD'), true);
    serviceNet.dispose();
  });

  it('validates stored license using cached key + license_key_instance_id, preserves 7-day offline grace, and resets on valid=false', async () => {
    const rawKey = 'VALD-1111-2222-3333';
    const { storage, backingMap } = createMockSecretStorage();
    let mode: 'activate' | 'transient' | 'valid' | 'revoked' = 'activate';

    const fetchMock: LicenseFetchFn = async (url, init) => {
      const body = JSON.parse(init.body) as Record<string, string>;
      if (mode === 'activate') {
        assert.equal(url, LICENSE_ACTIVATE_URL);
        assert.equal(body.license_key, rawKey);
        assert.ok(body.name);
        return {
          ok: true,
          status: 201,
          json: async () => ({
            id: 'lki_99',
            product_id: EXPECTED_PRODUCT_ID ?? 'pdt_shipsafe',
          }),
        };
      }

      assert.equal(url, LICENSE_VALIDATE_URL);
      assert.equal(body.license_key, rawKey);
      assert.equal(body.license_key_instance_id, 'lki_99');

      if (mode === 'transient') {
        return {
          ok: false,
          status: 503,
          json: async () => ({ message: 'Service unavailable' }),
        };
      }

      if (mode === 'valid') {
        return {
          ok: true,
          status: 200,
          json: async () => ({ valid: true }),
        };
      }

      return {
        ok: true,
        status: 200,
        json: async () => ({
          valid: false,
          message: 'License key has been disabled.',
        }),
      };
    };

    const service = new LicenseService(storage, fetchMock);
    const activated = await service.activateLicenseKey(rawKey);
    assert.equal(activated.success, true);
    assert.equal(service.isPro(), true);

    // Transient server/offline failure keeps Pro active under 7-day offline cache
    mode = 'transient';
    const transientRes = await service.validateStoredLicense();
    assert.equal(transientRes.success, false);
    assert.equal(transientRes.offlineGraceActive, true);
    assert.equal(service.isPro(), true);
    assert.ok(backingMap.has(LICENSE_SECRET_STORAGE_KEY));

    // HTTP 200 + valid === true refreshes lastValidatedAt cleanly (even without re-passing rawKey)
    mode = 'valid';
    const validRes = await service.validateStoredLicense();
    assert.equal(validRes.success, true);
    assert.equal(service.isPro(), true);

    // HTTP 200 + valid === false revokes local Pro entitlement and wipes both SecretStorage entries
    mode = 'revoked';
    const revokedRes = await service.validateStoredLicense();
    assert.equal(revokedRes.success, false);
    assert.deepEqual(revokedRes.entitlement, FREE_ENTITLEMENT);
    assert.equal(service.isPro(), false);
    assert.equal(backingMap.has(LICENSE_SECRET_STORAGE_KEY), false);
    assert.equal(backingMap.has(LICENSE_KEY_SECRET_STORAGE_KEY), false);

    service.dispose();
  });

  it('calls Dodo POST /licenses/deactivate cleanly, wipes storage, and stops notifying after dispose', async () => {
    const rawKey = 'DEAC-1111-2222-3333';
    const { storage, backingMap } = createMockSecretStorage();
    const requests: Array<{ url: string; body: Record<string, string> }> = [];

    const fetchMock: LicenseFetchFn = async (url, init) => {
      requests.push({ url, body: JSON.parse(init.body) as Record<string, string> });
      if (url === LICENSE_ACTIVATE_URL) {
        return {
          ok: true,
          status: 201,
          json: async () => ({
            id: 'lki_deac_7',
            product_id: EXPECTED_PRODUCT_ID ?? 'pdt_shipsafe',
          }),
        };
      }
      assert.equal(url, LICENSE_DEACTIVATE_URL);
      return {
        ok: true,
        status: 200,
        json: async () => ({}),
      };
    };

    const service = new LicenseService(storage, fetchMock);
    const events: LicenseEntitlement[] = [];
    service.onDidChangeEntitlement((e) => events.push(e));

    await service.activateLicenseKey(rawKey);
    assert.equal(service.isPro(), true);
    assert.equal(events.length, 1);

    const deactivated = await service.deactivateLicense();
    assert.deepEqual(deactivated, FREE_ENTITLEMENT);
    assert.equal(service.isPro(), false);
    assert.equal(backingMap.has(LICENSE_SECRET_STORAGE_KEY), false);
    assert.equal(backingMap.has(LICENSE_KEY_SECRET_STORAGE_KEY), false);
    assert.equal(events.length, 2);

    const deactivateCall = requests.find((r) => r.url === LICENSE_DEACTIVATE_URL);
    assert.ok(deactivateCall);
    assert.equal(deactivateCall.body.license_key, rawKey);
    assert.equal(deactivateCall.body.license_key_instance_id, 'lki_deac_7');

    service.dispose();
    await service.activateLicenseKey(rawKey);
    assert.equal(events.length, 2);
  });

  it('handles request timeouts and missing validation keys safely without dropping valid pro state', async () => {
    const rawKey = 'TIME-1111-2222-3333';
    const { storage } = createMockSecretStorage();

    const timeoutFetch: LicenseFetchFn = async () => {
      const err = new Error('The operation timed out.');
      err.name = 'TimeoutError';
      throw err;
    };

    const freeService = new LicenseService(storage, timeoutFetch);
    const missingValidate = await freeService.validateStoredLicense();
    assert.equal(missingValidate.success, false);
    assert.match(missingValidate.message, /No active ShipSafe Pro license/i);

    const timeoutRes = await freeService.activateLicenseKey(rawKey);
    assert.equal(timeoutRes.success, false);
    assert.match(timeoutRes.message, /timed out/i);
    assert.equal(freeService.isPro(), false);
    freeService.dispose();
  });

  it('strictly rejects product_id mismatches on activation when DODO_PRODUCT_ID is pinned, while allowing Dodo validate { valid: true }', async () => {
    const rawKey = 'PINS-1111-2222-3333';
    let responsePayload: Record<string, unknown> = {
      id: 'lki_pin_1',
      product_id: 'pdt_other_product',
    };

    const fetchMock: LicenseFetchFn = async (url) => {
      if (url === LICENSE_VALIDATE_URL) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ valid: true }),
        };
      }
      return {
        ok: true,
        status: 201,
        json: async () => responsePayload,
      };
    };

    const service = new LicenseService(undefined, fetchMock, {
      expectedProductId: 'pdt_shipsafe_pro',
    });

    const wrongProduct = await service.activateLicenseKey(rawKey);
    assert.equal(wrongProduct.success, false);
    assert.equal(service.isPro(), false);
    assert.match(wrongProduct.message, /ShipSafe Pro/i);

    responsePayload = {
      id: 'lki_pin_1',
      product: { product_id: 'pdt_other_nested', name: 'Other Product' },
    };
    const wrongNestedProduct = await service.activateLicenseKey(rawKey);
    assert.equal(wrongNestedProduct.success, false);
    assert.equal(service.isPro(), false);
    assert.match(wrongNestedProduct.message, /ShipSafe Pro/i);

    responsePayload = { id: 'lki_pin_1' };
    const missingProduct = await service.activateLicenseKey(rawKey);
    assert.equal(missingProduct.success, false);
    assert.equal(service.isPro(), false);

    responsePayload = {
      id: 'lki_pin_1',
      product: { product_id: 'pdt_shipsafe_pro', name: 'ShipSafe Pro' },
    };
    const matchedNested = await service.activateLicenseKey(rawKey);
    assert.equal(matchedNested.success, true);
    assert.equal(service.isPro(), true);

    responsePayload = { id: 'lki_pin_1', product_id: 'pdt_shipsafe_pro' };
    const matched = await service.activateLicenseKey(rawKey);
    assert.equal(matched.success, true);
    assert.equal(service.isPro(), true);

    const validated = await service.validateStoredLicense();
    assert.equal(validated.success, true);
    assert.equal(service.isPro(), true);
    service.dispose();
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type * as vscode from 'vscode';
import {
  CHECKOUT_URL,
  LICENSE_ACTIVATE_URL,
  LICENSE_API_BASE_URL,
  LICENSE_SECRET_STORAGE_KEY,
  LICENSE_VALIDATE_URL,
  PRO_PRICE_LABEL,
} from '../../src/licensing/config';
import {
  FREE_ENTITLEMENT,
  type LicenseEntitlement,
  type LicenseFetchFn,
  LicenseService,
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
  it('exposes expected Lemon Squeezy URLs, checkout URL, and storage key', () => {
    assert.equal(CHECKOUT_URL, 'https://shipsafe.dev/pro');
    assert.equal(PRO_PRICE_LABEL, '$19 One-Time');
    assert.equal(LICENSE_API_BASE_URL, 'https://api.lemonsqueezy.com/v1/licenses');
    assert.equal(
      LICENSE_ACTIVATE_URL,
      'https://api.lemonsqueezy.com/v1/licenses/activate'
    );
    assert.equal(
      LICENSE_VALIDATE_URL,
      'https://api.lemonsqueezy.com/v1/licenses/validate'
    );
    assert.equal(LICENSE_SECRET_STORAGE_KEY, 'shipsafe.pro.license.v1');
  });

  it('masks keys >= 10 chars with prefix/suffix and shorter keys with ****', () => {
    assert.equal(maskLicenseKey('  ABCD-1234-5678-WXYZ  '), 'ABCD-...-WXYZ');
    assert.equal(maskLicenseKey('1234567890'), '1234-...-7890');
    assert.equal(maskLicenseKey('short-key'), '****');
    assert.equal(maskLicenseKey('   '), '****');
  });
});

describe('LicenseService', () => {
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

  it('loads valid pro entitlement from SecretStorage and falls back safely on malformed JSON', async () => {
    const validMock = createMockSecretStorage({
      [LICENSE_SECRET_STORAGE_KEY]: JSON.stringify({
        plan: 'pro',
        licenseKeyMasked: 'ABCD-...-WXYZ',
        activatedAt: '2026-01-01T00:00:00.000Z',
        customerEmail: 'dev@shipsafe.dev',
        instanceId: 'inst-1',
      }),
    });

    const validService = new LicenseService(validMock.storage);
    const changes: LicenseEntitlement[] = [];
    const sub = validService.onDidChangeEntitlement((e) => changes.push(e));

    const loaded = await validService.loadEntitlement();
    assert.equal(loaded.plan, 'pro');
    assert.equal(validService.isPro(), true);
    assert.equal(loaded.licenseKeyMasked, 'ABCD-...-WXYZ');
    assert.equal(loaded.customerEmail, 'dev@shipsafe.dev');
    assert.equal(loaded.instanceId, 'inst-1');
    assert.equal(changes.length, 1);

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
      return { ok: true, status: 200, json: async () => ({ activated: true }) };
    };

    const service = new LicenseService(undefined, fetchSpy);
    const res = await service.activateLicenseKey('   ');
    assert.equal(res.success, false);
    assert.equal(res.entitlement.plan, 'free');
    assert.equal(fetchCalls, 0);
    service.dispose();
  });

  it('activates a valid license key, stores only masked key in SecretStorage, and notifies listeners', async () => {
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
        status: 200,
        json: async () => ({
          activated: true,
          license_key: { status: 'active' },
          instance: { id: 'inst-42' },
          meta: { customer_email: 'founder@shipsafe.dev' },
        }),
      };
    };

    const service = new LicenseService(storage, fetchMock);
    const events: LicenseEntitlement[] = [];
    service.onDidChangeEntitlement((e) => events.push(e));

    const result = await service.activateLicenseKey(`  ${rawKey}  `);
    assert.equal(result.success, true);
    assert.equal(result.entitlement.plan, 'pro');
    assert.equal(result.entitlement.licenseKeyMasked, 'SHIP-...-SAFE');
    assert.equal(result.entitlement.customerEmail, 'founder@shipsafe.dev');
    assert.equal(result.entitlement.instanceId, 'inst-42');
    assert.ok(result.entitlement.activatedAt);
    assert.equal(service.isPro(), true);
    assert.equal(capturedUrl, LICENSE_ACTIVATE_URL);
    assert.equal(JSON.parse(capturedBody).license_key, rawKey);
    assert.equal(events.length, 1);

    const persistedRaw = backingMap.get(LICENSE_SECRET_STORAGE_KEY) ?? '';
    assert.equal(persistedRaw.includes(rawKey), false);
    assert.equal(persistedRaw.includes('SHIP-...-SAFE'), true);
    assert.equal(result.message.includes(rawKey), false);

    service.dispose();
  });

  it('rejects expired/disabled keys and sanitizes any raw key echoed in API/network errors', async () => {
    const rawKey = 'BADK-1111-2222-EXPD';

    const expiredFetch: LicenseFetchFn = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        activated: true,
        license_key: { status: 'expired' },
      }),
    });

    const serviceA = new LicenseService(undefined, expiredFetch);
    const expiredRes = await serviceA.activateLicenseKey(rawKey);
    assert.equal(expiredRes.success, false);
    assert.equal(serviceA.isPro(), false);
    assert.match(expiredRes.message, /expired/i);
    serviceA.dispose();

    const leakyErrorFetch: LicenseFetchFn = async () => ({
      ok: false,
      status: 404,
      json: async () => ({
        activated: false,
        error: `Key ${rawKey} not found`,
      }),
    });

    const serviceB = new LicenseService(undefined, leakyErrorFetch);
    const errorRes = await serviceB.activateLicenseKey(rawKey);
    assert.equal(errorRes.success, false);
    assert.equal(errorRes.message.includes(rawKey), false);
    assert.equal(errorRes.message.includes('BADK-...-EXPD'), true);
    serviceB.dispose();

    const networkErrorFetch: LicenseFetchFn = async () => {
      throw new Error(`request failed for ${rawKey}`);
    };
    const serviceC = new LicenseService(undefined, networkErrorFetch);
    const netRes = await serviceC.activateLicenseKey(rawKey);
    assert.equal(netRes.success, false);
    assert.equal(netRes.message.includes(rawKey), false);
    assert.equal(netRes.message.includes('BADK-...-EXPD'), true);
    serviceC.dispose();
  });

  it('validates stored license and reverts to free if revoked/expired, while preserving pro on transient failure', async () => {
    const rawKey = 'VALD-1111-2222-3333';
    const { storage, backingMap } = createMockSecretStorage();
    let mode: 'activate' | 'transient' | 'revoked' = 'activate';

    const fetchMock: LicenseFetchFn = async (url) => {
      if (mode === 'activate') {
        assert.equal(url, LICENSE_ACTIVATE_URL);
        return {
          ok: true,
          status: 200,
          json: async () => ({
            activated: true,
            license_key: { status: 'active' },
            instance: { id: 'inst-99' },
          }),
        };
      }

      assert.equal(url, LICENSE_VALIDATE_URL);
      if (mode === 'transient') {
        return {
          ok: false,
          status: 503,
          json: async () => ({ error: 'Service unavailable' }),
        };
      }

      return {
        ok: true,
        status: 200,
        json: async () => ({
          valid: false,
          license_key: { status: 'disabled' },
          error: 'License key has been disabled.',
        }),
      };
    };

    const service = new LicenseService(storage, fetchMock);
    const activated = await service.activateLicenseKey(rawKey);
    assert.equal(activated.success, true);
    assert.equal(service.isPro(), true);

    mode = 'transient';
    const transientRes = await service.validateStoredLicense(rawKey);
    assert.equal(transientRes.success, false);
    assert.equal(service.isPro(), true);
    assert.ok(backingMap.has(LICENSE_SECRET_STORAGE_KEY));

    mode = 'revoked';
    const revokedRes = await service.validateStoredLicense(rawKey);
    assert.equal(revokedRes.success, false);
    assert.deepEqual(revokedRes.entitlement, FREE_ENTITLEMENT);
    assert.equal(service.isPro(), false);
    assert.equal(backingMap.has(LICENSE_SECRET_STORAGE_KEY), false);

    service.dispose();
  });

  it('deactivates license cleanly and stops notifying after dispose', async () => {
    const { storage, backingMap } = createMockSecretStorage();
    const fetchMock: LicenseFetchFn = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        activated: true,
        license_key: { status: 'active' },
      }),
    });

    const service = new LicenseService(storage, fetchMock);
    const events: LicenseEntitlement[] = [];
    service.onDidChangeEntitlement((e) => events.push(e));

    await service.activateLicenseKey('DEAC-1111-2222-3333');
    assert.equal(service.isPro(), true);
    assert.equal(events.length, 1);

    const deactivated = await service.deactivateLicense();
    assert.deepEqual(deactivated, FREE_ENTITLEMENT);
    assert.equal(service.isPro(), false);
    assert.equal(backingMap.has(LICENSE_SECRET_STORAGE_KEY), false);
    assert.equal(events.length, 2);

    service.dispose();
    await service.activateLicenseKey('DEAC-1111-2222-3333');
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

  it('strictly rejects store_id / product_id mismatches and accepts matching pins', async () => {
    const rawKey = 'PINS-1111-2222-3333';
    let responseMeta: { store_id?: number; product_id?: number } = {
      store_id: 999,
      product_id: 200,
    };

    const fetchMock: LicenseFetchFn = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        activated: true,
        license_key: { status: 'active' },
        meta: responseMeta,
      }),
    });

    const service = new LicenseService(undefined, fetchMock, {
      expectedStoreId: 100,
      expectedProductId: 200,
    });

    const wrongStore = await service.activateLicenseKey(rawKey);
    assert.equal(wrongStore.success, false);
    assert.equal(service.isPro(), false);
    assert.match(wrongStore.message, /store/i);

    responseMeta = { store_id: 100, product_id: 888 };
    const wrongProduct = await service.activateLicenseKey(rawKey);
    assert.equal(wrongProduct.success, false);
    assert.equal(service.isPro(), false);
    assert.match(wrongProduct.message, /ShipSafe Pro/i);

    responseMeta = {};
    const missingMeta = await service.activateLicenseKey(rawKey);
    assert.equal(missingMeta.success, false);
    assert.equal(service.isPro(), false);

    responseMeta = { store_id: 100, product_id: 200 };
    const matched = await service.activateLicenseKey(rawKey);
    assert.equal(matched.success, true);
    assert.equal(service.isPro(), true);
    service.dispose();
  });
});

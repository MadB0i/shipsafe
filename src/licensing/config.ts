/**
 * Centralized ShipSafe Pro licensing & Dodo Payments checkout configuration.
 * Update product ID, payment link, and live mode flag here prior to release
 * without modifying licensing logic.
 */

export const DODO_PRODUCT_ID = 'pdt_0Nt9InqdpgmKe1cbe0d8R';

export const DODO_CHECKOUT_URL =
  'https://test.checkout.dodopayments.com/buy/pdt_0Nt9InqdpgmKe1cbe0d8R?quantity=1';

/**
 * Single flag to switch Dodo Payments API endpoints between Test Mode (`false`)
 * and Live Mode (`true`).
 */
export const DODO_LIVE_MODE = false;

export const DODO_TEST_API_BASE_URL = 'https://test.dodopayments.com';

export const DODO_LIVE_API_BASE_URL = 'https://live.dodopayments.com';

export function resolveDodoApiBaseUrl(liveMode: boolean = DODO_LIVE_MODE): string {
  return liveMode ? DODO_LIVE_API_BASE_URL : DODO_TEST_API_BASE_URL;
}

export const DODO_API_BASE_URL = resolveDodoApiBaseUrl(DODO_LIVE_MODE);

export const LICENSE_API_BASE_URL = DODO_API_BASE_URL;

export const LICENSE_ACTIVATE_URL = `${DODO_API_BASE_URL}/licenses/activate`;

export const LICENSE_VALIDATE_URL = `${DODO_API_BASE_URL}/licenses/validate`;

export const LICENSE_DEACTIVATE_URL = `${DODO_API_BASE_URL}/licenses/deactivate`;

export const CHECKOUT_URL = DODO_CHECKOUT_URL;

export const PRO_PRICE_LABEL = '$19 One-Time';

export const LICENSE_SECRET_STORAGE_KEY = 'shipsafe.pro.license.v1';

/**
 * Dedicated encrypted SecretStorage key storing the active license key solely
 * for Dodo `/licenses/validate` and `/licenses/deactivate` requests.
 * Public entitlement JSON (`LICENSE_SECRET_STORAGE_KEY`) stores only the masked key.
 */
export const LICENSE_KEY_SECRET_STORAGE_KEY = 'shipsafe.pro.licenseKey.v1';

/** Offline-first cache window (7 days) after a successful activation or validation. */
export const OFFLINE_GRACE_PERIOD_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Resolves the configured Dodo product ID pin, returning `undefined` while
 * `DODO_PRODUCT_ID` still contains a `<PASTE_...>` placeholder.
 */
export function resolveExpectedProductId(
  rawProductId: string = DODO_PRODUCT_ID
): string | undefined {
  const trimmed = rawProductId.trim();
  if (!trimmed || (trimmed.startsWith('<') && trimmed.endsWith('>'))) {
    return undefined;
  }
  return trimmed;
}

/**
 * Optional Dodo Payments product ID pin. Once populated in {@link DODO_PRODUCT_ID},
 * activation strictly rejects license keys issued for any other product.
 */
export const EXPECTED_PRODUCT_ID: string | undefined = resolveExpectedProductId();

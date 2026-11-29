/**
 * Centralized ShipSafe Pro licensing & checkout configuration.
 * Update store/product IDs and checkout URLs here prior to launch
 * without modifying licensing logic.
 */

export const CHECKOUT_URL = 'https://shipsafe.dev/pro';

export const PRO_PRICE_LABEL = '$19 One-Time';

export const LICENSE_API_BASE_URL = 'https://api.lemonsqueezy.com/v1/licenses';

export const LICENSE_ACTIVATE_URL = `${LICENSE_API_BASE_URL}/activate`;

export const LICENSE_VALIDATE_URL = `${LICENSE_API_BASE_URL}/validate`;

export const LICENSE_SECRET_STORAGE_KEY = 'shipsafe.pro.license.v1';

/**
 * Optional Lemon Squeezy store ID pin. When defined, license activation and
 * validation reject keys belonging to any other store.
 */
export const EXPECTED_STORE_ID: number | undefined = undefined;

/**
 * Optional Lemon Squeezy product ID pin. When defined, license activation and
 * validation reject keys belonging to any other product.
 */
export const EXPECTED_PRODUCT_ID: number | undefined = undefined;

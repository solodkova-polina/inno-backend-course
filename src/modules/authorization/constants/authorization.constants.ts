export const IS_PUBLIC_KEY = 'authorization:is_public';
export const REQUIRE_PERMISSION_KEY = 'authorization:require_permission';
export const ALLOW_RECEIPT_KEY = 'authorization:allow_receipt';

export const RBAC_POLICY_PORT_TOKEN = Symbol('RBAC_POLICY_PORT_TOKEN');
export const ACCESS_TOKEN_COOKIE_NAME = 'access_token';
export const CSRF_HEADER_NAME = 'x-csrf-protection';

export enum AuthorizationErrorCode {
  INVALID_SESSION = 'invalid_session',
  PERMISSION_DENIED = 'permission_denied',
  OWNERSHIP_DENIED = 'ownership_denied',
  CSRF_REJECTED = 'csrf_rejected',
  AUTHORIZATION_UNAVAILABLE = 'authorization_unavailable',
}

export interface PermissionRequirement {
  permission: string;
  action: string;
}

export interface ReceiptRequirement {
  headerName: string;
}

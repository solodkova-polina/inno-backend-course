export enum UserStatus {
  PENDING = 'pending',
  ACTIVE = 'active',
  BLOCKED = 'blocked',
  DELETING = 'deleting',
  DELETED = 'deleted',
}

export enum ConfirmationMethod {
  OTP = 'otp',
  MAGIC_LINK = 'magic_link',
}

export const AUTH_CONSTANTS = {
  MIN_PASSWORD_LENGTH: 8,
  MAX_PASSWORD_LENGTH: 128,
  EXPIRES_IN_SECONDS: 600,
  RESEND_AFTER_SECONDS: 60,
  MAX_OTP_ATTEMPTS: 5,
} as const;

export const RBAC_SERVICE_TOKEN = Symbol('RBAC_SERVICE_TOKEN');
export const MAIL_SERVICE_TOKEN = Symbol('MAIL_SERVICE_TOKEN');

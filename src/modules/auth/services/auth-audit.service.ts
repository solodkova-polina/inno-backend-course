import { Injectable, Logger } from '@nestjs/common';
import { ConfirmationMethod } from '../constants/auth.constants';
import { LoginConfirmationMethod } from '../entities/login-challenges.entity';

export type AuthAuditEvent =
  | 'REGISTER_SUCCESS'
  | 'REGISTER_FAILED'
  | 'CONFIRM_SUCCESS'
  | 'CONFIRM_FAILED'
  | 'RESEND_SUCCESS'
  | 'RESEND_FAILED'
  | 'CONFIRMATION_MAIL_SENT'
  | 'CONFIRMATION_MAIL_FAILED'
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'LOGIN_CHALLENGE_SENT'
  | 'LOGIN_CHALLENGE_RESENT'
  | 'LOGIN_CHALLENGE_MAIL_FAILED'
  | 'LOGIN_CHALLENGE_FAILED'
  | 'REFRESH_SUCCESS'
  | 'REFRESH_FAILED'
  | 'REFRESH_TOKEN_MISMATCH'
  | 'REFRESH_TOKEN_REUSE_DETECTED'
  | 'LOGOUT_SUCCESS';

export interface AuthAuditPayload {
  event: AuthAuditEvent;
  email?: string;
  userId?: string;
  attemptId?: string;
  method?: ConfirmationMethod | LoginConfirmationMethod | 'otp' | 'magic_link';
  reason?: string;
  ip?: string;
}

@Injectable()
export class AuthAuditService {
  private readonly logger = new Logger('AuthAudit');

  log(payload: AuthAuditPayload): void {
    const safeRecord = {
      event: payload.event,
      ...(payload.email ? { email: this.maskEmail(payload.email) } : {}),
      ...(payload.userId ? { userId: payload.userId } : {}),
      ...(payload.attemptId ? { attemptId: payload.attemptId } : {}),
      ...(payload.method ? { method: payload.method } : {}),
      ...(payload.reason ? { reason: payload.reason } : {}),
      ...(payload.ip ? { ip: payload.ip } : {}),
    };

    if (payload.event.endsWith('_FAILED')) {
      this.logger.warn(JSON.stringify(safeRecord));
    } else {
      this.logger.log(JSON.stringify(safeRecord));
    }
  }

  private maskEmail(email: string): string {
    const [local, domain] = email.split('@');
    if (!local || !domain) {
      return '***';
    }
    if (local.length <= 2) {
      return `${local[0]}***@${domain}`;
    }
    return `${local[0]}***${local[local.length - 1]}@${domain}`;
  }
}

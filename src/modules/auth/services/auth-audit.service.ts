import { Injectable, Logger } from '@nestjs/common';
import { ConfirmationMethod } from '../constants/auth.constants';

export type AuthAuditEvent =
  | 'REGISTER_SUCCESS'
  | 'REGISTER_FAILED'
  | 'CONFIRMATION_MAIL_SENT'
  | 'CONFIRMATION_MAIL_FAILED'
  | 'CONFIRM_SUCCESS'
  | 'CONFIRM_FAILED'
  | 'RESEND_SUCCESS'
  | 'RESEND_FAILED';

export interface AuthAuditPayload {
  event: AuthAuditEvent;
  email?: string;
  userId?: string;
  attemptId?: string;
  method?: ConfirmationMethod;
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

  /**
   * Маскирует локальную часть email для соответствия правилам безопасности логов.
   * Например: user+tag@example.com -> u***g@example.com
   */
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

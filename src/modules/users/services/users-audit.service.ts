import { Injectable, Logger } from '@nestjs/common';

export type UserReadOperation = 'get_profile' | 'get_photo';
export type UserReadScope = 'self' | 'foreign';

export interface UsersAuditEntry {
  event:
    | 'user_read_success'
    | 'user_read_denied'
    | 'user_read_not_found'
    | 'user_read_rate_limited'
    | 'user_read_unavailable'
    | 'user_photo_inconsistency';
  requestId?: string | null;
  actorUserId?: string | null;
  operation: UserReadOperation;
  scope?: UserReadScope;
  /** Заполняется только после допуска к поиску цели. */
  targetUserId?: string | null;
  result: string;
  durationMs: number;
  category?: string;
  path?: string;
}

@Injectable()
export class UsersAuditService {
  private readonly logger = new Logger('UsersAudit');

  log(entry: UsersAuditEntry): void {
    const payload = JSON.stringify({
      event: entry.event,
      requestId: entry.requestId ?? null,
      actorUserId: entry.actorUserId ?? null,
      operation: entry.operation,
      ...(entry.scope ? { scope: entry.scope } : {}),
      ...(entry.targetUserId ? { targetUserId: entry.targetUserId } : {}),
      result: entry.result,
      durationMs: entry.durationMs,
      ...(entry.category ? { category: entry.category } : {}),
      ...(entry.path ? { path: entry.path } : {}),
    });

    switch (entry.event) {
      case 'user_read_unavailable':
      case 'user_photo_inconsistency':
        this.logger.error(payload);
        break;
      case 'user_read_denied':
      case 'user_read_rate_limited':
        this.logger.warn(payload);
        break;
      default:
        this.logger.log(payload);
        break;
    }
  }
}

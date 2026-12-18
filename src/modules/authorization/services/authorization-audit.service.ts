import { Injectable, Logger } from '@nestjs/common';

export type AuthzDeny401Reason =
  | 'missing'
  | 'malformed'
  | 'signature'
  | 'expired'
  | 'claims'
  | 'token_use'
  | 'user_inactive';

export type AuthzDeny403Reason =
  | 'permission_denied'
  | 'ownership_denied'
  | 'csrf_rejected';

export type AuthzUnavailable503Reason =
  | 'users'
  | 'rbac_version'
  | 'rbac_snapshot'
  | 'route_configuration';

@Injectable()
export class AuthorizationAuditService {
  private readonly logger = new Logger('AuthorizationAudit');

  logUnauthorized(
    reason: AuthzDeny401Reason,
    context: { requestId?: string; operation?: string },
  ): void {
    this.logger.warn(
      JSON.stringify({
        event: 'authz_denied',
        status: 401,
        category: reason,
        requestId: context.requestId ?? null,
        operation: context.operation ?? null,
      }),
    );
  }

  logForbidden(
    reason: AuthzDeny403Reason,
    context: {
      requestId?: string;
      actorUserId?: string;
      operation?: string;
      permission?: string;
      action?: string;
      policyVersion?: string;
    },
  ): void {
    this.logger.warn(
      JSON.stringify({
        event: 'authz_denied',
        status: 403,
        category: reason,
        requestId: context.requestId ?? null,
        actorUserId: context.actorUserId ?? null,
        operation: context.operation ?? null,
        permission: context.permission ?? null,
        action: context.action ?? null,
        policyVersion: context.policyVersion ?? null,
      }),
    );
  }

  logUnavailable(
    reason: AuthzUnavailable503Reason,
    context: { requestId?: string; operation?: string },
  ): void {
    this.logger.error(
      JSON.stringify({
        event: 'authz_unavailable',
        status: 503,
        category: reason,
        requestId: context.requestId ?? null,
        operation: context.operation ?? null,
      }),
    );
  }

  logAllowed(context: {
    requestId?: string;
    actorUserId: string;
    operation: string;
    permission: string;
    action: string;
    policyVersion: string;
  }): void {
    this.logger.log(
      JSON.stringify({
        event: 'authz_allowed',
        requestId: context.requestId ?? null,
        actorUserId: context.actorUserId,
        operation: context.operation,
        permission: context.permission,
        action: context.action,
        policyVersion: context.policyVersion,
      }),
    );
  }
}

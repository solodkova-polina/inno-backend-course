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

  logAdminAction(context: {
    actorUserId: string;
    action: 'CREATE' | 'UPDATE' | 'DELETE' | 'REPLACE_USER_ROLES';
    entityType: 'role' | 'permission' | 'grant' | 'user_roles';
    entityId: string;
    policyVersion: string;
    result: 'SUCCESS' | 'REJECTED';
    status?: number;
    reason?: string;
  }): void {
    const payload = JSON.stringify({
      event: 'rbac_admin_action',
      actorUserId: context.actorUserId,
      action: context.action,
      entityType: context.entityType,
      entityId: context.entityId,
      policyVersion: context.policyVersion,
      result: context.result,
      ...(context.status !== undefined ? { status: context.status } : {}),
      ...(context.reason ? { reason: context.reason } : {}),
    });

    if (context.result === 'REJECTED') {
      this.logger.warn(payload);
    } else {
      this.logger.log(payload);
    }
  }
}

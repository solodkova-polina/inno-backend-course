import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { InjectRepository } from '@nestjs/typeorm';
import type { FastifyRequest } from 'fastify';
import { Repository } from 'typeorm';
import { ConfigService } from '@config/config.service';
import { UserStatus } from '../../auth/constants/auth.constants';
import { UserEntity } from '../../auth/entities/user.entity';
import { JwtTokenService } from '../../auth/services/jwt-token.service';
import {
  ACCESS_TOKEN_COOKIE_NAME,
  ALLOW_RECEIPT_KEY,
  AuthorizationErrorCode,
  CSRF_HEADER_NAME,
  IS_PUBLIC_KEY,
  PermissionRequirement,
  REQUIRE_PERMISSION_KEY,
  ReceiptRequirement,
} from '../constants/authorization.constants';
import {
  AuthorizationAuditService,
  AuthzDeny401Reason,
} from '../services/authorization-audit.service';
import { RbacSnapshotService } from '../services/rbac-snapshot.service';

export interface AuthorizedRequest extends FastifyRequest {
  user?: {
    userId: string;
  };
  authzReceiptHeader?: string;
}

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

@Injectable()
export class AuthorizationGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly jwtTokenService: JwtTokenService,
    private readonly rbacSnapshotService: RbacSnapshotService,
    private readonly auditService: AuthorizationAuditService,
    private readonly configService: ConfigService,
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthorizedRequest>();
    const handler = context.getHandler();
    const controllerClass = context.getClass();
    const operation = `${controllerClass.name}.${handler.name}`;
    const requestId =
      typeof request.id === 'string' ? request.id : String(request.id ?? '');

    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      handler,
      controllerClass,
    ]);
    const permissionReq = this.reflector.getAllAndOverride<
      PermissionRequirement | undefined
    >(REQUIRE_PERMISSION_KEY, [handler, controllerClass]);
    const receiptReq = this.reflector.getAllAndOverride<
      ReceiptRequirement | undefined
    >(ALLOW_RECEIPT_KEY, [handler, controllerClass]);

    const hasConflict =
      Boolean(isPublic) && (Boolean(permissionReq) || Boolean(receiptReq));
    const hasNoDeclaration = !isPublic && !permissionReq && !receiptReq;

    if (hasConflict || hasNoDeclaration) {
      this.auditService.logUnavailable('route_configuration', {
        requestId,
        operation,
      });
      throw new ServiceUnavailableException({
        code: AuthorizationErrorCode.AUTHORIZATION_UNAVAILABLE,
        message: 'Route authorization metadata is not configured properly',
      });
    }

    if (isPublic) {
      return true;
    }

    if (receiptReq) {
      const headerVal = request.headers[receiptReq.headerName];
      if (
        (typeof headerVal === 'string' && headerVal.trim().length > 0) ||
        (Array.isArray(headerVal) && headerVal.length > 0)
      ) {
        request.authzReceiptHeader = receiptReq.headerName;
        return true;
      }

      if (!permissionReq) {
        this.auditService.logUnauthorized('missing', {
          requestId,
          operation,
        });
        throw new UnauthorizedException({
          code: AuthorizationErrorCode.INVALID_SESSION,
          message: 'Invalid session',
        });
      }
    }

    const rawAccessToken = request.cookies?.[ACCESS_TOKEN_COOKIE_NAME];
    if (!rawAccessToken || typeof rawAccessToken !== 'string') {
      this.auditService.logUnauthorized('missing', { requestId, operation });
      throw new UnauthorizedException({
        code: AuthorizationErrorCode.INVALID_SESSION,
        message: 'Invalid session',
      });
    }

    let userId: string;
    try {
      const payload = this.jwtTokenService.verifyAccessToken(rawAccessToken);
      userId = payload.sub;
    } catch (error) {
      const category = this.mapJwtErrorCategory(error);
      this.auditService.logUnauthorized(category, { requestId, operation });
      throw new UnauthorizedException({
        code: AuthorizationErrorCode.INVALID_SESSION,
        message: 'Invalid session',
      });
    }

    let user: Pick<UserEntity, 'id' | 'status'> | null;
    try {
      user = await this.userRepository.findOne({
        select: { id: true, status: true },
        where: { id: userId },
      });
    } catch {
      this.auditService.logUnavailable('users', { requestId, operation });
      throw new ServiceUnavailableException({
        code: AuthorizationErrorCode.AUTHORIZATION_UNAVAILABLE,
        message: 'Authorization service is temporarily unavailable',
      });
    }

    if (!user || user.status !== UserStatus.ACTIVE) {
      this.auditService.logUnauthorized('user_inactive', {
        requestId,
        operation,
      });
      throw new UnauthorizedException({
        code: AuthorizationErrorCode.INVALID_SESSION,
        message: 'Invalid session',
      });
    }

    if (STATE_CHANGING_METHODS.has(request.method.toUpperCase())) {
      const csrfOk = this.checkCsrf(request);
      if (!csrfOk) {
        this.auditService.logForbidden('csrf_rejected', {
          requestId,
          actorUserId: user.id,
          operation,
        });
        throw new ForbiddenException({
          code: AuthorizationErrorCode.CSRF_REJECTED,
          message: 'CSRF protection check failed',
        });
      }
    }

    const rbacResult = await this.rbacSnapshotService.checkPermission(
      user.id,
      permissionReq!.permission,
      permissionReq!.action,
    );

    if (!rbacResult.allowed) {
      this.auditService.logForbidden('permission_denied', {
        requestId,
        actorUserId: user.id,
        operation,
        permission: permissionReq!.permission,
        action: permissionReq!.action,
        policyVersion: rbacResult.policyVersion,
      });
      throw new ForbiddenException({
        code: AuthorizationErrorCode.PERMISSION_DENIED,
        message: 'Permission denied',
      });
    }

    request.user = { userId: user.id };
    this.auditService.logAllowed({
      requestId,
      actorUserId: user.id,
      operation,
      permission: permissionReq!.permission,
      action: permissionReq!.action,
      policyVersion: rbacResult.policyVersion,
    });

    return true;
  }

  private checkCsrf(request: FastifyRequest): boolean {
    const originHeader = request.headers.origin;
    if (!originHeader || typeof originHeader !== 'string') {
      return false;
    }

    const allowedOriginsRaw = this.configService.get('FRONTEND_URL') ?? '';
    const allowedOrigins = allowedOriginsRaw
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean);

    if (!allowedOrigins.includes(originHeader)) {
      return false;
    }

    const csrfHeader = request.headers[CSRF_HEADER_NAME];
    return csrfHeader === '1';
  }

  private mapJwtErrorCategory(error: unknown): AuthzDeny401Reason {
    const message =
      error instanceof Error ? error.message.toLowerCase() : String(error);

    if (message.includes('expired')) return 'expired';
    if (message.includes('signature')) return 'signature';
    if (message.includes('token_use') || message.includes('type')) {
      return 'token_use';
    }
    if (message.includes('malformed') || message.includes('invalid')) {
      return 'malformed';
    }
    return 'claims';
  }
}

import {
  ExecutionContext,
  ForbiddenException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { DiscoveryService, MetadataScanner, Reflector } from '@nestjs/core';
import type { Repository } from 'typeorm';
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
  REQUIRE_PERMISSION_KEY,
} from '../constants/authorization.constants';
import {
  AllowReceipt,
  Public,
  RequirePermission,
} from '../decorators/authorization.decorators';
import {
  AuthorizedRequest,
  AuthorizationGuard,
} from '../guards/authorization.guard';
import type { RbacPolicyPort } from '../interfaces/rbac-policy-port.interface';
import { AuthorizationAuditService } from '../services/authorization-audit.service';
import { RbacSnapshotService } from '../services/rbac-snapshot.service';
import { RouteDeclarationValidatorService } from '../services/route-declaration-validator.service';

interface InMemoryRbacPolicy extends RbacPolicyPort {
  assignRole(userId: string, role: string): void;
}

function createInMemoryRbacPolicy(): InMemoryRbacPolicy {
  let version = 1;
  const userRoles = new Map<string, Set<string>>();
  const rolePermissions = new Map<string, Set<string>>([
    ['admin', new Set(['users@read', 'users@delete'])],
  ]);

  return {
    assignRole(userId: string, role: string) {
      const roles = userRoles.get(userId) ?? new Set<string>();
      roles.add(role);
      userRoles.set(userId, roles);
      version += 1;
    },
    getPolicyVersion: jest.fn(() => Promise.resolve(String(version))),
    loadSnapshot: jest.fn(() =>
      Promise.resolve({
        version: String(version),
        userRoles: new Map(
          Array.from(userRoles.entries()).map(([k, v]) => [k, new Set(v)]),
        ),
        rolePermissions: new Map(
          Array.from(rolePermissions.entries()).map(([k, v]) => [
            k,
            new Set(v),
          ]),
        ),
      }),
    ),
  };
}

function createMockContext(options: {
  handler: (...args: unknown[]) => unknown;
  controllerClass: new (...args: unknown[]) => unknown;
  method?: string;
  cookies?: Record<string, string>;
  headers?: Record<string, string>;
}): { context: ExecutionContext; request: AuthorizedRequest } {
  const request = {
    id: 'req-test-1',
    method: options.method ?? 'GET',
    cookies: options.cookies ?? {},
    headers: options.headers ?? {},
  } as unknown as AuthorizedRequest;

  const context = {
    switchToHttp: () => ({
      getRequest: () => request,
    }),
    getHandler: () => options.handler,
    getClass: () => options.controllerClass,
  } as unknown as ExecutionContext;

  return { context, request };
}

describe('AuthorizationModule (Guard, Snapshot & Route Validator)', () => {
  let reflector: Reflector;
  let jwtTokenService: jest.Mocked<JwtTokenService>;
  let configService: jest.Mocked<ConfigService>;
  let userRepo: jest.Mocked<Repository<UserEntity>>;
  let inMemoryRbacPolicy: InMemoryRbacPolicy;
  let rbacSnapshotService: RbacSnapshotService;
  let auditService: AuthorizationAuditService;
  let guard: AuthorizationGuard;

  class TestController {
    @Public()
    publicHandler(this: void) {}

    @RequirePermission('users', 'read')
    protectedRead(this: void) {}

    @RequirePermission('users', 'delete')
    protectedDelete(this: void) {}

    @AllowReceipt('Deletion-Receipt')
    @RequirePermission('users', 'delete')
    receiptOrPermission(this: void) {}

    @Public()
    @RequirePermission('users', 'read')
    conflictingHandler(this: void) {}

    undecoratedHandler(this: void) {}
  }

  beforeEach(() => {
    reflector = new Reflector();
    jwtTokenService = {
      verifyAccessToken: jest.fn(),
    } as unknown as jest.Mocked<JwtTokenService>;

    configService = {
      get: jest.fn((key: string) => {
        if (key === 'FRONTEND_URL') return 'https://app.example.com';
        return undefined;
      }),
    } as unknown as jest.Mocked<ConfigService>;

    userRepo = {
      findOne: jest.fn(),
    } as unknown as jest.Mocked<Repository<UserEntity>>;

    inMemoryRbacPolicy = createInMemoryRbacPolicy();
    rbacSnapshotService = new RbacSnapshotService(inMemoryRbacPolicy);
    auditService = new AuthorizationAuditService();

    jest.spyOn(auditService, 'logUnauthorized').mockImplementation(() => {});
    jest.spyOn(auditService, 'logForbidden').mockImplementation(() => {});
    jest.spyOn(auditService, 'logUnavailable').mockImplementation(() => {});
    jest.spyOn(auditService, 'logAllowed').mockImplementation(() => {});

    guard = new AuthorizationGuard(
      reflector,
      jwtTokenService,
      rbacSnapshotService,
      auditService,
      configService,
      userRepo,
    );
  });

  it('allows @Public() route even with invalid access_token cookie', async () => {
    const controller = new TestController();
    const { context } = createMockContext({
      handler: controller.publicHandler,
      controllerClass: TestController,
      cookies: { [ACCESS_TOKEN_COOKIE_NAME]: 'garbage-token' },
    });

    await expect(guard.canActivate(context)).resolves.toBe(true);
    /* eslint-disable @typescript-eslint/unbound-method */
    expect(jwtTokenService.verifyAccessToken).not.toHaveBeenCalled();
    expect(userRepo.findOne).not.toHaveBeenCalled();
  });

  it('returns 503 authorization_unavailable for conflicting or missing declaration', async () => {
    const controller = new TestController();

    const conflictCtx = createMockContext({
      handler: controller.conflictingHandler,
      controllerClass: TestController,
    }).context;

    await expect(guard.canActivate(conflictCtx)).rejects.toThrow(
      ServiceUnavailableException,
    );

    const missingCtx = createMockContext({
      handler: controller.undecoratedHandler,
      controllerClass: TestController,
    }).context;

    await expect(guard.canActivate(missingCtx)).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('allows @AllowReceipt() when receipt header is present without calling JWT/RBAC', async () => {
    const controller = new TestController();
    const { context, request } = createMockContext({
      handler: controller.receiptOrPermission,
      controllerClass: TestController,
      headers: { 'deletion-receipt': 'rcpt-123' },
    });

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(request.authzReceiptHeader).toBe('deletion-receipt');
    expect(jwtTokenService.verifyAccessToken).not.toHaveBeenCalled();
  });

  it('returns 401 invalid_session when access_token cookie is missing (even if Authorization header is set)', async () => {
    const controller = new TestController();
    const { context } = createMockContext({
      handler: controller.protectedRead,
      controllerClass: TestController,
      headers: { authorization: 'Bearer should-be-ignored' },
    });

    await expect(guard.canActivate(context)).rejects.toMatchObject({
      response: { code: AuthorizationErrorCode.INVALID_SESSION },
    });
    expect(jwtTokenService.verifyAccessToken).not.toHaveBeenCalled();
  });

  it('returns 401 invalid_session when user is not active or missing', async () => {
    const controller = new TestController();
    jwtTokenService.verifyAccessToken.mockReturnValue({
      sub: 'user-1',
      token_use: 'access',
    } as never);
    userRepo.findOne.mockResolvedValue({
      id: 'user-1',
      status: UserStatus.PENDING,
    } as UserEntity);

    const { context } = createMockContext({
      handler: controller.protectedRead,
      controllerClass: TestController,
      cookies: { [ACCESS_TOKEN_COOKIE_NAME]: 'valid-jwt' },
    });

    await expect(guard.canActivate(context)).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('returns 503 authorization_unavailable when users DB fails (not 401)', async () => {
    const controller = new TestController();
    jwtTokenService.verifyAccessToken.mockReturnValue({
      sub: 'user-1',
      token_use: 'access',
    } as never);
    userRepo.findOne.mockRejectedValue(new Error('DB connection lost'));

    const { context } = createMockContext({
      handler: controller.protectedRead,
      controllerClass: TestController,
      cookies: { [ACCESS_TOKEN_COOKIE_NAME]: 'valid-jwt' },
    });

    await expect(guard.canActivate(context)).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('rejects state-changing cross-origin request without X-CSRF-Protection: 1 with 403 csrf_rejected', async () => {
    const controller = new TestController();
    jwtTokenService.verifyAccessToken.mockReturnValue({
      sub: 'user-1',
      token_use: 'access',
    } as never);
    userRepo.findOne.mockResolvedValue({
      id: 'user-1',
      status: UserStatus.ACTIVE,
    } as UserEntity);

    const { context } = createMockContext({
      handler: controller.protectedDelete,
      controllerClass: TestController,
      method: 'DELETE',
      cookies: { [ACCESS_TOKEN_COOKIE_NAME]: 'valid-jwt' },
      headers: { origin: 'https://app.example.com' },
    });

    await expect(guard.canActivate(context)).rejects.toMatchObject({
      response: { code: AuthorizationErrorCode.CSRF_REJECTED },
    });
  });

  it('allows request after role is assigned dynamically without new JWT', async () => {
    const controller = new TestController();
    jwtTokenService.verifyAccessToken.mockReturnValue({
      sub: 'user-1',
      token_use: 'access',
    } as never);
    userRepo.findOne.mockResolvedValue({
      id: 'user-1',
      status: UserStatus.ACTIVE,
    } as UserEntity);

    const { context, request } = createMockContext({
      handler: controller.protectedDelete,
      controllerClass: TestController,
      method: 'DELETE',
      cookies: { [ACCESS_TOKEN_COOKIE_NAME]: 'valid-jwt' },
      headers: {
        origin: 'https://app.example.com',
        [CSRF_HEADER_NAME]: '1',
      },
    });

    await expect(guard.canActivate(context)).rejects.toThrow(
      ForbiddenException,
    );

    inMemoryRbacPolicy.assignRole('user-1', 'admin');

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(request.user).toEqual({ userId: 'user-1' });
  });

  it('returns 503 when RBAC policy version/snapshot is unavailable (does not use stale snapshot)', async () => {
    const failingPort: RbacPolicyPort = {
      getPolicyVersion: jest
        .fn()
        .mockResolvedValueOnce('1')
        .mockRejectedValueOnce(new Error('RBAC offline')),
      loadSnapshot: jest.fn().mockResolvedValue({
        version: '1',
        userRoles: new Map([['user-1', new Set(['admin'])]]),
        rolePermissions: new Map([['admin', new Set(['users@read'])]]),
      }),
    };

    const snapshotService = new RbacSnapshotService(failingPort);
    const first = await snapshotService.checkPermission(
      'user-1',
      'users',
      'read',
    );
    expect(first.allowed).toBe(true);

    await expect(
      snapshotService.checkPermission('user-1', 'users', 'read'),
    ).rejects.toThrow(ServiceUnavailableException);
  });

  it('RouteDeclarationValidatorService fails on undecorated HTTP handler', () => {
    class BadController {
      missingMeta() {}
    }

    Reflect.defineMetadata(
      PATH_METADATA,
      'bad',
      BadController.prototype.missingMeta,
    );
    Reflect.defineMetadata(
      METHOD_METADATA,
      0,
      BadController.prototype.missingMeta,
    );

    const instance = new BadController();
    const discoveryService = {
      getControllers: () => [{ instance, metatype: BadController }],
    } as unknown as DiscoveryService;
    const scanner = new MetadataScanner();
    const validator = new RouteDeclarationValidatorService(
      discoveryService,
      scanner,
      reflector,
    );

    jest.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => validator.onApplicationBootstrap()).toThrow(
      'Authorization route validation failed',
    );

    expect(IS_PUBLIC_KEY).toBeDefined();
    expect(REQUIRE_PERMISSION_KEY).toBeDefined();
    expect(ALLOW_RECEIPT_KEY).toBeDefined();
  });
});

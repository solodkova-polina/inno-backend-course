import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Readable } from 'node:stream';
import { Repository } from 'typeorm';
import { ConfigService } from '@config/config.service';
import { UserEntity } from '../../auth/entities/user.entity';
import { UserStatus } from '../../auth/constants/auth.constants';
import { RbacPolicySnapshot } from '../../authorization/interfaces/rbac-policy-port.interface';
import { PhotoStoragePort } from '../interfaces/photo-storage-port.interface';
import { UsersAuditService } from '../services/users-audit.service';
import { UsersRateLimitService } from '../services/users-rate-limit.service';
import { UsersService } from '../services/users.service';
import { assertValidUserId } from '../utils/user-validation.util';
import { RbacSnapshotService } from '@/modules/authorization/services/rbac-snapshot.service';

describe('assertValidUserId', () => {
  it('accepts valid ASCII ids (letters, digits, _, -)', () => {
    expect(assertValidUserId('user_123-ABC')).toBe('user_123-ABC');
  });

  it('rejects empty, too long, or invalid characters', () => {
    expect(() => assertValidUserId('')).toThrow(BadRequestException);
    expect(() => assertValidUserId('a'.repeat(129))).toThrow(
      BadRequestException,
    );
    expect(() => assertValidUserId('../admin')).toThrow(BadRequestException);
    expect(() => assertValidUserId('user name')).toThrow(BadRequestException);
  });
});

describe('UsersRateLimitService', () => {
  it('allows 120 self requests per minute and rejects 121st with 429', () => {
    const limiter = new UsersRateLimitService();
    for (let i = 0; i < 120; i++) {
      expect(() => limiter.consume('u1', 'self')).not.toThrow();
    }

    try {
      limiter.consume('u1', 'self');
      fail('Expected HttpException with 429');
    } catch (error) {
      expect(error).toBeInstanceOf(HttpException);
      expect((error as HttpException).getStatus()).toBe(
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
  });

  it('allows 60 foreign requests per minute and rejects 61st with 429', () => {
    const limiter = new UsersRateLimitService();
    for (let i = 0; i < 60; i++) {
      expect(() => limiter.consume('u1', 'foreign')).not.toThrow();
    }
    expect(() => limiter.consume('u1', 'foreign')).toThrow(HttpException);
  });
});

describe('UsersService', () => {
  const baseDate = new Date('2026-01-01T00:00:00.000Z');

  const makeUser = (overrides: Partial<UserEntity> = {}): UserEntity =>
    ({
      id: 'user-1',
      email: 'alice@example.com',
      displayName: 'Alice',
      photoKey: 'photos/alice.webp',
      status: UserStatus.ACTIVE,
      createdAt: baseDate,
      updatedAt: baseDate,
      ...overrides,
    }) as UserEntity;

  const makeSnapshot = (
    userRoles: Record<string, string[]>,
    rolePermissions: Record<string, string[]>,
  ): RbacPolicySnapshot => ({
    version: '1',
    userRoles: new Map(
      Object.entries(userRoles).map(([u, roles]) => [u, new Set(roles)]),
    ),
    rolePermissions: new Map(
      Object.entries(rolePermissions).map(([r, perms]) => [r, new Set(perms)]),
    ),
  });

  const setup = (snapshot: RbacPolicySnapshot) => {
    const findOneMock = jest.fn();
    const userRepo = {
      findOne: findOneMock,
    } as unknown as Repository<UserEntity>;

    const getFreshSnapshotMock = jest.fn(() => Promise.resolve(snapshot));
    const rbacSnapshotService = {
      getFreshSnapshot: getFreshSnapshotMock,
    } as unknown as RbacSnapshotService;

    const readMock = jest.fn();
    const deleteMock = jest.fn();
    const photoStorage: PhotoStoragePort = {
      read: readMock,
      delete: deleteMock,
    };

    const auditLogMock = jest.fn();
    const auditService = { log: auditLogMock } as unknown as UsersAuditService;

    const rateLimitService = new UsersRateLimitService();
    const configService = {
      get: jest.fn((key: string) =>
        key === 'PUBLIC_API_BASE_URL' ? 'https://api.example.com/' : undefined,
      ),
    } as unknown as ConfigService;

    const service = new UsersService(
      userRepo,
      rbacSnapshotService,
      photoStorage,
      rateLimitService,
      auditService,
      configService,
    );

    return {
      service,
      findOneMock,
      getFreshSnapshotMock,
      readMock,
      auditLogMock,
    };
  };

  it('returns 403 WITHOUT querying DB when users@read is missing', async () => {
    const { service, findOneMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: [] }),
    );

    await expect(
      service.getUserProfile('user-1', { actorUserId: 'user-1' }),
    ).rejects.toThrow(ForbiddenException);
    expect(findOneMock).not.toHaveBeenCalled();
  });

  it('returns 403 WITHOUT querying DB when reading foreign profile without users@read_any', async () => {
    const { service, findOneMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: ['users@read'] }),
    );

    await expect(
      service.getUserProfile('non-existent', { actorUserId: 'user-1' }),
    ).rejects.toThrow(ForbiddenException);
    expect(findOneMock).not.toHaveBeenCalled();
  });

  it('returns exactly 7 canonical fields for self profile', async () => {
    const { service, findOneMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: ['users@read'] }),
    );
    findOneMock.mockResolvedValue(makeUser());

    const profile = await service.getUserProfile('user-1', {
      actorUserId: 'user-1',
    });

    expect(Object.keys(profile).sort()).toEqual([
      'createdAt',
      'displayName',
      'email',
      'id',
      'photoUrl',
      'status',
      'updatedAt',
    ]);
    expect(profile.photoUrl).toBe('https://api.example.com/users/user-1/photo');
  });

  it('allows reading foreign profile with users@read + users@read_any and audits it', async () => {
    const { service, findOneMock, auditLogMock } = setup(
      makeSnapshot(
        { admin: ['admin'] },
        { admin: ['users@read', 'users@read_any'] },
      ),
    );
    findOneMock.mockResolvedValue(makeUser({ id: 'user-2' }));

    const profile = await service.getUserProfile('user-2', {
      actorUserId: 'admin',
      requestId: 'req-1',
    });

    expect(profile.id).toBe('user-2');
    expect(auditLogMock).toHaveBeenCalledWith(
      expect.objectContaining({
        event: 'user_read_success',
        scope: 'foreign',
        targetUserId: 'user-2',
      }),
    );
  });

  it.each([
    [UserStatus.PENDING, true],
    [UserStatus.ACTIVE, true],
    [UserStatus.BLOCKED, true],
    [UserStatus.DELETING, false],
    [UserStatus.DELETED, false],
  ])('handles status %s photoUrl visibility', async (status, hasPhotoUrl) => {
    const { service, findOneMock } = setup(
      makeSnapshot(
        { admin: ['admin'] },
        { admin: ['users@read', 'users@read_any'] },
      ),
    );
    findOneMock.mockResolvedValue(makeUser({ id: 'user-2', status }));

    const profile = await service.getUserProfile('user-2', {
      actorUserId: 'admin',
    });

    if (hasPhotoUrl) {
      expect(profile.photoUrl).toBe(
        'https://api.example.com/users/user-2/photo',
      );
    } else {
      expect(profile.photoUrl).toBeNull();
    }
  });

  it('returns 404 after authorized lookup when target does not exist', async () => {
    const { service, findOneMock } = setup(
      makeSnapshot(
        { admin: ['admin'] },
        { admin: ['users@read', 'users@read_any'] },
      ),
    );
    findOneMock.mockResolvedValue(null);

    await expect(
      service.getUserProfile('missing-user', { actorUserId: 'admin' }),
    ).rejects.toThrow(NotFoundException);
    expect(findOneMock).toHaveBeenCalledTimes(1);
  });

  it('returns photo stream when object is found', async () => {
    const { service, findOneMock, readMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: ['users@read'] }),
    );
    const stream = Readable.from(['webp-bytes']);
    findOneMock.mockResolvedValue(makeUser());
    readMock.mockResolvedValue({ status: 'found', stream });

    const result = await service.getUserPhoto('user-1', {
      actorUserId: 'user-1',
    });
    expect(result).toBe(stream);
  });

  it('returns 404 without calling storage when photoKey is null or status is deleting/deleted', async () => {
    const { service, findOneMock, readMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: ['users@read'] }),
    );
    findOneMock.mockResolvedValue(
      makeUser({ photoKey: 'photos/x.webp', status: UserStatus.DELETING }),
    );

    await expect(
      service.getUserPhoto('user-1', { actorUserId: 'user-1' }),
    ).rejects.toThrow(NotFoundException);
    expect(readMock).not.toHaveBeenCalled();
  });

  it('returns 503 when photoKey exists in DB but object is missing in storage', async () => {
    const { service, findOneMock, readMock, auditLogMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: ['users@read'] }),
    );
    findOneMock.mockResolvedValue(makeUser());
    readMock.mockResolvedValue({ status: 'not_found' });

    await expect(
      service.getUserPhoto('user-1', { actorUserId: 'user-1' }),
    ).rejects.toThrow(ServiceUnavailableException);
    expect(auditLogMock).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'user_photo_inconsistency' }),
    );
  });

  it('returns 503 when photo storage is unavailable', async () => {
    const { service, findOneMock, readMock } = setup(
      makeSnapshot({ 'user-1': ['user'] }, { user: ['users@read'] }),
    );
    findOneMock.mockResolvedValue(makeUser());
    readMock.mockResolvedValue({ status: 'unavailable', reason: 'EIO' });

    await expect(
      service.getUserPhoto('user-1', { actorUserId: 'user-1' }),
    ).rejects.toThrow(ServiceUnavailableException);
  });
});

import {
  BadRequestException,
  ConflictException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { DataSource, EntityManager } from 'typeorm';
import {
  normalizeRbacDescription,
  normalizeRbacName,
  normalizeUniqueActions,
} from '../utils/rbac-validation.util';
import { AuthorizationAuditService } from '../services/authorization-audit.service';
import { RbacAdminService } from '../services/rbac-admin.service';
import { RbacSnapshotService } from '../services/rbac-snapshot.service';
import { TypeOrmRbacPolicyService } from '../services/typeorm-rbac-policy.service';
import {
  RbacPolicyPort,
  RbacPolicySnapshot,
} from '../interfaces/rbac-policy-port.interface';
import { RoleEntity, UserRoleEntity } from '../entities/rbac.entities';

describe('RBAC Validation & Normalization', () => {
  it('normalizes valid names to lowercase and trims whitespace', () => {
    expect(normalizeRbacName('  Admin_Role-1.0  ')).toBe('admin_role-1.0');
  });

  it('rejects invalid names and empty strings', () => {
    expect(() => normalizeRbacName('')).toThrow(BadRequestException);
    expect(() => normalizeRbacName('1admin')).toThrow(BadRequestException);
    expect(() => normalizeRbacName('bad name!')).toThrow(BadRequestException);
  });

  it('normalizes empty description to null and rejects >500 chars', () => {
    expect(normalizeRbacDescription('   ')).toBeNull();
    expect(normalizeRbacDescription('  Hello  ')).toBe('Hello');
    expect(() => normalizeRbacDescription('a'.repeat(501))).toThrow(
      BadRequestException,
    );
  });

  it('rejects duplicate or empty actions when required', () => {
    expect(() => normalizeUniqueActions([], { required: true })).toThrow(
      BadRequestException,
    );
    expect(() =>
      normalizeUniqueActions(['read', ' READ '], { required: true }),
    ).toThrow(BadRequestException);
    expect(
      normalizeUniqueActions([' Read ', 'update'], { required: true }),
    ).toEqual(['read', 'update']);
  });
});

describe('RbacSnapshotService consistency & 503 handling', () => {
  const makeSnapshot = (version: string): RbacPolicySnapshot => ({
    version,
    userRoles: new Map([['u1', new Set(['user'])]]),
    rolePermissions: new Map([['user', new Set(['users@read'])]]),
  });

  it('reloads snapshot when policy version changes', async () => {
    let version = '1';
    const getPolicyVersionMock = jest.fn(async () => version);
    const loadSnapshotMock = jest.fn(async () => makeSnapshot(version));

    const port: RbacPolicyPort = {
      getPolicyVersion: getPolicyVersionMock,
      loadSnapshot: loadSnapshotMock,
    };

    const service = new RbacSnapshotService(port);
    expect(service.isReady()).toBe(false);

    const first = await service.getFreshSnapshot();
    expect(first.version).toBe('1');
    expect(service.isReady()).toBe(true);
    expect(loadSnapshotMock).toHaveBeenCalledTimes(1);

    await service.getFreshSnapshot();
    expect(loadSnapshotMock).toHaveBeenCalledTimes(1);

    version = '2';
    const second = await service.getFreshSnapshot();
    expect(second.version).toBe('2');
    expect(loadSnapshotMock).toHaveBeenCalledTimes(2);
  });

  it('throws 503 and does NOT return stale snapshot if version check fails', async () => {
    const port: jest.Mocked<RbacPolicyPort> = {
      getPolicyVersion: jest
        .fn()
        .mockResolvedValueOnce('1')
        .mockRejectedValueOnce(new Error('DB down')),
      loadSnapshot: jest.fn(async () => makeSnapshot('1')),
    };

    const service = new RbacSnapshotService(port);
    await service.getFreshSnapshot();

    await expect(service.getFreshSnapshot()).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('throws 503 if reloading new snapshot fails', async () => {
    const port: jest.Mocked<RbacPolicyPort> = {
      getPolicyVersion: jest
        .fn()
        .mockResolvedValueOnce('1')
        .mockResolvedValueOnce('2'),
      loadSnapshot: jest
        .fn()
        .mockResolvedValueOnce(makeSnapshot('1'))
        .mockRejectedValueOnce(new Error('Snapshot load failed')),
    };

    const service = new RbacSnapshotService(port);
    await service.getFreshSnapshot();

    await expect(service.getFreshSnapshot()).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('merges permissions from multiple roles assigned to the same user', async () => {
    const snapshot: RbacPolicySnapshot = {
      version: '3',
      userRoles: new Map([['u-multi', new Set(['viewer', 'editor'])]]),
      rolePermissions: new Map([
        ['viewer', new Set(['users@read'])],
        ['editor', new Set(['users@update'])],
      ]),
    };

    const port: RbacPolicyPort = {
      getPolicyVersion: jest.fn().mockResolvedValue('3'),
      loadSnapshot: jest.fn().mockResolvedValue(snapshot),
    };

    const service = new RbacSnapshotService(port);
    await expect(
      service.checkPermission('u-multi', 'users', 'read'),
    ).resolves.toEqual({ allowed: true, policyVersion: '3' });
    await expect(
      service.checkPermission('u-multi', 'users', 'update'),
    ).resolves.toEqual({ allowed: true, policyVersion: '3' });
    await expect(
      service.checkPermission('u-multi', 'users', 'delete'),
    ).resolves.toEqual({ allowed: false, policyVersion: '3' });
  });
});

describe('TypeOrmRbacPolicyService invariants & snapshot format', () => {
  it('throws ConflictException when no user retains rbac@manage', async () => {
    const service = Object.create(
      TypeOrmRbacPolicyService.prototype,
    ) as TypeOrmRbacPolicyService;

    const fakeManager = {
      query: jest.fn().mockResolvedValue([{ count: '0' }]),
    } as unknown as EntityManager;

    await expect(
      service.assertAtLeastOneRbacAdminInTransaction(fakeManager),
    ).rejects.toThrow(ConflictException);
  });

  it('passes when at least one user retains rbac@manage', async () => {
    const service = Object.create(
      TypeOrmRbacPolicyService.prototype,
    ) as TypeOrmRbacPolicyService;

    const fakeManager = {
      query: jest.fn().mockResolvedValue([{ count: '1' }]),
    } as unknown as EntityManager;

    await expect(
      service.assertAtLeastOneRbacAdminInTransaction(fakeManager),
    ).resolves.toBeUndefined();
  });

  it('loads permission@action for allActions=true vs explicit grant actions', async () => {
    const metaRepo = {
      findOne: jest.fn().mockResolvedValue({ id: 1, version: '5' }),
    };
    const userRoleRepo = {
      find: jest.fn().mockResolvedValue([
        { userId: 'u1', role: { name: 'admin' } },
        { userId: 'u2', role: { name: 'user' } },
      ]),
    };
    const rolePermissionRepo = {
      find: jest.fn().mockResolvedValue([
        {
          role: { name: 'admin' },
          allActions: true,
          permission: {
            name: 'users',
            actions: [{ action: 'read' }, { action: 'delete' }],
          },
          actions: [],
        },
        {
          role: { name: 'user' },
          allActions: false,
          permission: {
            name: 'users',
            actions: [{ action: 'read' }, { action: 'delete' }],
          },
          actions: [{ action: 'read' }],
        },
      ]),
    };

    const service = new TypeOrmRbacPolicyService(
      {} as DataSource,
      metaRepo as never,
      userRoleRepo as never,
      rolePermissionRepo as never,
      {} as never,
      {} as never,
    );

    const snapshot = await service.loadSnapshot();
    expect(snapshot.version).toBe('5');
    expect(snapshot.rolePermissions.get('admin')).toEqual(
      new Set(['users@read', 'users@delete']),
    );
    expect(snapshot.rolePermissions.get('user')).toEqual(
      new Set(['users@read']),
    );
  });

  it('assigns default user role on activation once and bumps policy version', async () => {
    const service = Object.create(
      TypeOrmRbacPolicyService.prototype,
    ) as TypeOrmRbacPolicyService;

    const bumpSpy = jest
      .spyOn(service, 'bumpVersionInTransaction')
      .mockResolvedValue('2');

    const save = jest.fn().mockResolvedValue({});
    const create = jest.fn((_entity: unknown, data: unknown) => data);
    const findOne = jest
      .fn()
      .mockResolvedValueOnce({ id: 'role-user', name: 'user' })
      .mockResolvedValueOnce(null);

    const fakeManager = {
      findOne,
      create,
      save,
    } as unknown as EntityManager;

    const assigned = await service.assignDefaultUserRoleInTransaction(
      fakeManager,
      'user-123',
    );
    expect(assigned).toBe(true);
    expect(save).toHaveBeenCalledWith({
      userId: 'user-123',
      roleId: 'role-user',
    });
    expect(bumpSpy).toHaveBeenCalledTimes(1);
    expect(RoleEntity).toBeDefined();
    expect(UserRoleEntity).toBeDefined();
  });
});

describe('RbacAdminService audit & rollback behavior', () => {
  it('logs REJECTED admin action and does not bump version when transaction fails', async () => {
    const bumpSpy = jest.fn();
    const auditService = new AuthorizationAuditService();
    const auditSpy = jest
      .spyOn(auditService, 'logAdminAction')
      .mockImplementation(() => {});

    const dataSource = {
      transaction: jest.fn(
        async (cb: (m: EntityManager) => Promise<unknown>) => {
          const fakeManager = {
            findOne: jest.fn().mockResolvedValue(null),
          } as unknown as EntityManager;
          return cb(fakeManager);
        },
      ),
    } as unknown as DataSource;

    const policyService = {
      bumpVersionInTransaction: bumpSpy,
      assertAtLeastOneRbacAdminInTransaction: jest.fn(),
    } as unknown as TypeOrmRbacPolicyService;

    const adminService = new RbacAdminService(
      dataSource,
      policyService,
      auditService,
    );

    const roleId = '11111111-1111-4111-8111-111111111111';
    await expect(adminService.deleteRole('admin-1', roleId)).rejects.toThrow();

    expect(bumpSpy).not.toHaveBeenCalled();
    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        actorUserId: 'admin-1',
        action: 'DELETE',
        entityType: 'role',
        entityId: roleId,
        result: 'REJECTED',
        status: 404,
      }),
    );
  });
});

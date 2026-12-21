import {
  BadRequestException,
  ConflictException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { EntityManager } from 'typeorm';
import {
  normalizeRbacDescription,
  normalizeRbacName,
  normalizeUniqueActions,
} from '../utils/rbac-validation.util';
import { RbacSnapshotService } from '../services/rbac-snapshot.service';
import { TypeOrmRbacPolicyService } from '../services/typeorm-rbac-policy.service';
import {
  RbacPolicyPort,
  RbacPolicySnapshot,
} from '../interfaces/rbac-policy-port.interface';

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
});

describe('TypeOrmRbacPolicyService invariants', () => {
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
});

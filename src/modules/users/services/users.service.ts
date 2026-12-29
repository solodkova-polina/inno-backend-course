import {
  ForbiddenException,
  Inject,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Readable } from 'node:stream';
import { ConfigService } from '@config/config.service';
import { UserEntity } from '../../auth/entities/user.entity';
import { SafeUserProfile } from '../interfaces/user-profile.interface';
import { assertValidUserId } from '../utils/user-validation.util';
import {
  UserReadOperation,
  UserReadScope,
  UsersAuditService,
} from './users-audit.service';
import { UsersRateLimitService } from './users-rate-limit.service';
import { RbacSnapshotService } from '@/modules/authorization/services/rbac-snapshot.service';
import {
  PHOTO_STORAGE_PORT_TOKEN,
  type PhotoReadResult,
  type PhotoStoragePort,
} from '../interfaces/photo-storage-port.interface';
import { UserStatus } from '../../auth/constants/auth.constants';
import type { RbacPolicySnapshot } from '../../authorization/interfaces/rbac-policy-port.interface';
import { DataSource, Repository } from 'typeorm';
import { TypeOrmRbacPolicyService } from '@/modules/authorization/services/typeorm-rbac-policy.service';
import { UserRoleEntity } from '@/modules/authorization/entities/rbac.entities';

export interface RequestMeta {
  actorUserId: string;
  requestId?: string | null;
  path?: string;
}

@Injectable()
export class UsersService {
  private readonly publicApiBaseUrl: string;

  constructor(
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    private readonly rbacSnapshotService: RbacSnapshotService,
    @Inject(PHOTO_STORAGE_PORT_TOKEN)
    private readonly photoStorage: PhotoStoragePort,
    private readonly rateLimitService: UsersRateLimitService,
    private readonly auditService: UsersAuditService,
    private readonly configService: ConfigService,
    private readonly dataSource: DataSource,
    private readonly rbacPolicyService: TypeOrmRbacPolicyService,
  ) {
    const rawUrl =
      (this.configService as unknown as { get?: (k: string) => unknown }).get?.(
        'PUBLIC_API_BASE_URL',
      ) ?? process.env.PUBLIC_API_BASE_URL;

    this.publicApiBaseUrl = this.validateHttpsBaseUrl(rawUrl);
  }

  private validateHttpsBaseUrl(rawUrl: unknown): string {
    if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
      throw new Error('PUBLIC_API_BASE_URL must be configured as an HTTPS URL');
    }

    const trimmed = rawUrl.trim().replace(/\/+$/, '');
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('PUBLIC_API_BASE_URL must be a valid HTTPS URL');
    }

    if (parsed.protocol !== 'https:') {
      throw new Error('PUBLIC_API_BASE_URL must use the https:// protocol');
    }

    return trimmed;
  }

  async getUserProfile(
    rawUserId: string,
    meta: RequestMeta,
  ): Promise<SafeUserProfile> {
    const startedAt = Date.now();
    const operation: UserReadOperation = 'get_profile';

    const userId = assertValidUserId(rawUserId);

    const scope = await this.authorizeUserRead(
      userId,
      meta,
      operation,
      startedAt,
    );

    this.consumeRateLimitOrAudit(meta, operation, scope, userId, startedAt);

    let user: Pick<
      UserEntity,
      | 'id'
      | 'email'
      | 'displayName'
      | 'photoKey'
      | 'status'
      | 'createdAt'
      | 'updatedAt'
    > | null;

    try {
      user = await this.userRepository.findOne({
        where: { id: userId },
        select: {
          id: true,
          email: true,
          displayName: true,
          photoKey: true,
          status: true,
          createdAt: true,
          updatedAt: true,
        },
      });
    } catch {
      this.auditService.log({
        event: 'user_read_unavailable',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'DB_UNAVAILABLE',
        durationMs: Date.now() - startedAt,
      });
      throw new ServiceUnavailableException({
        code: 'USERS_DB_UNAVAILABLE',
        message: 'User storage is temporarily unavailable',
      });
    }

    if (!user) {
      this.auditService.log({
        event: 'user_read_not_found',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'NOT_FOUND',
        durationMs: Date.now() - startedAt,
      });
      throw new NotFoundException({
        code: 'USER_NOT_FOUND',
        message: 'User not found',
      });
    }

    if (scope === 'foreign') {
      this.auditService.log({
        event: 'user_read_success',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'OK',
        durationMs: Date.now() - startedAt,
      });
    }

    return this.toSafeProfile(user);
  }

  async getUserPhoto(rawUserId: string, meta: RequestMeta): Promise<Readable> {
    const startedAt = Date.now();
    const operation: UserReadOperation = 'get_photo';

    const userId = assertValidUserId(rawUserId);
    const scope = await this.authorizeUserRead(
      userId,
      meta,
      operation,
      startedAt,
    );
    this.consumeRateLimitOrAudit(meta, operation, scope, userId, startedAt);

    let user: Pick<UserEntity, 'id' | 'status' | 'photoKey'> | null;
    try {
      user = await this.userRepository.findOne({
        where: { id: userId },
        select: {
          id: true,
          status: true,
          photoKey: true,
        },
      });
    } catch {
      this.auditService.log({
        event: 'user_read_unavailable',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'DB_UNAVAILABLE',
        durationMs: Date.now() - startedAt,
      });
      throw new ServiceUnavailableException({
        code: 'USERS_DB_UNAVAILABLE',
        message: 'User storage is temporarily unavailable',
      });
    }

    if (
      !user ||
      !user.photoKey ||
      user.status === UserStatus.DELETING ||
      user.status === UserStatus.DELETED
    ) {
      this.auditService.log({
        event: 'user_read_not_found',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'NOT_FOUND',
        durationMs: Date.now() - startedAt,
      });
      throw new NotFoundException({
        code: 'USER_PHOTO_NOT_FOUND',
        message: 'User photo not found',
      });
    }

    let readResult: PhotoReadResult;
    try {
      readResult = await this.photoStorage.read(user.photoKey);
    } catch {
      this.auditService.log({
        event: 'user_read_unavailable',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'PHOTO_STORAGE_UNAVAILABLE',
        durationMs: Date.now() - startedAt,
      });
      throw new ServiceUnavailableException({
        code: 'PHOTO_STORAGE_UNAVAILABLE',
        message: 'Photo storage is temporarily unavailable',
      });
    }

    if (readResult.status === 'not_found') {
      this.auditService.log({
        event: 'user_photo_inconsistency',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'PHOTO_OBJECT_MISSING',
        durationMs: Date.now() - startedAt,
      });
      throw new ServiceUnavailableException({
        code: 'PHOTO_STORAGE_INCONSISTENT',
        message: 'Photo object is temporarily unavailable',
      });
    }

    if (readResult.status === 'unavailable') {
      this.auditService.log({
        event: 'user_read_unavailable',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'PHOTO_STORAGE_UNAVAILABLE',
        durationMs: Date.now() - startedAt,
      });
      throw new ServiceUnavailableException({
        code: 'PHOTO_STORAGE_UNAVAILABLE',
        message: 'Photo storage is temporarily unavailable',
      });
    }

    if (scope === 'foreign') {
      this.auditService.log({
        event: 'user_read_success',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId: userId,
        result: 'OK',
        durationMs: Date.now() - startedAt,
      });
    }

    return readResult.stream;
  }

  private async authorizeUserRead(
    targetUserId: string,
    meta: RequestMeta,
    operation: UserReadOperation,
    startedAt: number,
  ): Promise<UserReadScope> {
    const scope: UserReadScope =
      targetUserId === meta.actorUserId ? 'self' : 'foreign';

    let snapshot: RbacPolicySnapshot;
    try {
      snapshot = await this.rbacSnapshotService.getFreshSnapshot();
    } catch {
      this.auditService.log({
        event: 'user_read_unavailable',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        result: 'RBAC_UNAVAILABLE',
        durationMs: Date.now() - startedAt,
        path: meta.path,
      });
      throw new ServiceUnavailableException({
        code: 'RBAC_POLICY_UNAVAILABLE',
        message: 'Authorization policy is temporarily unavailable',
      });
    }

    const hasPermission = (perm: string): boolean => {
      const roles = snapshot.userRoles.get(meta.actorUserId);
      if (!roles) return false;
      for (const role of roles) {
        if (snapshot.rolePermissions.get(role)?.has(perm)) {
          return true;
        }
      }
      return false;
    };

    if (!hasPermission('users@read')) {
      this.auditService.log({
        event: 'user_read_denied',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        result: 'FORBIDDEN',
        category: 'users@read',
        path: meta.path,
        durationMs: Date.now() - startedAt,
      });
      throw new ForbiddenException({
        code: 'FORBIDDEN',
        message: 'Missing required permission: users@read',
      });
    }

    if (scope === 'foreign' && !hasPermission('users@read_any')) {
      this.auditService.log({
        event: 'user_read_denied',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        result: 'FORBIDDEN',
        category: 'users@read_any',
        path: meta.path,
        durationMs: Date.now() - startedAt,
      });
      throw new ForbiddenException({
        code: 'FORBIDDEN',
        message: 'Missing required permission: users@read_any',
      });
    }

    return scope;
  }

  private consumeRateLimitOrAudit(
    meta: RequestMeta,
    operation: UserReadOperation,
    scope: UserReadScope,
    targetUserId: string,
    startedAt: number,
  ): void {
    try {
      this.rateLimitService.consume(meta.actorUserId, scope);
    } catch (error) {
      this.auditService.log({
        event: 'user_read_rate_limited',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        targetUserId,
        result: 'RATE_LIMITED',
        durationMs: Date.now() - startedAt,
      });
      throw error;
    }
  }

  private toSafeProfile(
    user: Pick<
      UserEntity,
      | 'id'
      | 'email'
      | 'displayName'
      | 'photoKey'
      | 'status'
      | 'createdAt'
      | 'updatedAt'
    >,
  ): SafeUserProfile {
    const isPhotoHidden =
      !user.photoKey ||
      user.status === UserStatus.DELETING ||
      user.status === UserStatus.DELETED;

    const photoUrl = isPhotoHidden
      ? null
      : `${this.publicApiBaseUrl}/users/${encodeURIComponent(user.id)}/photo`;

    return {
      id: user.id,
      email: user.email,
      displayName: user.displayName ?? null,
      photoUrl,
      status: user.status,
      createdAt: user.createdAt.toISOString(),
      updatedAt: user.updatedAt.toISOString(),
    };
  }

  async deleteUser(
    rawUserId: string,
    meta: RequestMeta,
  ): Promise<{ id: string; status: UserStatus.DELETED }> {
    const startedAt = Date.now();
    const operation: UserReadOperation = 'get_profile';

    const userId = assertValidUserId(rawUserId);
    const scope: UserReadScope =
      userId === meta.actorUserId ? 'self' : 'foreign';

    let snapshot: RbacPolicySnapshot;
    try {
      snapshot = await this.rbacSnapshotService.getFreshSnapshot();
    } catch {
      this.auditService.log({
        event: 'user_read_unavailable',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        result: 'RBAC_UNAVAILABLE',
        durationMs: Date.now() - startedAt,
        path: meta.path,
      });
      throw new ServiceUnavailableException({
        code: 'RBAC_POLICY_UNAVAILABLE',
        message: 'Authorization policy is temporarily unavailable',
      });
    }

    const hasPermission = (perm: string): boolean => {
      const roles = snapshot.userRoles.get(meta.actorUserId);
      if (!roles) return false;
      for (const role of roles) {
        if (snapshot.rolePermissions.get(role)?.has(perm)) {
          return true;
        }
      }
      return false;
    };

    if (!hasPermission('users@delete')) {
      this.auditService.log({
        event: 'user_read_denied',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        result: 'FORBIDDEN',
        category: 'users@delete',
        path: meta.path,
        durationMs: Date.now() - startedAt,
      });
      throw new ForbiddenException({
        code: 'FORBIDDEN',
        message: 'Missing required permission: users@delete',
      });
    }

    if (scope === 'foreign' && !hasPermission('users@delete_any')) {
      this.auditService.log({
        event: 'user_read_denied',
        requestId: meta.requestId,
        actorUserId: meta.actorUserId,
        operation,
        scope,
        result: 'FORBIDDEN',
        category: 'users@delete_any',
        path: meta.path,
        durationMs: Date.now() - startedAt,
      });
      throw new ForbiddenException({
        code: 'FORBIDDEN',
        message: 'Missing required permission: users@delete_any',
      });
    }

    const deletedUser = await this.dataSource.transaction(async (manager) => {
      const user = await manager.findOne(UserEntity, {
        where: { id: userId },
        select: { id: true, status: true, photoKey: true },
      });

      if (!user) {
        this.auditService.log({
          event: 'user_read_not_found',
          requestId: meta.requestId,
          actorUserId: meta.actorUserId,
          operation,
          scope,
          targetUserId: userId,
          result: 'NOT_FOUND',
          durationMs: Date.now() - startedAt,
        });
        throw new NotFoundException({
          code: 'USER_NOT_FOUND',
          message: 'User not found',
        });
      }

      await manager.delete(UserRoleEntity, { userId });
      await this.rbacPolicyService.assertAtLeastOneRbacAdminInTransaction(
        manager,
      );

      user.status = UserStatus.DELETED;
      user.photoKey = null;
      await manager.save(user);

      await this.rbacPolicyService.bumpVersionInTransaction(manager);
      return user;
    });

    this.auditService.log({
      event: 'user_read_success',
      requestId: meta.requestId,
      actorUserId: meta.actorUserId,
      operation,
      scope,
      targetUserId: deletedUser.id,
      result: 'DELETED',
      durationMs: Date.now() - startedAt,
    });

    return { id: deletedUser.id, status: UserStatus.DELETED };
  }
}

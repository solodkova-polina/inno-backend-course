import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { ConfigService } from '@config/config.service';
import { UserEntity } from '../../auth/entities/user.entity';
import {
  GrantActionEntity,
  GrantEntity,
  PermissionActionEntity,
  PermissionEntity,
  RbacPolicyStateEntity,
  RoleEntity,
  UserRoleEntity,
} from '../entities/rbac.entities';

const USER_PERMISSION_ACTIONS = [
  'read',
  'read_any',
  'update',
  'update_any',
  'delete',
  'delete_any',
  'list',
] as const;

const DEFAULT_USER_ACTIONS = ['read', 'update', 'delete'] as const;

@Injectable()
export class RbacBootstrapService implements OnApplicationBootstrap {
  private readonly logger = new Logger(RbacBootstrapService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly configService: ConfigService,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    await this.seedIfEmpty();
  }

  async seedIfEmpty(): Promise<boolean> {
    return this.dataSource.transaction(async (manager) => {
      const [rolesCount, permissionsCount, grantsCount, userRolesCount] =
        await Promise.all([
          manager.count(RoleEntity),
          manager.count(PermissionEntity),
          manager.count(GrantEntity),
          manager.count(UserRoleEntity),
        ]);

      if (
        rolesCount > 0 ||
        permissionsCount > 0 ||
        grantsCount > 0 ||
        userRolesCount > 0
      ) {
        this.logger.log(
          'RBAC configuration is not empty; skipping initial bootstrap seeding.',
        );
        return false;
      }

      const rbacPermission = await manager.save(
        manager.create(PermissionEntity, {
          name: 'rbac',
          description: 'Manage RBAC roles, permissions, grants, and user roles',
        }),
      );
      await manager.save(
        manager.create(PermissionActionEntity, {
          permissionId: rbacPermission.id,
          action: 'manage',
        }),
      );

      const usersPermission = await manager.save(
        manager.create(PermissionEntity, {
          name: 'users',
          description: 'Manage user accounts and profiles',
        }),
      );
      await manager.save(
        USER_PERMISSION_ACTIONS.map((action) =>
          manager.create(PermissionActionEntity, {
            permissionId: usersPermission.id,
            action,
          }),
        ),
      );

      const userRole = await manager.save(
        manager.create(RoleEntity, {
          name: 'user',
          description: 'Default authenticated user role',
        }),
      );
      const adminRole = await manager.save(
        manager.create(RoleEntity, {
          name: 'admin',
          description: 'RBAC administrator role',
        }),
      );

      const userGrant = await manager.save(
        manager.create(GrantEntity, {
          roleId: userRole.id,
          permissionId: usersPermission.id,
          allActions: false,
        }),
      );
      await manager.save(
        DEFAULT_USER_ACTIONS.map((action) =>
          manager.create(GrantActionEntity, {
            grantId: userGrant.id,
            action,
          }),
        ),
      );

      await manager.save(
        manager.create(GrantEntity, {
          roleId: adminRole.id,
          permissionId: rbacPermission.id,
          allActions: true,
        }),
      );
      await manager.save(
        manager.create(GrantEntity, {
          roleId: adminRole.id,
          permissionId: usersPermission.id,
          allActions: true,
        }),
      );

      const bootstrapAdminIdRaw = this.configService.get(
        'RBAC_BOOTSTRAP_ADMIN_USER_ID',
      );
      const bootstrapAdminId =
        typeof bootstrapAdminIdRaw === 'string'
          ? bootstrapAdminIdRaw.trim()
          : '';

      if (bootstrapAdminId) {
        const adminUser = await manager.findOne(UserEntity, {
          where: { id: bootstrapAdminId },
        });
        if (adminUser) {
          await manager.save(
            manager.create(UserRoleEntity, {
              userId: adminUser.id,
              roleId: adminRole.id,
            }),
          );
          this.logger.log(
            `Assigned bootstrap 'admin' role to userId=${adminUser.id}`,
          );
        } else {
          this.logger.warn(
            `RBAC_BOOTSTRAP_ADMIN_USER_ID=${bootstrapAdminId} not found in users table`,
          );
        }
      }

      const allUsers = await manager.find(UserEntity, { select: ['id'] });
      for (const user of allUsers) {
        if (bootstrapAdminId && user.id === bootstrapAdminId) {
          continue;
        }
        await manager.save(
          manager.create(UserRoleEntity, {
            userId: user.id,
            roleId: userRole.id,
          }),
        );
      }

      await manager
        .createQueryBuilder()
        .insert()
        .into(RbacPolicyStateEntity)
        .values({ id: 1, version: '1' })
        .orIgnore()
        .execute();

      this.logger.log('Initial RBAC bootstrap seeding completed.');
      return true;
    });
  }
}

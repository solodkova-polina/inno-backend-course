import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';
import {
  RbacPolicyPort,
  RbacPolicySnapshot,
} from '../interfaces/rbac-policy-port.interface';
import {
  GrantEntity,
  PermissionEntity,
  RbacPolicyStateEntity,
  RoleEntity,
  UserRoleEntity,
} from '../entities/rbac.entities';
import { ConflictException } from '@nestjs/common';
import { EntityManager } from 'typeorm';

@Injectable()
export class TypeOrmRbacPolicyService implements RbacPolicyPort {
  constructor(
    private readonly dataSource: DataSource,
    @InjectRepository(RbacPolicyStateEntity)
    private readonly metaRepo: Repository<RbacPolicyStateEntity>,
    @InjectRepository(UserRoleEntity)
    private readonly userRoleRepo: Repository<UserRoleEntity>,
    @InjectRepository(GrantEntity)
    private readonly rolePermissionRepo: Repository<GrantEntity>,
    @InjectRepository(RoleEntity)
    private readonly roleRepo: Repository<RoleEntity>,
    @InjectRepository(PermissionEntity)
    private readonly permissionRepo: Repository<PermissionEntity>,
  ) {}

  async getPolicyVersion(): Promise<string> {
    const meta = await this.metaRepo.findOne({ where: { id: 1 } });
    if (!meta) {
      await this.metaRepo
        .createQueryBuilder()
        .insert()
        .into(RbacPolicyStateEntity)
        .values({ id: 1, version: '1' })
        .orIgnore()
        .execute();
      return '1';
    }
    return meta.version;
  }

  async loadSnapshot(): Promise<RbacPolicySnapshot> {
    const [version, userRoleRows, grantRows] = await Promise.all([
      this.getPolicyVersion(),
      this.userRoleRepo.find({ relations: ['role'] }),
      this.rolePermissionRepo.find({
        relations: ['role', 'permission', 'permission.actions', 'actions'],
      }),
    ]);

    const userRoles = new Map<string, Set<string>>();
    for (const row of userRoleRows) {
      const set = userRoles.get(row.userId) ?? new Set<string>();
      set.add(row.role.name);
      userRoles.set(row.userId, set);
    }

    const rolePermissions = new Map<string, Set<string>>();
    for (const grant of grantRows) {
      const set = rolePermissions.get(grant.role.name) ?? new Set<string>();
      const permName = grant.permission.name.trim().toLowerCase();

      const allowedActions = grant.allActions
        ? (grant.permission.actions ?? []).map((a) => a.action)
        : (grant.actions ?? []).map((a) => a.action);

      for (const action of allowedActions) {
        set.add(`${permName}@${action.trim().toLowerCase()}`);
      }

      rolePermissions.set(grant.role.name, set);
    }

    return {
      version,
      userRoles,
      rolePermissions,
    };
  }

  async assignRole(userId: string, roleName: string): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      let role = await manager.findOne(RoleEntity, {
        where: { name: roleName },
      });
      if (!role) {
        role = await manager.save(
          manager.create(RoleEntity, { name: roleName }),
        );
      }

      const existing = await manager.findOne(UserRoleEntity, {
        where: { userId, roleId: role.id },
      });
      if (!existing) {
        await manager.save(
          manager.create(UserRoleEntity, { userId, roleId: role.id }),
        );
      }

      await this.bumpVersionInTransaction(manager);
    });
  }

  async bumpVersion(): Promise<string> {
    return this.dataSource.transaction((manager) =>
      this.bumpVersionInTransaction(manager),
    );
  }

  async assignDefaultUserRoleInTransaction(
    manager: EntityManager,
    userId: string,
  ): Promise<boolean> {
    const userRole = await manager.findOne(RoleEntity, {
      where: { name: 'user' },
    });

    if (!userRole) {
      throw new Error("Default RBAC role 'user' is missing in database");
    }

    const existing = await manager.findOne(UserRoleEntity, {
      where: { userId, roleId: userRole.id },
    });

    if (existing) {
      return false;
    }

    await manager.save(
      manager.create(UserRoleEntity, {
        userId,
        roleId: userRole.id,
      }),
    );

    await this.bumpVersionInTransaction(manager);
    return true;
  }

  async assertAtLeastOneRbacAdminInTransaction(
    manager: EntityManager,
  ): Promise<void> {
    const rows: Array<{ count: string }> = await manager.query(
      `
    SELECT COUNT(DISTINCT ur."userId")::text AS count
    FROM user_roles ur
    INNER JOIN grants g ON g."roleId" = ur."roleId"
    INNER JOIN permissions p ON p.id = g."permissionId"
    INNER JOIN permission_actions pa
      ON pa."permissionId" = p.id
      AND pa.action = 'manage'
    LEFT JOIN grant_actions ga
      ON ga."grantId" = g.id
      AND ga.action = 'manage'
    WHERE p.name = 'rbac'
      AND (g."allActions" = true OR ga.id IS NOT NULL)
    `,
    );

    const count = Number(rows[0]?.count ?? '0');
    if (count < 1) {
      throw new ConflictException({
        code: 'LAST_RBAC_ADMIN_REQUIRED',
        message:
          'Operation denied: at least one user must retain the rbac@manage permission.',
      });
    }
  }

  async bumpVersionInTransaction(
    manager: DataSource['manager'],
  ): Promise<string> {
    const result: Array<{ version: string }> = await manager.query(
      `
      INSERT INTO rbac_policy_state (id, version)
      VALUES (1, 2)
      ON CONFLICT (id)
      DO UPDATE SET version = rbac_policy_state.version + 1
      RETURNING version::text
      `,
    );
    return result[0].version;
  }
}

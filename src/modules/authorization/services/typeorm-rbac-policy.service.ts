import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';
import {
  RbacPolicyPort,
  RbacPolicySnapshot,
} from '../interfaces/rbac-policy-port.interface';
import {
  PermissionEntity,
  RbacPolicyMetaEntity,
  RoleEntity,
  RolePermissionEntity,
  UserRoleEntity,
} from '../entities/rbac.entities';

@Injectable()
export class TypeOrmRbacPolicyService implements RbacPolicyPort {
  constructor(
    private readonly dataSource: DataSource,
    @InjectRepository(RbacPolicyMetaEntity)
    private readonly metaRepo: Repository<RbacPolicyMetaEntity>,
    @InjectRepository(UserRoleEntity)
    private readonly userRoleRepo: Repository<UserRoleEntity>,
    @InjectRepository(RolePermissionEntity)
    private readonly rolePermissionRepo: Repository<RolePermissionEntity>,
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
        .into(RbacPolicyMetaEntity)
        .values({ id: 1, version: '1' })
        .orIgnore()
        .execute();
      return '1';
    }
    return meta.version;
  }

  async loadSnapshot(): Promise<RbacPolicySnapshot> {
    const [version, userRoleRows, rolePermissionRows] = await Promise.all([
      this.getPolicyVersion(),
      this.userRoleRepo.find({ relations: ['role'] }),
      this.rolePermissionRepo.find({ relations: ['role', 'permission'] }),
    ]);

    const userRoles = new Map<string, Set<string>>();
    for (const row of userRoleRows) {
      const set = userRoles.get(row.userId) ?? new Set<string>();
      set.add(row.role.name);
      userRoles.set(row.userId, set);
    }

    const rolePermissions = new Map<string, Set<string>>();
    for (const row of rolePermissionRows) {
      const set = rolePermissions.get(row.role.name) ?? new Set<string>();
      set.add(row.permission.code);
      rolePermissions.set(row.role.name, set);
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

  private async bumpVersionInTransaction(
    manager: DataSource['manager'],
  ): Promise<string> {
    const result: Array<{ version: string }> = await manager.query(
      `
      INSERT INTO rbac_policy_meta (id, version)
      VALUES (1, 2)
      ON CONFLICT (id)
      DO UPDATE SET version = rbac_policy_meta.version + 1
      RETURNING version::text
      `,
    );
    return result[0].version;
  }
}

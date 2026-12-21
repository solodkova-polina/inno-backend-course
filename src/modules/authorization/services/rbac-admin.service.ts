import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { DataSource, EntityManager, In, QueryFailedError } from 'typeorm';
import { UserEntity } from '../../auth/entities/user.entity';
import {
  GrantActionEntity,
  GrantEntity,
  PermissionActionEntity,
  PermissionEntity,
  RoleEntity,
  UserRoleEntity,
} from '../entities/rbac.entities';
import {
  normalizeRbacDescription,
  normalizeRbacName,
  normalizeUniqueActions,
} from '../utils/rbac-validation.util';
import { AuthorizationAuditService } from './authorization-audit.service';
import { TypeOrmRbacPolicyService } from './typeorm-rbac-policy.service';

@Injectable()
export class RbacAdminService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly policyService: TypeOrmRbacPolicyService,
    private readonly auditService: AuthorizationAuditService,
  ) {}

  async listRoles() {
    const roles = await this.dataSource.getRepository(RoleEntity).find({
      order: { name: 'ASC' },
    });
    return roles.map((r) => this.mapRole(r));
  }

  async createRole(
    actorUserId: string,
    body: { name: unknown; description?: unknown },
  ) {
    const name = normalizeRbacName(body.name, 'name');
    const description = normalizeRbacDescription(body.description) ?? null;

    try {
      const result = await this.dataSource.transaction(async (manager) => {
        const role = await manager.save(
          manager.create(RoleEntity, { name, description }),
        );
        const version =
          await this.policyService.bumpVersionInTransaction(manager);
        return { role, version };
      });

      this.auditService.logAdminAction({
        actorUserId,
        action: 'CREATE',
        entityType: 'role',
        entityId: result.role.id,
        policyVersion: result.version,
        result: 'SUCCESS',
      });

      return this.mapRole(result.role);
    } catch (error) {
      this.handleUniqueViolation(error, `Role '${name}' already exists`);
      throw error;
    }
  }

  async updateRole(
    actorUserId: string,
    roleId: string,
    body: { name: unknown; description?: unknown },
  ) {
    this.assertUuid(roleId, 'roleId');
    const name = normalizeRbacName(body.name, 'name');
    const description = normalizeRbacDescription(body.description) ?? null;

    try {
      const result = await this.dataSource.transaction(async (manager) => {
        const role = await manager.findOne(RoleEntity, {
          where: { id: roleId },
        });
        if (!role) {
          throw new NotFoundException(`Role '${roleId}' not found`);
        }

        role.name = name;
        role.description = description;
        const saved = await manager.save(role);
        const version =
          await this.policyService.bumpVersionInTransaction(manager);
        return { role: saved, version };
      });

      this.auditService.logAdminAction({
        actorUserId,
        action: 'UPDATE',
        entityType: 'role',
        entityId: result.role.id,
        policyVersion: result.version,
        result: 'SUCCESS',
      });

      return this.mapRole(result.role);
    } catch (error) {
      this.handleUniqueViolation(error, `Role '${name}' already exists`);
      throw error;
    }
  }

  async deleteRole(actorUserId: string, roleId: string): Promise<void> {
    this.assertUuid(roleId, 'roleId');

    const version = await this.dataSource.transaction(async (manager) => {
      const role = await manager.findOne(RoleEntity, { where: { id: roleId } });
      if (!role) {
        throw new NotFoundException(`Role '${roleId}' not found`);
      }

      const [grantsCount, userRolesCount] = await Promise.all([
        manager.count(GrantEntity, { where: { roleId } }),
        manager.count(UserRoleEntity, { where: { roleId } }),
      ]);

      if (grantsCount > 0 || userRolesCount > 0) {
        throw new ConflictException(
          'Cannot delete role while it has grants or assigned users',
        );
      }

      await manager.delete(RoleEntity, { id: roleId });
      return this.policyService.bumpVersionInTransaction(manager);
    });

    this.auditService.logAdminAction({
      actorUserId,
      action: 'DELETE',
      entityType: 'role',
      entityId: roleId,
      policyVersion: version,
      result: 'SUCCESS',
    });
  }

  async listPermissions() {
    const perms = await this.dataSource.getRepository(PermissionEntity).find({
      relations: ['actions'],
      order: { name: 'ASC' },
    });
    return perms.map((p) => this.mapPermission(p));
  }

  async createPermission(
    actorUserId: string,
    body: { name: unknown; description?: unknown; actions: unknown },
  ) {
    const name = normalizeRbacName(body.name, 'name');
    const description = normalizeRbacDescription(body.description) ?? null;
    const actions = normalizeUniqueActions(body.actions, { required: true });

    try {
      const result = await this.dataSource.transaction(async (manager) => {
        const perm = await manager.save(
          manager.create(PermissionEntity, { name, description }),
        );
        const savedActions = await manager.save(
          actions.map((action) =>
            manager.create(PermissionActionEntity, {
              permissionId: perm.id,
              action,
            }),
          ),
        );
        perm.actions = savedActions;
        const version =
          await this.policyService.bumpVersionInTransaction(manager);
        return { perm, version };
      });

      this.auditService.logAdminAction({
        actorUserId,
        action: 'CREATE',
        entityType: 'permission',
        entityId: result.perm.id,
        policyVersion: result.version,
        result: 'SUCCESS',
      });

      return this.mapPermission(result.perm);
    } catch (error) {
      this.handleUniqueViolation(error, `Permission '${name}' already exists`);
      throw error;
    }
  }

  async updatePermission(
    actorUserId: string,
    permissionId: string,
    body: { name: unknown; description?: unknown; actions: unknown },
  ) {
    this.assertUuid(permissionId, 'permissionId');
    const name = normalizeRbacName(body.name, 'name');
    const description = normalizeRbacDescription(body.description) ?? null;
    const nextActions = normalizeUniqueActions(body.actions, {
      required: true,
    });
    const nextSet = new Set(nextActions);

    try {
      const result = await this.dataSource.transaction(async (manager) => {
        const perm = await manager.findOne(PermissionEntity, {
          where: { id: permissionId },
          relations: ['actions'],
        });
        if (!perm) {
          throw new NotFoundException(`Permission '${permissionId}' not found`);
        }

        const removedActions = perm.actions
          .map((a) => a.action)
          .filter((a) => !nextSet.has(a));

        if (removedActions.length > 0) {
          const conflictingGrant = await manager
            .createQueryBuilder(GrantActionEntity, 'ga')
            .innerJoin('ga.grant', 'g')
            .where('g.permissionId = :permissionId', { permissionId })
            .andWhere('ga.action IN (:...removedActions)', { removedActions })
            .getOne();

          if (conflictingGrant) {
            throw new ConflictException(
              `Cannot remove action '${conflictingGrant.action}' because it is referenced by a grant`,
            );
          }
        }

        perm.name = name;
        perm.description = description;
        await manager.save(perm);

        await manager.delete(PermissionActionEntity, { permissionId });
        const savedActions = await manager.save(
          nextActions.map((action) =>
            manager.create(PermissionActionEntity, { permissionId, action }),
          ),
        );
        perm.actions = savedActions;

        await this.policyService.assertAtLeastOneRbacAdminInTransaction(
          manager,
        );
        const version =
          await this.policyService.bumpVersionInTransaction(manager);
        return { perm, version };
      });

      this.auditService.logAdminAction({
        actorUserId,
        action: 'UPDATE',
        entityType: 'permission',
        entityId: result.perm.id,
        policyVersion: result.version,
        result: 'SUCCESS',
      });

      return this.mapPermission(result.perm);
    } catch (error) {
      this.handleUniqueViolation(error, `Permission '${name}' already exists`);
      throw error;
    }
  }

  async deletePermission(
    actorUserId: string,
    permissionId: string,
  ): Promise<void> {
    this.assertUuid(permissionId, 'permissionId');

    const version = await this.dataSource.transaction(async (manager) => {
      const perm = await manager.findOne(PermissionEntity, {
        where: { id: permissionId },
      });
      if (!perm) {
        throw new NotFoundException(`Permission '${permissionId}' not found`);
      }

      const grantsCount = await manager.count(GrantEntity, {
        where: { permissionId },
      });
      if (grantsCount > 0) {
        throw new ConflictException(
          'Cannot delete permission while it is assigned to roles',
        );
      }

      await manager.delete(PermissionEntity, { id: permissionId });
      await this.policyService.assertAtLeastOneRbacAdminInTransaction(manager);
      return this.policyService.bumpVersionInTransaction(manager);
    });

    this.auditService.logAdminAction({
      actorUserId,
      action: 'DELETE',
      entityType: 'permission',
      entityId: permissionId,
      policyVersion: version,
      result: 'SUCCESS',
    });
  }

  async listGrants() {
    const grants = await this.dataSource.getRepository(GrantEntity).find({
      relations: ['actions'],
      order: { createdAt: 'ASC' },
    });
    return grants.map((g) => this.mapGrant(g));
  }

  async createGrant(
    actorUserId: string,
    body: { roleId: unknown; permissionId: unknown; actions?: unknown },
  ) {
    const roleId = this.assertUuid(body.roleId, 'roleId');
    const permissionId = this.assertUuid(body.permissionId, 'permissionId');
    const actions = normalizeUniqueActions(body.actions, { required: false });
    const allActions = actions.length === 0;

    try {
      const result = await this.dataSource.transaction(async (manager) => {
        await this.assertRoleAndPermissionActionsExist(
          manager,
          roleId,
          permissionId,
          actions,
        );

        const grant = await manager.save(
          manager.create(GrantEntity, { roleId, permissionId, allActions }),
        );

        const savedActions = allActions
          ? []
          : await manager.save(
              actions.map((action) =>
                manager.create(GrantActionEntity, {
                  grantId: grant.id,
                  action,
                }),
              ),
            );
        grant.actions = savedActions;

        const version =
          await this.policyService.bumpVersionInTransaction(manager);
        return { grant, version };
      });

      this.auditService.logAdminAction({
        actorUserId,
        action: 'CREATE',
        entityType: 'grant',
        entityId: result.grant.id,
        policyVersion: result.version,
        result: 'SUCCESS',
      });

      return this.mapGrant(result.grant);
    } catch (error) {
      this.handleUniqueViolation(
        error,
        'Grant for this role and permission already exists',
      );
      throw error;
    }
  }

  async updateGrant(
    actorUserId: string,
    grantId: string,
    body: { roleId: unknown; permissionId: unknown; actions?: unknown },
  ) {
    this.assertUuid(grantId, 'grantId');
    const roleId = this.assertUuid(body.roleId, 'roleId');
    const permissionId = this.assertUuid(body.permissionId, 'permissionId');
    const actions = normalizeUniqueActions(body.actions, { required: false });
    const allActions = actions.length === 0;

    try {
      const result = await this.dataSource.transaction(async (manager) => {
        const grant = await manager.findOne(GrantEntity, {
          where: { id: grantId },
        });
        if (!grant) {
          throw new NotFoundException(`Grant '${grantId}' not found`);
        }

        await this.assertRoleAndPermissionActionsExist(
          manager,
          roleId,
          permissionId,
          actions,
        );

        grant.roleId = roleId;
        grant.permissionId = permissionId;
        grant.allActions = allActions;
        await manager.save(grant);

        await manager.delete(GrantActionEntity, { grantId });
        grant.actions = allActions
          ? []
          : await manager.save(
              actions.map((action) =>
                manager.create(GrantActionEntity, { grantId, action }),
              ),
            );

        await this.policyService.assertAtLeastOneRbacAdminInTransaction(
          manager,
        );
        const version =
          await this.policyService.bumpVersionInTransaction(manager);
        return { grant, version };
      });

      this.auditService.logAdminAction({
        actorUserId,
        action: 'UPDATE',
        entityType: 'grant',
        entityId: result.grant.id,
        policyVersion: result.version,
        result: 'SUCCESS',
      });

      return this.mapGrant(result.grant);
    } catch (error) {
      this.handleUniqueViolation(
        error,
        'Grant for this role and permission already exists',
      );
      throw error;
    }
  }

  async deleteGrant(actorUserId: string, grantId: string): Promise<void> {
    this.assertUuid(grantId, 'grantId');

    const version = await this.dataSource.transaction(async (manager) => {
      const grant = await manager.findOne(GrantEntity, {
        where: { id: grantId },
      });
      if (!grant) {
        throw new NotFoundException(`Grant '${grantId}' not found`);
      }

      await manager.delete(GrantEntity, { id: grantId });
      await this.policyService.assertAtLeastOneRbacAdminInTransaction(manager);
      return this.policyService.bumpVersionInTransaction(manager);
    });

    this.auditService.logAdminAction({
      actorUserId,
      action: 'DELETE',
      entityType: 'grant',
      entityId: grantId,
      policyVersion: version,
      result: 'SUCCESS',
    });
  }

  async getUserRoles(
    userId: string,
  ): Promise<{ userId: string; roleIds: string[] }> {
    this.assertUuid(userId, 'userId');

    const userExists = await this.dataSource
      .getRepository(UserEntity)
      .exists({ where: { id: userId } });
    if (!userExists) {
      throw new NotFoundException(`User '${userId}' not found`);
    }

    const rows = await this.dataSource.getRepository(UserRoleEntity).find({
      where: { userId },
      select: ['roleId'],
    });

    return {
      userId,
      roleIds: rows.map((r) => r.roleId),
    };
  }

  async replaceUserRoles(
    actorUserId: string,
    userId: string,
    body: { roleIds: unknown },
  ): Promise<{ userId: string; roleIds: string[] }> {
    this.assertUuid(userId, 'userId');

    if (!Array.isArray(body.roleIds)) {
      throw new BadRequestException('roleIds must be an array');
    }

    const seen = new Set<string>();
    const roleIds: string[] = [];
    for (const id of body.roleIds) {
      const validId = this.assertUuid(id, 'roleId');
      if (seen.has(validId)) {
        throw new BadRequestException(`Duplicate roleId: ${validId}`);
      }
      seen.add(validId);
      roleIds.push(validId);
    }

    const version = await this.dataSource.transaction(async (manager) => {
      const user = await manager.findOne(UserEntity, {
        where: { id: userId },
        select: ['id'],
      });
      if (!user) {
        throw new NotFoundException(`User '${userId}' not found`);
      }

      if (roleIds.length > 0) {
        const existingRoles = await manager.find(RoleEntity, {
          where: { id: In(roleIds) },
          select: ['id'],
        });
        if (existingRoles.length !== roleIds.length) {
          throw new NotFoundException('One or more roleIds do not exist');
        }
      }

      await manager.delete(UserRoleEntity, { userId });
      if (roleIds.length > 0) {
        await manager.save(
          roleIds.map((roleId) =>
            manager.create(UserRoleEntity, { userId, roleId }),
          ),
        );
      }

      await this.policyService.assertAtLeastOneRbacAdminInTransaction(manager);
      return this.policyService.bumpVersionInTransaction(manager);
    });

    this.auditService.logAdminAction({
      actorUserId,
      action: 'REPLACE_USER_ROLES',
      entityType: 'user_roles',
      entityId: userId,
      policyVersion: version,
      result: 'SUCCESS',
    });

    return { userId, roleIds };
  }

  private async assertRoleAndPermissionActionsExist(
    manager: EntityManager,
    roleId: string,
    permissionId: string,
    actions: string[],
  ): Promise<void> {
    const role = await manager.findOne(RoleEntity, {
      where: { id: roleId },
      select: ['id'],
    });
    if (!role) {
      throw new NotFoundException(`Role '${roleId}' not found`);
    }

    const perm = await manager.findOne(PermissionEntity, {
      where: { id: permissionId },
      relations: ['actions'],
    });
    if (!perm) {
      throw new NotFoundException(`Permission '${permissionId}' not found`);
    }

    if (actions.length > 0) {
      const allowed = new Set(perm.actions.map((a) => a.action));
      for (const action of actions) {
        if (!allowed.has(action)) {
          throw new BadRequestException(
            `Action '${action}' is not allowed for permission '${perm.name}'`,
          );
        }
      }
    }
  }

  private assertUuid(value: unknown, field: string): string {
    const uuidRegex =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    if (typeof value !== 'string' || !uuidRegex.test(value)) {
      throw new BadRequestException(`${field} must be a valid UUID`);
    }
    return value;
  }

  private handleUniqueViolation(error: unknown, message: string): void {
    if (error instanceof QueryFailedError) {
      const driverError = error.driverError as { code?: string } | undefined;
      if (driverError?.code === '23505') {
        throw new ConflictException(message);
      }
    }
  }

  private mapRole(role: RoleEntity) {
    return {
      id: role.id,
      name: role.name,
      description: role.description,
      createdAt: role.createdAt,
      updatedAt: role.updatedAt,
    };
  }

  private mapPermission(perm: PermissionEntity) {
    return {
      id: perm.id,
      name: perm.name,
      description: perm.description,
      actions: (perm.actions ?? []).map((a) => a.action).sort(),
      createdAt: perm.createdAt,
      updatedAt: perm.updatedAt,
    };
  }

  private mapGrant(grant: GrantEntity) {
    return {
      id: grant.id,
      roleId: grant.roleId,
      permissionId: grant.permissionId,
      allActions: grant.allActions,
      actions: grant.allActions
        ? []
        : (grant.actions ?? []).map((a) => a.action).sort(),
      createdAt: grant.createdAt,
      updatedAt: grant.updatedAt,
    };
  }
}

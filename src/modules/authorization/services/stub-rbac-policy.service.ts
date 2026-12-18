import { Injectable } from '@nestjs/common';
import {
  RbacPolicyPort,
  RbacPolicySnapshot,
} from '../interfaces/rbac-policy-port.interface';

// Временный in-memory адаптер (по аналогии с StubMailService), который легко заменить на реальный TypeORM/Redis адаптер, когда модуль RBAC будет готов.

@Injectable()
export class StubRbacPolicyService implements RbacPolicyPort {
  private version = '1';
  private userRoles = new Map<string, Set<string>>();
  private rolePermissions = new Map<string, Set<string>>([
    ['admin', new Set(['rbac@manage', 'users@read', 'users@delete'])],
    ['user', new Set(['users@read'])],
  ]);

  getPolicyVersion(): Promise<string> {
    return Promise.resolve(this.version);
  }

  loadSnapshot(): Promise<RbacPolicySnapshot> {
    return Promise.resolve({
      version: this.version,
      userRoles: new Map(
        Array.from(this.userRoles.entries()).map(([k, v]) => [k, new Set(v)]),
      ),
      rolePermissions: new Map(
        Array.from(this.rolePermissions.entries()).map(([k, v]) => [
          k,
          new Set(v),
        ]),
      ),
    });
  }

  assignRole(userId: string, roleName: string): void {
    const roles = this.userRoles.get(userId) ?? new Set<string>();
    roles.add(roleName);
    this.userRoles.set(userId, roles);
    this.bumpVersion();
  }

  bumpVersion(): void {
    this.version = String(Number(this.version) + 1);
  }
}

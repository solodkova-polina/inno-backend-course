export interface RbacPolicySnapshot {
  version: string;
  userRoles: Map<string, Set<string>>;
  rolePermissions: Map<string, Set<string>>;
}

export interface RbacPolicyPort {
  getPolicyVersion(): Promise<string>;
  loadSnapshot(): Promise<RbacPolicySnapshot>;
}

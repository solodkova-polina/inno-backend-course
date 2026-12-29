import {
  Inject,
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import {
  AuthorizationErrorCode,
  RBAC_POLICY_PORT_TOKEN,
} from '../constants/authorization.constants';
import type {
  RbacPolicyPort,
  RbacPolicySnapshot,
} from '../interfaces/rbac-policy-port.interface';

export interface PermissionCheckResult {
  allowed: boolean;
  policyVersion: string;
}

@Injectable()
export class RbacSnapshotService {
  private readonly logger = new Logger(RbacSnapshotService.name);
  private currentSnapshot: RbacPolicySnapshot | null = null;
  private reloadPromise: Promise<RbacPolicySnapshot> | null = null;

  constructor(
    @Inject(RBAC_POLICY_PORT_TOKEN)
    private readonly rbacPolicyPort: RbacPolicyPort,
  ) {}

  isReady(): boolean {
    return this.currentSnapshot !== null;
  }

  async checkPermission(
    userId: string,
    permission: string,
    action: string,
  ): Promise<PermissionCheckResult> {
    const snapshot = await this.getFreshSnapshot();
    const requiredPair = `${permission.trim().toLowerCase()}@${action.trim().toLowerCase()}`;

    const roles = snapshot.userRoles.get(userId);
    if (!roles || roles.size === 0) {
      return { allowed: false, policyVersion: snapshot.version };
    }

    for (const role of roles) {
      const permissions = snapshot.rolePermissions.get(role);
      if (permissions?.has(requiredPair)) {
        return { allowed: true, policyVersion: snapshot.version };
      }
    }

    return { allowed: false, policyVersion: snapshot.version };
  }

  async warmup(): Promise<void> {
    await this.getFreshSnapshot();
  }

  async getFreshSnapshot(): Promise<RbacPolicySnapshot> {
    let remoteVersion: string;
    try {
      remoteVersion = await this.rbacPolicyPort.getPolicyVersion();
    } catch (error) {
      this.logger.error(
        `Failed to fetch RBAC policy version: ${(error as Error).message}`,
      );
      throw new ServiceUnavailableException({
        code: AuthorizationErrorCode.AUTHORIZATION_UNAVAILABLE,
        message: 'Authorization service is temporarily unavailable',
      });
    }

    if (
      this.currentSnapshot &&
      this.currentSnapshot.version === remoteVersion
    ) {
      return this.currentSnapshot;
    }

    return this.reloadSnapshot(remoteVersion);
  }

  private async reloadSnapshot(
    expectedVersion: string,
  ): Promise<RbacPolicySnapshot> {
    if (this.reloadPromise) {
      const loaded = await this.reloadPromise;
      if (loaded.version !== expectedVersion) {
        throw new ServiceUnavailableException({
          code: AuthorizationErrorCode.AUTHORIZATION_UNAVAILABLE,
          message: 'Authorization service is temporarily unavailable',
        });
      }
      return loaded;
    }

    this.reloadPromise = (async () => {
      try {
        const nextSnapshot = await this.rbacPolicyPort.loadSnapshot();
        if (nextSnapshot.version !== expectedVersion) {
          this.logger.error(
            `RBAC snapshot version mismatch: expected ${expectedVersion}, got ${nextSnapshot.version}`,
          );
          throw new ServiceUnavailableException({
            code: AuthorizationErrorCode.AUTHORIZATION_UNAVAILABLE,
            message: 'Authorization service is temporarily unavailable',
          });
        }
        this.currentSnapshot = nextSnapshot;
        return nextSnapshot;
      } catch (error) {
        if (error instanceof ServiceUnavailableException) {
          throw error;
        }
        this.logger.error(
          `Failed to load RBAC policy snapshot: ${(error as Error).message}`,
        );
        throw new ServiceUnavailableException({
          code: AuthorizationErrorCode.AUTHORIZATION_UNAVAILABLE,
          message: 'Authorization service is temporarily unavailable',
        });
      } finally {
        this.reloadPromise = null;
      }
    })();

    return this.reloadPromise;
  }
}

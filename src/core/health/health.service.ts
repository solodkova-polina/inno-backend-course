import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { HealthCheckService, HealthCheckResult } from '@nestjs/terminus';
import { RbacSnapshotService } from '@modules/authorization/services/rbac-snapshot.service';

@Injectable()
export class HealthService {
  constructor(
    private readonly healthCheckService: HealthCheckService,
    private readonly rbacSnapshotService: RbacSnapshotService,
  ) {}

  getEmptyResponse(): HealthCheckResult {
    return {
      status: 'ok',
      details: {},
    };
  }

  checkReadiness(): { status: 'ok'; rbacReady: true } {
    if (!this.rbacSnapshotService.isReady()) {
      throw new ServiceUnavailableException({
        status: 'error',
        rbacReady: false,
        message: 'RBAC policy snapshot is not loaded yet',
      });
    }

    return {
      status: 'ok',
      rbacReady: true,
    };
  }

  checkHealth() {
    return this.healthCheckService.check([]);
  }
}

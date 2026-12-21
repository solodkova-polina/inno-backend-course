import { Injectable } from '@nestjs/common';
import { HealthCheckService, HealthCheckResult } from '@nestjs/terminus';

@Injectable()
export class HealthService {
  constructor(private readonly healthCheckService: HealthCheckService) {}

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

import { Global, Module, OnApplicationBootstrap } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';
import { TypeOrmModule } from '@nestjs/typeorm';
import { ConfigModule } from '@config/config.module';
import { UserEntity } from '../auth/entities/user.entity';
import { AuthModule } from '../auth/auth.module';
import { RBAC_SERVICE_TOKEN } from '../auth/constants/auth.constants';
import type { EntityManager } from 'typeorm';
import { RBAC_POLICY_PORT_TOKEN } from './constants/authorization.constants';
import {
  GrantActionEntity,
  GrantEntity,
  PermissionActionEntity,
  PermissionEntity,
  RbacPolicyStateEntity,
  RoleEntity,
  UserRoleEntity,
} from './entities/rbac.entities';
import { AuthorizationGuard } from './guards/authorization.guard';
import { AuthorizationAuditService } from './services/authorization-audit.service';
import { RbacSnapshotService } from './services/rbac-snapshot.service';
import { RouteDeclarationValidatorService } from './services/route-declaration-validator.service';
import { TypeOrmRbacPolicyService } from './services/typeorm-rbac-policy.service';
import { RbacBootstrapService } from './services/rbac-bootstrap.service';
import { RbacAdminService } from './services/rbac-admin.service';
import { RbacAdminController } from './controllers/rbac-admin.controller';

@Global()
@Module({
  imports: [
    ConfigModule,
    DiscoveryModule,
    AuthModule,
    TypeOrmModule.forFeature([
      UserEntity,
      RoleEntity,
      PermissionEntity,
      UserRoleEntity,
      PermissionActionEntity,
      GrantEntity,
      GrantActionEntity,
      RbacPolicyStateEntity,
    ]),
  ],
  providers: [
    AuthorizationAuditService,
    TypeOrmRbacPolicyService,
    RbacBootstrapService,
    {
      provide: RBAC_POLICY_PORT_TOKEN,
      useExisting: TypeOrmRbacPolicyService,
    },
    {
      provide: RBAC_SERVICE_TOKEN,
      inject: [TypeOrmRbacPolicyService],
      useFactory: (rbacPolicy: TypeOrmRbacPolicyService) => ({
        assignDefaultUserRole: (userId: string, manager: EntityManager) =>
          rbacPolicy.assignDefaultUserRoleInTransaction(manager, userId),
      }),
    },
    RbacSnapshotService,
    RouteDeclarationValidatorService,
    {
      provide: APP_GUARD,
      useClass: AuthorizationGuard,
    },
    RbacAdminService,
  ],
  controllers: [RbacAdminController],
  exports: [
    RbacSnapshotService,
    AuthorizationAuditService,
    RBAC_POLICY_PORT_TOKEN,
    RBAC_SERVICE_TOKEN,
    TypeOrmRbacPolicyService,
  ],
})
export class AuthorizationModule implements OnApplicationBootstrap {
  constructor(private readonly rbacSnapshotService: RbacSnapshotService) {}

  async onApplicationBootstrap(): Promise<void> {
    await this.rbacSnapshotService.warmup();
  }
}

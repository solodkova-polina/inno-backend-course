import { Global, Module } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';
import { TypeOrmModule } from '@nestjs/typeorm';
import { ConfigModule } from '@config/config.module';
import { UserEntity } from '../auth/entities/user.entity';
import { AuthModule } from '../auth/auth.module';
import { RBAC_POLICY_PORT_TOKEN } from './constants/authorization.constants';
import {
  PermissionEntity,
  RbacPolicyMetaEntity,
  RoleEntity,
  RolePermissionEntity,
  UserRoleEntity,
} from './entities/rbac.entities';
import { AuthorizationGuard } from './guards/authorization.guard';
import { AuthorizationAuditService } from './services/authorization-audit.service';
import { RbacSnapshotService } from './services/rbac-snapshot.service';
import { RouteDeclarationValidatorService } from './services/route-declaration-validator.service';
import { TypeOrmRbacPolicyService } from './services/typeorm-rbac-policy.service';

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
      RolePermissionEntity,
      RbacPolicyMetaEntity,
    ]),
  ],
  providers: [
    AuthorizationAuditService,
    TypeOrmRbacPolicyService,
    {
      provide: RBAC_POLICY_PORT_TOKEN,
      useExisting: TypeOrmRbacPolicyService,
    },
    RbacSnapshotService,
    RouteDeclarationValidatorService,
    {
      provide: APP_GUARD,
      useClass: AuthorizationGuard,
    },
  ],
  exports: [
    RbacSnapshotService,
    AuthorizationAuditService,
    RBAC_POLICY_PORT_TOKEN,
  ],
})
export class AuthorizationModule {}

import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Put,
  Req,
} from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import type { FastifyRequest } from 'fastify';
import { RequirePermission } from '../decorators/authorization.decorators';
import { RbacAdminService } from '../services/rbac-admin.service';

type AuthRequest = FastifyRequest & {
  user?: { userId?: string; sub?: string };
};

@ApiTags('RBAC Admin')
@Controller('admin/rbac')
export class RbacAdminController {
  constructor(private readonly rbacAdminService: RbacAdminService) {}

  private getActorUserId(req: AuthRequest): string {
    return req.user?.userId ?? req.user?.sub ?? 'unknown';
  }

  @Get('roles')
  @RequirePermission('rbac', 'manage')
  listRoles() {
    return this.rbacAdminService.listRoles();
  }

  @Post('roles')
  @HttpCode(HttpStatus.CREATED)
  @RequirePermission('rbac', 'manage')
  createRole(
    @Req() req: AuthRequest,
    @Body() body: { name: string; description?: string },
  ) {
    return this.rbacAdminService.createRole(this.getActorUserId(req), body);
  }

  @Put('roles/:roleId')
  @RequirePermission('rbac', 'manage')
  updateRole(
    @Req() req: AuthRequest,
    @Param('roleId') roleId: string,
    @Body() body: { name: string; description?: string },
  ) {
    return this.rbacAdminService.updateRole(
      this.getActorUserId(req),
      roleId,
      body,
    );
  }

  @Delete('roles/:roleId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermission('rbac', 'manage')
  deleteRole(@Req() req: AuthRequest, @Param('roleId') roleId: string) {
    return this.rbacAdminService.deleteRole(this.getActorUserId(req), roleId);
  }

  @Get('permissions')
  @RequirePermission('rbac', 'manage')
  listPermissions() {
    return this.rbacAdminService.listPermissions();
  }

  @Post('permissions')
  @HttpCode(HttpStatus.CREATED)
  @RequirePermission('rbac', 'manage')
  createPermission(
    @Req() req: AuthRequest,
    @Body() body: { name: string; description?: string; actions: string[] },
  ) {
    return this.rbacAdminService.createPermission(
      this.getActorUserId(req),
      body,
    );
  }

  @Put('permissions/:permissionId')
  @RequirePermission('rbac', 'manage')
  updatePermission(
    @Req() req: AuthRequest,
    @Param('permissionId') permissionId: string,
    @Body() body: { name: string; description?: string; actions: string[] },
  ) {
    return this.rbacAdminService.updatePermission(
      this.getActorUserId(req),
      permissionId,
      body,
    );
  }

  @Delete('permissions/:permissionId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermission('rbac', 'manage')
  deletePermission(
    @Req() req: AuthRequest,
    @Param('permissionId') permissionId: string,
  ) {
    return this.rbacAdminService.deletePermission(
      this.getActorUserId(req),
      permissionId,
    );
  }

  @Get('grants')
  @RequirePermission('rbac', 'manage')
  listGrants() {
    return this.rbacAdminService.listGrants();
  }

  @Post('grants')
  @HttpCode(HttpStatus.CREATED)
  @RequirePermission('rbac', 'manage')
  createGrant(
    @Req() req: AuthRequest,
    @Body() body: { roleId: string; permissionId: string; actions?: string[] },
  ) {
    return this.rbacAdminService.createGrant(this.getActorUserId(req), body);
  }

  @Put('grants/:grantId')
  @RequirePermission('rbac', 'manage')
  updateGrant(
    @Req() req: AuthRequest,
    @Param('grantId') grantId: string,
    @Body() body: { roleId: string; permissionId: string; actions?: string[] },
  ) {
    return this.rbacAdminService.updateGrant(
      this.getActorUserId(req),
      grantId,
      body,
    );
  }

  @Delete('grants/:grantId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermission('rbac', 'manage')
  deleteGrant(@Req() req: AuthRequest, @Param('grantId') grantId: string) {
    return this.rbacAdminService.deleteGrant(this.getActorUserId(req), grantId);
  }

  @Get('users/:userId/roles')
  @RequirePermission('rbac', 'manage')
  getUserRoles(@Param('userId') userId: string) {
    return this.rbacAdminService.getUserRoles(userId);
  }

  @Put('users/:userId/roles')
  @RequirePermission('rbac', 'manage')
  replaceUserRoles(
    @Req() req: AuthRequest,
    @Param('userId') userId: string,
    @Body() body: { roleIds: string[] },
  ) {
    return this.rbacAdminService.replaceUserRoles(
      this.getActorUserId(req),
      userId,
      body,
    );
  }
}

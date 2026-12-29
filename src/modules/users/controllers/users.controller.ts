import { ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { UsersService } from '../services/users.service';
import { SafeUserProfileDto } from '../dto/safe-user-profile.dto';
import {
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Req,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import {
  AllowReceipt,
  RequirePermission,
} from '@/modules/authorization/decorators/authorization.decorators';

type AuthRequest = FastifyRequest & {
  user?: { userId?: string; sub?: string };
  id?: string;
};

@ApiTags('Users')
@Controller('users')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  private extractMeta(req: AuthRequest) {
    const actorUserId = req.user?.userId ?? req.user?.sub;
    if (!actorUserId) {
      throw new UnauthorizedException('Authentication required');
    }
    return {
      actorUserId,
      requestId: typeof req.id === 'string' ? req.id : null,
      path: req.url,
    };
  }

  @Get(':userId')
  @RequirePermission('users', 'read')
  @ApiOperation({ summary: 'Get canonical safe user profile' })
  @ApiResponse({
    status: 200,
    description: 'Safe user profile',
    type: SafeUserProfileDto,
  })
  @ApiResponse({ status: 400, description: 'Invalid userId format' })
  @ApiResponse({ status: 401, description: 'Unauthorized or inactive user' })
  @ApiResponse({
    status: 403,
    description: 'Missing users@read or users@read_any',
  })
  @ApiResponse({ status: 404, description: 'User not found' })
  @ApiResponse({ status: 429, description: 'Rate limit exceeded' })
  @ApiResponse({ status: 503, description: 'DB or RBAC policy unavailable' })
  getProfile(@Param('userId') userId: string, @Req() req: AuthRequest) {
    return this.usersService.getUserProfile(userId, this.extractMeta(req));
  }

  @Get(':userId/photo')
  @RequirePermission('users', 'read')
  @ApiOperation({ summary: 'Get normalized user profile photo (WebP)' })
  @ApiResponse({
    status: 200,
    description: 'WebP image stream',
    content: { 'image/webp': { schema: { type: 'string', format: 'binary' } } },
  })
  @ApiResponse({ status: 400, description: 'Invalid userId format' })
  @ApiResponse({ status: 401, description: 'Unauthorized or inactive user' })
  @ApiResponse({
    status: 403,
    description: 'Missing users@read or users@read_any',
  })
  @ApiResponse({ status: 404, description: 'User or photo not found' })
  @ApiResponse({ status: 429, description: 'Rate limit exceeded' })
  @ApiResponse({
    status: 503,
    description: 'Storage/DB/RBAC unavailable or inconsistent',
  })
  async getPhoto(
    @Param('userId') userId: string,
    @Req() req: AuthRequest,
    @Res() reply: FastifyReply,
  ): Promise<void> {
    const stream = await this.usersService.getUserPhoto(
      userId,
      this.extractMeta(req),
    );

    reply
      .header('Content-Type', 'image/webp')
      .header('X-Content-Type-Options', 'nosniff')
      .header('Cache-Control', 'private, max-age=300')
      .send(stream);
  }
  @Delete(':userId')
  @HttpCode(HttpStatus.OK)
  @RequirePermission('users', 'delete')
  @AllowReceipt('Deletion-Receipt')
  @ApiOperation({
    summary: 'Delete user account (protects last rbac@manage admin)',
  })
  @ApiResponse({ status: 200, description: 'User deleted' })
  @ApiResponse({ status: 400, description: 'Invalid userId format' })
  @ApiResponse({ status: 401, description: 'Unauthorized or inactive user' })
  @ApiResponse({
    status: 403,
    description: 'Missing users@delete or users@delete_any',
  })
  @ApiResponse({ status: 404, description: 'User not found' })
  @ApiResponse({
    status: 409,
    description: 'Cannot delete the last user with rbac@manage',
  })
  @ApiResponse({ status: 503, description: 'DB or RBAC policy unavailable' })
  deleteUser(@Param('userId') userId: string, @Req() req: AuthRequest) {
    return this.usersService.deleteUser(userId, this.extractMeta(req));
  }
}

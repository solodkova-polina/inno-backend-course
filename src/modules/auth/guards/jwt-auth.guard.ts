import {
  CanActivate,
  createParamDecorator,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { JwtTokenService } from '../services/jwt-token.service';

export interface AuthenticatedUserContext {
  userId: string;
}

export type AuthenticatedRequest = FastifyRequest & {
  user?: AuthenticatedUserContext;
};

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly jwtTokenService: JwtTokenService) {}

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const token = this.extractBearerToken(request);

    if (!token) {
      throw new UnauthorizedException({
        code: 'MISSING_ACCESS_TOKEN',
        message: 'Требуется заголовок Authorization: Bearer <token>',
      });
    }

    const payload = this.jwtTokenService.verifyAccessToken(token);

    request.user = { userId: payload.sub };

    return true;
  }

  private extractBearerToken(request: FastifyRequest): string | null {
    const authHeader = request.headers.authorization;
    if (typeof authHeader !== 'string') {
      return null;
    }

    const [scheme, token, ...rest] = authHeader.trim().split(/\s+/);
    if (
      rest.length > 0 ||
      !scheme ||
      scheme.toLowerCase() !== 'bearer' ||
      !token
    ) {
      return null;
    }

    return token;
  }
}

export const CurrentUserId = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): string => {
    const request = ctx.switchToHttp().getRequest<AuthenticatedRequest>();
    if (!request.user?.userId) {
      throw new UnauthorizedException({
        code: 'UNAUTHENTICATED',
        message: 'Пользователь не аутентифицирован',
      });
    }
    return request.user.userId;
  },
);

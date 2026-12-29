import { Injectable } from '@nestjs/common';
import { FastifyReply, FastifyRequest } from 'fastify';
import { ConfigService } from '@config/config.service';

@Injectable()
export class AuthCookieService {
  constructor(private readonly configService: ConfigService) {}

  getCookieName(): string {
    const raw = this.getConfigValue('REFRESH_COOKIE_NAME');
    return typeof raw === 'string' && raw.trim().length > 0
      ? raw.trim()
      : 'refresh_token';
  }

  extractRefreshToken(request: FastifyRequest): string | undefined {
    const cookies = (
      request as FastifyRequest & { cookies?: Record<string, string> }
    ).cookies;
    const token = cookies?.[this.getCookieName()];
    return typeof token === 'string' && token.length > 0 ? token : undefined;
  }

  setRefreshCookie(
    reply: FastifyReply,
    refreshToken: string,
    maxAgeSeconds: number,
  ): void {
    reply.setCookie(this.getCookieName(), refreshToken, {
      httpOnly: true,
      secure: this.isSecureCookie(),
      sameSite: 'strict',
      path: '/auth',
      maxAge: maxAgeSeconds,
    });
  }

  clearRefreshCookie(reply: FastifyReply): void {
    reply.clearCookie(this.getCookieName(), {
      httpOnly: true,
      secure: this.isSecureCookie(),
      sameSite: 'strict',
      path: '/auth',
    });
  }

  setAccessCookie(
    reply: FastifyReply,
    accessToken: string,
    expiresInSeconds: number,
  ): void {
    const secure = String(this.configService.get('COOKIE_SECURE')) !== 'false';
    reply.setCookie('access_token', accessToken, {
      httpOnly: true,
      secure,
      sameSite: 'strict',
      path: '/',
      maxAge: expiresInSeconds,
    });
  }

  clearAccessCookie(reply: FastifyReply): void {
    const secure = String(this.configService.get('COOKIE_SECURE')) !== 'false';
    reply.clearCookie('access_token', {
      httpOnly: true,
      secure,
      sameSite: 'strict',
      path: '/',
    });
  }

  private isSecureCookie(): boolean {
    const raw = this.getConfigValue('COOKIE_SECURE');
    if (raw === false || raw === 'false') {
      return false;
    }
    return true;
  }

  private getConfigValue(key: string): unknown {
    const cfg = this.configService as unknown as {
      get?: (k: string) => unknown;
    };
    return typeof cfg?.get === 'function' ? cfg.get(key) : process.env[key];
  }
}

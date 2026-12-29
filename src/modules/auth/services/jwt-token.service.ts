import * as crypto from 'node:crypto';
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@config/config.service';

export interface AccessTokenPayload {
  sub: string;
  token_use: 'access';
  iss: string;
  aud: string;
  iat: number;
  exp: number;
}

export interface RefreshTokenPayload {
  sub: string;
  jti: string;
  fid: string;
  type: 'refresh';
  iss: string;
  aud: string;
  iat: number;
  exp: number;
}

@Injectable()
export class JwtTokenService {
  constructor(private readonly configService: ConfigService) {}

  signAccessToken(userId: string): { token: string; expiresInSeconds: number } {
    const secret = this.getRequiredSecret('JWT_ACCESS_SECRET');
    const issuer = this.getRequiredString('JWT_ISSUER');
    const audience = this.getRequiredString('JWT_AUDIENCE');
    const ttl = this.getPositiveInt('JWT_ACCESS_TTL_SECONDS', 900);

    const now = Math.floor(Date.now() / 1000);
    const payload: AccessTokenPayload = {
      sub: userId,
      token_use: 'access',
      iss: issuer,
      aud: audience,
      iat: now,
      exp: now + ttl,
    };

    return {
      token: this.signHs256(payload, secret),
      expiresInSeconds: ttl,
    };
  }

  signRefreshToken(params: {
    userId: string;
    sessionId: string;
    familyId: string;
  }): { token: string; expiresAt: Date; expiresInSeconds: number } {
    const secret = this.getRequiredSecret('JWT_REFRESH_SECRET');
    const issuer = this.getRequiredString('JWT_ISSUER');
    const audience = this.getRequiredString('JWT_AUDIENCE');
    const ttl = this.getPositiveInt('JWT_REFRESH_TTL_SECONDS', 604800);

    const now = Math.floor(Date.now() / 1000);
    const payload: RefreshTokenPayload = {
      sub: params.userId,
      jti: params.sessionId,
      fid: params.familyId,
      type: 'refresh',
      iss: issuer,
      aud: audience,
      iat: now,
      exp: now + ttl,
    };

    return {
      token: this.signHs256(payload, secret),
      expiresAt: new Date((now + ttl) * 1000),
      expiresInSeconds: ttl,
    };
  }

  verifyAccessToken(token: string): AccessTokenPayload {
    const secret = this.getRequiredSecret('JWT_ACCESS_SECRET');
    const payload = this.verifyHs256<AccessTokenPayload>(token, secret);

    if (
      payload.token_use !== 'access' ||
      typeof payload.sub !== 'string' ||
      payload.sub.trim().length === 0
    ) {
      throw new UnauthorizedException({
        code: 'INVALID_ACCESS_TOKEN',
        message: 'Недействительный токен доступа',
      });
    }

    return payload;
  }

  verifyRefreshToken(token: string): RefreshTokenPayload {
    const secret = this.getRequiredSecret('JWT_REFRESH_SECRET');
    const payload = this.verifyHs256<RefreshTokenPayload>(token, secret);

    if (
      payload.type !== 'refresh' ||
      typeof payload.sub !== 'string' ||
      typeof payload.jti !== 'string' ||
      typeof payload.fid !== 'string'
    ) {
      throw new UnauthorizedException({
        code: 'INVALID_REFRESH_TOKEN',
        message: 'Недействительный токен обновления',
      });
    }

    return payload;
  }

  private signHs256(payload: object, secret: string): string {
    const header = { alg: 'HS256', typ: 'JWT' };
    const encodedHeader = Buffer.from(JSON.stringify(header)).toString(
      'base64url',
    );
    const encodedPayload = Buffer.from(JSON.stringify(payload)).toString(
      'base64url',
    );
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const signature = crypto
      .createHmac('sha256', secret)
      .update(signingInput)
      .digest('base64url');

    return `${signingInput}.${signature}`;
  }

  private verifyHs256<T extends { iss?: string; aud?: string; exp?: number }>(
    token: string,
    secret: string,
  ): T {
    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new UnauthorizedException({
        code: 'MALFORMED_TOKEN',
        message: 'Некорректный формат токена',
      });
    }

    const [encodedHeader, encodedPayload, encodedSignature] = parts;

    let parsedHeader: unknown;
    try {
      parsedHeader = JSON.parse(
        Buffer.from(encodedHeader, 'base64url').toString('utf8'),
      ) as unknown;
    } catch {
      throw new UnauthorizedException({
        code: 'MALFORMED_TOKEN',
        message: 'Некорректный заголовок токена',
      });
    }

    if (
      typeof parsedHeader !== 'object' ||
      parsedHeader === null ||
      Array.isArray(parsedHeader)
    ) {
      throw new UnauthorizedException({
        code: 'MALFORMED_TOKEN',
        message: 'Некорректный заголовок токена',
      });
    }

    const header = parsedHeader as { alg?: unknown; typ?: unknown };

    if (header.alg !== 'HS256' || header.typ !== 'JWT') {
      throw new UnauthorizedException({
        code: 'INVALID_TOKEN_ALG',
        message: 'Неподдерживаемый алгоритм токена',
      });
    }

    if (header.alg !== 'HS256' || header.typ !== 'JWT') {
      throw new UnauthorizedException({
        code: 'INVALID_TOKEN_ALG',
        message: 'Неподдерживаемый алгоритм токена',
      });
    }

    const expectedSignature = crypto
      .createHmac('sha256', secret)
      .update(`${encodedHeader}.${encodedPayload}`)
      .digest();

    const actualSignature = Buffer.from(encodedSignature, 'base64url');

    if (
      expectedSignature.length !== actualSignature.length ||
      !crypto.timingSafeEqual(expectedSignature, actualSignature)
    ) {
      throw new UnauthorizedException({
        code: 'INVALID_TOKEN_SIGNATURE',
        message: 'Недействительная подпись токена',
      });
    }

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(
        Buffer.from(encodedPayload, 'base64url').toString('utf8'),
      ) as unknown;
    } catch {
      throw new UnauthorizedException({
        code: 'MALFORMED_TOKEN',
        message: 'Некорректная полезная нагрузка токена',
      });
    }

    if (
      typeof parsedPayload !== 'object' ||
      parsedPayload === null ||
      Array.isArray(parsedPayload)
    ) {
      throw new UnauthorizedException({
        code: 'MALFORMED_TOKEN',
        message: 'Некорректная полезная нагрузка токена',
      });
    }

    const payload = parsedPayload as T;

    const expectedIssuer = this.getRequiredString('JWT_ISSUER');
    const expectedAudience = this.getRequiredString('JWT_AUDIENCE');
    const now = Math.floor(Date.now() / 1000);

    if (payload.iss !== expectedIssuer || payload.aud !== expectedAudience) {
      throw new UnauthorizedException({
        code: 'INVALID_TOKEN_CLAIMS',
        message: 'Недопустимый издатель или получатель токена',
      });
    }

    if (typeof payload.exp !== 'number' || payload.exp <= now) {
      throw new UnauthorizedException({
        code: 'TOKEN_EXPIRED',
        message: 'Срок действия токена истёк',
      });
    }

    return payload;
  }

  private getRequiredString(key: string): string {
    const raw = this.getConfigValue(key);
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      throw new Error(`Missing required configuration key: ${key}`);
    }
    return raw;
  }

  private getRequiredSecret(key: string): string {
    const value = this.getRequiredString(key);
    if (Buffer.byteLength(value, 'utf8') < 32) {
      throw new Error(`Configuration key ${key} must be at least 32 bytes`);
    }
    return value;
  }

  private getPositiveInt(key: string, fallback: number): number {
    const raw = Number(this.getConfigValue(key));
    return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallback;
  }

  private getConfigValue(key: string): unknown {
    const cfg = this.configService as unknown as {
      get?: (k: string) => unknown;
    };
    return typeof cfg?.get === 'function' ? cfg.get(key) : process.env[key];
  }
}

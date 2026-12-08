import * as crypto from 'node:crypto';
import { Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { IsNull, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';
import { ConfigService } from '@config/config.service';
import { UserStatus } from '../constants/auth.constants';
import { RefreshSessionEntity } from '../entities/refresh-sessions.entity';
import { UserEntity } from '../entities/user.entity';
import { AuthAuditService } from './auth-audit.service';
import { JwtTokenService } from './jwt-token.service';

export interface IssuedTokenPair {
  accessToken: string;
  accessExpiresInSeconds: number;
  refreshToken: string;
  refreshExpiresInSeconds: number;
}

@Injectable()
export class TokenSessionService {
  private readonly logger = new Logger(TokenSessionService.name);

  constructor(
    @InjectRepository(RefreshSessionEntity)
    private readonly sessionRepository: Repository<RefreshSessionEntity>,
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    private readonly jwtTokenService: JwtTokenService,
    private readonly configService: ConfigService,
    private readonly auditService: AuthAuditService,
  ) {}

  @Transactional()
  async issueSession(params: {
    userId: string;
    ip: string;
    userAgent: string | null;
  }): Promise<IssuedTokenPair> {
    const sessionId = crypto.randomUUID();
    const familyId = sessionId;

    const access = this.jwtTokenService.signAccessToken(params.userId);
    const refresh = this.jwtTokenService.signRefreshToken({
      userId: params.userId,
      sessionId,
      familyId,
    });

    const session = this.sessionRepository.create({
      id: sessionId,
      userId: params.userId,
      familyId,
      tokenHash: this.hashRefreshToken(refresh.token),
      expiresAt: refresh.expiresAt,
      revokedAt: null,
      replacedBySessionId: null,
      ip: params.ip,
      userAgent: this.normalizeUserAgent(params.userAgent),
    });

    await this.sessionRepository.save(session);

    return {
      accessToken: access.token,
      accessExpiresInSeconds: access.expiresInSeconds,
      refreshToken: refresh.token,
      refreshExpiresInSeconds: refresh.expiresInSeconds,
    };
  }

  @Transactional()
  async rotateSession(params: {
    rawRefreshToken: string | undefined;
    ip: string;
    userAgent: string | null;
  }): Promise<IssuedTokenPair> {
    if (!params.rawRefreshToken) {
      throw new UnauthorizedException({
        code: 'REFRESH_TOKEN_MISSING',
        message: 'Отсутствует токен обновления',
      });
    }

    const payload = this.jwtTokenService.verifyRefreshToken(
      params.rawRefreshToken,
    );

    const session = await this.sessionRepository.findOne({
      where: { id: payload.jti },
      lock: { mode: 'pessimistic_write' },
    });

    if (
      !session ||
      session.userId !== payload.sub ||
      session.familyId !== payload.fid
    ) {
      this.auditService.log({
        event: 'REFRESH_FAILED',
        userId: payload.sub,
        reason: 'SESSION_NOT_FOUND',
        ip: params.ip,
      });
      throw new UnauthorizedException({
        code: 'INVALID_REFRESH_SESSION',
        message: 'Сессия обновления не найдена',
      });
    }

    const expectedHash = this.hashRefreshToken(params.rawRefreshToken);
    if (!this.timingSafeHexEqual(session.tokenHash, expectedHash)) {
      await this.revokeFamily(session.familyId);
      this.auditService.log({
        event: 'REFRESH_TOKEN_MISMATCH',
        userId: session.userId,
        reason: 'TOKEN_HASH_MISMATCH',
        ip: params.ip,
      });
      throw new UnauthorizedException({
        code: 'INVALID_REFRESH_TOKEN',
        message: 'Недействительный токен обновления',
      });
    }

    if (session.revokedAt !== null || session.replacedBySessionId !== null) {
      await this.revokeFamily(session.familyId);
      this.logger.warn(
        `Refresh token reuse detected for userId=${session.userId}, familyId=${session.familyId}`,
      );
      this.auditService.log({
        event: 'REFRESH_TOKEN_REUSE_DETECTED',
        userId: session.userId,
        reason: 'TOKEN_ALREADY_ROTATED_OR_REVOKED',
        ip: params.ip,
      });
      throw new UnauthorizedException({
        code: 'REFRESH_TOKEN_REUSED',
        message: 'Обнаружено повторное использование токена. Сессия отозвана.',
      });
    }

    if (session.expiresAt.getTime() <= Date.now()) {
      session.revokedAt = new Date();
      await this.sessionRepository.save(session);
      throw new UnauthorizedException({
        code: 'REFRESH_TOKEN_EXPIRED',
        message: 'Срок действия сессии истёк',
      });
    }

    const user = await this.userRepository.findOne({
      where: { id: session.userId },
    });

    if (!user || user.status !== UserStatus.ACTIVE) {
      await this.revokeFamily(session.familyId);
      throw new UnauthorizedException({
        code: 'USER_INACTIVE',
        message: 'Учётная запись неактивна',
      });
    }

    const nextSessionId = crypto.randomUUID();
    const access = this.jwtTokenService.signAccessToken(user.id);
    const refresh = this.jwtTokenService.signRefreshToken({
      userId: user.id,
      sessionId: nextSessionId,
      familyId: session.familyId,
    });

    const nextSession = this.sessionRepository.create({
      id: nextSessionId,
      userId: user.id,
      familyId: session.familyId,
      tokenHash: this.hashRefreshToken(refresh.token),
      expiresAt: refresh.expiresAt,
      revokedAt: null,
      replacedBySessionId: null,
      ip: params.ip,
      userAgent: this.normalizeUserAgent(params.userAgent),
    });

    await this.sessionRepository.save(nextSession);

    session.revokedAt = new Date();
    session.replacedBySessionId = nextSessionId;
    await this.sessionRepository.save(session);

    this.auditService.log({
      event: 'REFRESH_SUCCESS',
      userId: user.id,
      ip: params.ip,
    });

    return {
      accessToken: access.token,
      accessExpiresInSeconds: access.expiresInSeconds,
      refreshToken: refresh.token,
      refreshExpiresInSeconds: refresh.expiresInSeconds,
    };
  }

  /**
   * Идемпотентный выход: не выбрасывает исключений при отсутствии,
   * истечении или повреждении refresh-токена.
   */
  @Transactional()
  async logout(
    rawRefreshToken: string | undefined,
    ip = '0.0.0.0',
  ): Promise<void> {
    if (!rawRefreshToken) {
      return;
    }

    let payload: { sub: string; jti: string; fid: string };
    try {
      payload = this.jwtTokenService.verifyRefreshToken(rawRefreshToken);
    } catch {
      return;
    }

    const session = await this.sessionRepository.findOne({
      where: { id: payload.jti },
    });

    if (!session || session.userId !== payload.sub) {
      return;
    }

    const expectedHash = this.hashRefreshToken(rawRefreshToken);
    if (!this.timingSafeHexEqual(session.tokenHash, expectedHash)) {
      return;
    }

    await this.revokeFamily(session.familyId);

    this.auditService.log({
      event: 'LOGOUT_SUCCESS',
      userId: session.userId,
      ip,
    });
  }

  async revokeAllUserSessions(userId: string): Promise<void> {
    await this.sessionRepository.update(
      { userId, revokedAt: IsNull() },
      { revokedAt: new Date() },
    );
  }

  private async revokeFamily(familyId: string): Promise<void> {
    await this.sessionRepository.update(
      { familyId, revokedAt: IsNull() },
      { revokedAt: new Date() },
    );
  }

  private hashRefreshToken(token: string): string {
    const secret = this.getRefreshSecret();
    return crypto.createHmac('sha256', secret).update(token).digest('hex');
  }

  private timingSafeHexEqual(a: string, b: string): boolean {
    if (a.length !== b.length) {
      return false;
    }
    return crypto.timingSafeEqual(
      Buffer.from(a, 'utf8'),
      Buffer.from(b, 'utf8'),
    );
  }

  private normalizeUserAgent(userAgent: string | null): string | null {
    if (!userAgent) {
      return null;
    }
    return userAgent.slice(0, 512);
  }

  private getRefreshSecret(): string {
    const cfg = this.configService as unknown as {
      get?: (k: string) => unknown;
    };
    const value =
      typeof cfg?.get === 'function'
        ? cfg.get('JWT_REFRESH_SECRET')
        : process.env.JWT_REFRESH_SECRET;

    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') < 32) {
      throw new Error('JWT_REFRESH_SECRET must be at least 32 bytes');
    }
    return value;
  }
}

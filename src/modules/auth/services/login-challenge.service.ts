import * as crypto from 'node:crypto';
import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Logger,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';
import { ConfigService } from '@config/config.service';
import {
  AUTH_CONSTANTS,
  MAIL_SERVICE_TOKEN,
  UserStatus,
} from '../constants/auth.constants';
import {
  LoginChallengeEntity,
  LoginConfirmationMethod,
} from '../entities/login-challenges.entity';
import { UserEntity } from '../entities/user.entity';
import * as authPortsInterface from '../interfaces/auth-ports.interface';
import { AuthAuditService } from './auth-audit.service';
import { TokenSessionService } from './token-session.service';

export interface ConfirmLoginChallengeInput {
  challengeId: string;
  secret: string;
}

export interface ConfirmLoginChallengeResult {
  httpStatus: 200;
  body: {
    accessToken: string;
    expiresIn: number;
  };
  refreshToken: string;
}

export interface ResendLoginChallengeResult {
  httpStatus: 202;
  body: {
    challengeRequired: true;
    method: LoginConfirmationMethod;
    challengeId: string;
    expiresInSeconds: number;
    resendAfterSeconds: number;
  };
}

export interface ConfirmLoginChallengeResult {
  httpStatus: 200;
  body: {
    accessToken: string;
    expiresIn: number;
  };
  refreshToken: string;
  refreshExpiresInSeconds: number;
}

@Injectable()
export class LoginChallengeService {
  private readonly logger = new Logger(LoginChallengeService.name);

  constructor(
    @InjectRepository(LoginChallengeEntity)
    private readonly challengeRepository: Repository<LoginChallengeEntity>,
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    private readonly tokenSessionService: TokenSessionService,
    private readonly configService: ConfigService,
    private readonly auditService: AuthAuditService,
    @Inject(MAIL_SERVICE_TOKEN)
    private readonly mailService: authPortsInterface.MailPort,
  ) {}

  async confirm(
    input: ConfirmLoginChallengeInput,
    ip = '0.0.0.0',
    userAgent: string | null = null,
  ): Promise<ConfirmLoginChallengeResult> {
    const userId = await this.verifyAndConsumeChallenge(
      input.challengeId,
      input.secret,
      ip,
    );

    const tokens = await this.tokenSessionService.issueSession({
      userId,
      ip,
      userAgent,
    });

    this.auditService.log({
      event: 'LOGIN_SUCCESS',
      userId,
      attemptId: input.challengeId,
      ip,
    });

    return {
      httpStatus: 200,
      body: {
        accessToken: tokens.accessToken,
        expiresIn: tokens.accessExpiresInSeconds,
      },
      refreshToken: tokens.refreshToken,
      refreshExpiresInSeconds: tokens.refreshExpiresInSeconds,
    };
  }

  async resend(
    challengeId: string,
    ip = '0.0.0.0',
  ): Promise<ResendLoginChallengeResult> {
    const prepared = await this.prepareChallengeResend(challengeId, ip);

    try {
      await this.sendChallengeMail({
        to: prepared.email,
        challengeId: prepared.challengeId,
        method: prepared.method,
        secret: prepared.rawSecret,
        expiresInSeconds: prepared.ttlSeconds,
      });

      this.auditService.log({
        event: 'LOGIN_CHALLENGE_RESENT',
        email: prepared.email,
        userId: prepared.userId,
        attemptId: prepared.challengeId,
        method: prepared.method,
        ip,
      });
    } catch (mailError) {
      this.logger.error(
        `Failed to resend login challenge email to ${prepared.email} (challengeId=${prepared.challengeId})`,
        mailError instanceof Error ? mailError.stack : String(mailError),
      );

      this.auditService.log({
        event: 'LOGIN_CHALLENGE_MAIL_FAILED',
        email: prepared.email,
        userId: prepared.userId,
        attemptId: prepared.challengeId,
        method: prepared.method,
        reason: 'MAIL_DELIVERY_FAILED',
        ip,
      });

      throw new ServiceUnavailableException({
        code: 'MAIL_DELIVERY_FAILED',
        message:
          'Не удалось повторно отправить письмо подтверждения. Попробуйте позже.',
      });
    }

    return {
      httpStatus: 202,
      body: {
        challengeRequired: true,
        method: prepared.method,
        challengeId: prepared.challengeId,
        expiresInSeconds: prepared.ttlSeconds,
        resendAfterSeconds: AUTH_CONSTANTS.RESEND_AFTER_SECONDS,
      },
    };
  }

  /**
   * Атомарная проверка и погашение challenge с пессимистической блокировкой.
   * Инкремент attempts сохраняется даже при неуспешной проверке кода.
   */
  @Transactional()
  protected async verifyAndConsumeChallenge(
    challengeId: string,
    rawSecret: string,
    ip: string,
  ): Promise<string> {
    const challenge = await this.challengeRepository.findOne({
      where: { id: challengeId },
      lock: { mode: 'pessimistic_write' },
    });

    if (!challenge) {
      this.auditService.log({
        event: 'LOGIN_CHALLENGE_FAILED',
        attemptId: challengeId,
        reason: 'CHALLENGE_NOT_FOUND',
        ip,
      });
      throw new UnauthorizedException({
        code: 'INVALID_LOGIN_CHALLENGE',
        message: 'Попытка входа не найдена или недействительна',
      });
    }

    if (challenge.consumedAt !== null) {
      this.auditService.log({
        event: 'LOGIN_CHALLENGE_FAILED',
        userId: challenge.userId,
        attemptId: challenge.id,
        method: challenge.method,
        reason: 'CHALLENGE_ALREADY_CONSUMED',
        ip,
      });
      throw new BadRequestException({
        code: 'CHALLENGE_ALREADY_CONSUMED',
        message: 'Этот код или ссылка подтверждения уже были использованы',
      });
    }

    if (challenge.expiresAt.getTime() <= Date.now()) {
      this.auditService.log({
        event: 'LOGIN_CHALLENGE_FAILED',
        userId: challenge.userId,
        attemptId: challenge.id,
        method: challenge.method,
        reason: 'CHALLENGE_EXPIRED',
        ip,
      });
      throw new BadRequestException({
        code: 'CHALLENGE_EXPIRED',
        message: 'Срок действия подтверждения входа истёк',
      });
    }

    if (challenge.attempts >= challenge.maxAttempts) {
      this.auditService.log({
        event: 'LOGIN_CHALLENGE_FAILED',
        userId: challenge.userId,
        attemptId: challenge.id,
        method: challenge.method,
        reason: 'CHALLENGE_MAX_ATTEMPTS_EXCEEDED',
        ip,
      });
      throw new HttpException(
        {
          code: 'CHALLENGE_MAX_ATTEMPTS_EXCEEDED',
          message: 'Превышено количество попыток ввода кода подтверждения',
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const expectedHash = this.computeChallengeHmac(
      challenge.id,
      rawSecret.trim(),
    );
    const isSecretValid = this.timingSafeHexEqual(
      challenge.codeHash,
      expectedHash,
    );

    if (!isSecretValid) {
      challenge.attempts += 1;
      await this.challengeRepository.save(challenge);

      this.auditService.log({
        event: 'LOGIN_CHALLENGE_FAILED',
        userId: challenge.userId,
        attemptId: challenge.id,
        method: challenge.method,
        reason: 'INVALID_CHALLENGE_SECRET',
        ip,
      });

      throw new UnauthorizedException({
        code: 'INVALID_CHALLENGE_SECRET',
        message: 'Неверный код или ссылка подтверждения входа',
      });
    }

    const user = await this.userRepository.findOne({
      where: { id: challenge.userId },
    });

    if (!user || user.status !== UserStatus.ACTIVE) {
      this.auditService.log({
        event: 'LOGIN_CHALLENGE_FAILED',
        userId: challenge.userId,
        attemptId: challenge.id,
        method: challenge.method,
        reason: 'USER_NOT_ACTIVE',
        ip,
      });
      throw new ForbiddenException({
        code: 'USER_NOT_ACTIVE',
        message: 'Учётная запись неактивна',
      });
    }

    challenge.attempts += 1;
    challenge.consumedAt = new Date();
    await this.challengeRepository.save(challenge);

    return user.id;
  }

  @Transactional()
  protected async prepareChallengeResend(
    challengeId: string,
    ip: string,
  ): Promise<{
    challengeId: string;
    userId: string;
    email: string;
    method: LoginConfirmationMethod;
    rawSecret: string;
    ttlSeconds: number;
  }> {
    const challenge = await this.challengeRepository.findOne({
      where: { id: challengeId },
      lock: { mode: 'pessimistic_write' },
    });

    if (!challenge) {
      throw new UnauthorizedException({
        code: 'INVALID_LOGIN_CHALLENGE',
        message: 'Попытка входа не найдена или недействительна',
      });
    }

    if (challenge.consumedAt !== null) {
      throw new BadRequestException({
        code: 'CHALLENGE_ALREADY_CONSUMED',
        message: 'Попытка входа уже подтверждена',
      });
    }

    if (challenge.expiresAt.getTime() <= Date.now()) {
      throw new BadRequestException({
        code: 'CHALLENGE_EXPIRED',
        message: 'Срок действия попытки входа истёк. Выполните вход заново.',
      });
    }

    if (challenge.attempts >= challenge.maxAttempts) {
      throw new HttpException(
        {
          code: 'CHALLENGE_MAX_ATTEMPTS_EXCEEDED',
          message: 'Попытка заблокирована из-за превышения лимита проверок',
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    if (challenge.lastSentAt) {
      const elapsedMs = Date.now() - challenge.lastSentAt.getTime();
      const cooldownMs = AUTH_CONSTANTS.RESEND_AFTER_SECONDS * 1000;
      if (elapsedMs < cooldownMs) {
        const retryAfterSeconds = Math.ceil((cooldownMs - elapsedMs) / 1000);
        throw new HttpException(
          {
            code: 'RESEND_COOLDOWN_ACTIVE',
            message: `Повторная отправка доступна через ${retryAfterSeconds} сек.`,
            retryAfterSeconds,
          },
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }
    }

    const user = await this.userRepository.findOne({
      where: { id: challenge.userId },
    });

    if (!user || user.status !== UserStatus.ACTIVE) {
      throw new ForbiddenException({
        code: 'USER_NOT_ACTIVE',
        message: 'Учётная запись неактивна',
      });
    }

    const method = challenge.method;
    const rawSecret = this.generateChallengeSecret(method);
    const ttlSeconds = this.getChallengeTtlSeconds();

    challenge.codeHash = this.computeChallengeHmac(challenge.id, rawSecret);
    challenge.expiresAt = new Date(Date.now() + ttlSeconds * 1000);
    challenge.resendCount += 1;
    challenge.lastSentAt = new Date();
    challenge.ip = ip;

    await this.challengeRepository.save(challenge);

    return {
      challengeId: challenge.id,
      userId: user.id,
      email: user.email,
      method,
      rawSecret,
      ttlSeconds,
    };
  }

  private generateChallengeSecret(method: LoginConfirmationMethod): string {
    if (method === LoginConfirmationMethod.MAGIC_LINK) {
      return crypto.randomBytes(32).toString('base64url');
    }
    return crypto.randomInt(100_000, 1_000_000).toString();
  }

  private computeChallengeHmac(challengeId: string, rawSecret: string): string {
    const hmacKey = this.getRequiredConfig('LOGIN_CHALLENGE_HMAC_KEY');
    return crypto
      .createHmac('sha256', hmacKey)
      .update(`${challengeId}:${rawSecret}`)
      .digest('hex');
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

  private async sendChallengeMail(params: {
    to: string;
    challengeId: string;
    method: LoginConfirmationMethod;
    secret: string;
    expiresInSeconds: number;
  }): Promise<void> {
    const frontendUrl = this.getRequiredConfig('FRONTEND_URL').replace(
      /\/+$/,
      '',
    );
    const magicLinkUrl =
      params.method === LoginConfirmationMethod.MAGIC_LINK
        ? `${frontendUrl}/auth/login/confirm?challengeId=${encodeURIComponent(params.challengeId)}&token=${encodeURIComponent(params.secret)}`
        : undefined;

    await this.mailService.sendLoginChallenge({
      to: params.to,
      challengeId: params.challengeId,
      method: params.method,
      secret: params.secret,
      magicLinkUrl,
      expiresInSeconds: params.expiresInSeconds,
    });
  }

  private getChallengeTtlSeconds(): number {
    const raw = Number(this.getConfigValue('LOGIN_CHALLENGE_TTL_SECONDS'));
    return Number.isFinite(raw) && raw > 0
      ? raw
      : AUTH_CONSTANTS.EXPIRES_IN_SECONDS;
  }

  private getConfigValue(key: string): unknown {
    const cfg = this.configService as unknown as {
      get?: (k: string) => unknown;
    };
    return typeof cfg?.get === 'function' ? cfg.get(key) : process.env[key];
  }

  private getRequiredConfig(key: string): string {
    const value = this.getConfigValue(key);
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error(`Missing required configuration key: ${key}`);
    }
    return value;
  }
}

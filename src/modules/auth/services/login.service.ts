import * as crypto from 'node:crypto';
import {
  ForbiddenException,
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
import { LoginDto } from '../dto/login.dto';
import {
  LoginChallengeEntity,
  LoginConfirmationMethod,
} from '../entities/login-challenges.entity';
import { UserEntity } from '../entities/user.entity';
import * as authPortsInterface from '../interfaces/auth-ports.interface';
import { AuthAuditService } from './auth-audit.service';
import { PasswordHasherService } from './password-hasher.service';
import { TokenSessionService } from './token-session.service';

export type LoginResult =
  | {
      httpStatus: 200;
      body: {
        accessToken: string;
        expiresIn: number;
      };
      refreshToken: string;
      refreshExpiresInSeconds: number;
    }
  | {
      httpStatus: 202;
      body: {
        challengeRequired: true;
        method: LoginConfirmationMethod;
        challengeId: string;
        expiresInSeconds: number;
        resendAfterSeconds: number;
      };
    };

@Injectable()
export class LoginService {
  private readonly logger = new Logger(LoginService.name);

  constructor(
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    @InjectRepository(LoginChallengeEntity)
    private readonly challengeRepository: Repository<LoginChallengeEntity>,
    private readonly passwordHasher: PasswordHasherService,
    private readonly tokenSessionService: TokenSessionService,
    private readonly configService: ConfigService,
    private readonly auditService: AuthAuditService,
    @Inject(MAIL_SERVICE_TOKEN)
    private readonly mailService: authPortsInterface.MailPort,
  ) {}

  async login(
    dto: LoginDto,
    ip = '0.0.0.0',
    userAgent: string | null = null,
  ): Promise<LoginResult> {
    const email = dto.email.trim().toLowerCase();
    const user = await this.userRepository.findOne({ where: { email } });

    if (!user) {
      await this.passwordHasher.verifyDummy(dto.password);
      this.auditService.log({
        event: 'LOGIN_FAILED',
        email,
        reason: 'INVALID_CREDENTIALS',
        ip,
      });
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Неверный email или пароль',
      });
    }

    const isPasswordValid = await this.passwordHasher.verifyPassword(
      dto.password,
      user.passwordHash,
    );

    if (!isPasswordValid) {
      this.auditService.log({
        event: 'LOGIN_FAILED',
        email,
        userId: user.id,
        reason: 'INVALID_CREDENTIALS',
        ip,
      });
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Неверный email или пароль',
      });
    }

    if (user.status !== UserStatus.ACTIVE) {
      this.auditService.log({
        event: 'LOGIN_FAILED',
        email,
        userId: user.id,
        reason: 'USER_NOT_ACTIVE',
        ip,
      });
      throw new ForbiddenException({
        code: 'USER_NOT_ACTIVE',
        message: 'Аккаунт не активирован. Подтвердите регистрацию.',
      });
    }

    const confirmationEnabled = this.isLoginConfirmationEnabled();

    if (!confirmationEnabled) {
      const tokens = await this.tokenSessionService.issueSession({
        userId: user.id,
        ip,
        userAgent,
      });

      this.auditService.log({
        event: 'LOGIN_SUCCESS',
        email: user.email,
        userId: user.id,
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

    const method = this.getLoginConfirmationMethod();
    const challengeId = crypto.randomUUID();
    const rawSecret = this.generateChallengeSecret(method);
    const codeHash = this.computeChallengeHmac(challengeId, rawSecret);
    const ttlSeconds = this.getChallengeTtlSeconds();
    const maxAttempts = this.getChallengeMaxAttempts();

    const challenge = await this.persistChallenge({
      id: challengeId,
      userId: user.id,
      method,
      codeHash,
      maxAttempts,
      expiresAt: new Date(Date.now() + ttlSeconds * 1000),
      ip,
    });

    try {
      await this.sendChallengeMail({
        to: user.email,
        challengeId: challenge.id,
        method,
        secret: rawSecret,
        expiresInSeconds: ttlSeconds,
      });

      this.auditService.log({
        event: 'LOGIN_CHALLENGE_SENT',
        email: user.email,
        userId: user.id,
        attemptId: challenge.id,
        method,
        ip,
      });
    } catch (mailError) {
      this.logger.error(
        `Failed to send login challenge email to ${user.email} (challengeId=${challenge.id})`,
        mailError instanceof Error ? mailError.stack : String(mailError),
      );

      this.auditService.log({
        event: 'LOGIN_CHALLENGE_MAIL_FAILED',
        email: user.email,
        userId: user.id,
        attemptId: challenge.id,
        method,
        reason: 'MAIL_DELIVERY_FAILED',
        ip,
      });

      throw new ServiceUnavailableException({
        code: 'MAIL_DELIVERY_FAILED',
        message:
          'Не удалось отправить письмо для подтверждения входа. Повторите попытку.',
      });
    }

    return {
      httpStatus: 202,
      body: {
        challengeRequired: true,
        method,
        challengeId: challenge.id,
        expiresInSeconds: ttlSeconds,
        resendAfterSeconds: AUTH_CONSTANTS.RESEND_AFTER_SECONDS,
      },
    };
  }

  @Transactional()
  protected async persistChallenge(params: {
    id: string;
    userId: string;
    method: LoginConfirmationMethod;
    codeHash: string;
    maxAttempts: number;
    expiresAt: Date;
    ip: string;
  }): Promise<LoginChallengeEntity> {
    const challenge = this.challengeRepository.create({
      id: params.id,
      userId: params.userId,
      method: params.method,
      codeHash: params.codeHash,
      attempts: 0,
      maxAttempts: params.maxAttempts,
      expiresAt: params.expiresAt,
      consumedAt: null,
      resendCount: 0,
      lastSentAt: new Date(),
      ip: params.ip,
    });

    return this.challengeRepository.save(challenge);
  }

  generateChallengeSecret(method: LoginConfirmationMethod): string {
    if (method === LoginConfirmationMethod.MAGIC_LINK) {
      return crypto.randomBytes(32).toString('base64url');
    }
    return crypto.randomInt(100_000, 1_000_000).toString();
  }

  computeChallengeHmac(challengeId: string, rawSecret: string): string {
    const hmacKey = this.getRequiredConfig('LOGIN_CHALLENGE_HMAC_KEY');
    return crypto
      .createHmac('sha256', hmacKey)
      .update(`${challengeId}:${rawSecret}`)
      .digest('hex');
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

  private isLoginConfirmationEnabled(): boolean {
    const raw = this.getConfigValue('LOGIN_EMAIL_CONFIRMATION_ENABLED');
    return raw === true || raw === 'true';
  }

  private getLoginConfirmationMethod(): LoginConfirmationMethod {
    const raw = this.getConfigValue('LOGIN_EMAIL_CONFIRMATION_METHOD');
    return raw === LoginConfirmationMethod.MAGIC_LINK
      ? LoginConfirmationMethod.MAGIC_LINK
      : LoginConfirmationMethod.OTP;
  }

  private getChallengeTtlSeconds(): number {
    const raw = Number(this.getConfigValue('LOGIN_CHALLENGE_TTL_SECONDS'));
    return Number.isFinite(raw) && raw > 0
      ? raw
      : AUTH_CONSTANTS.EXPIRES_IN_SECONDS;
  }

  private getChallengeMaxAttempts(): number {
    const raw = Number(this.getConfigValue('LOGIN_CHALLENGE_MAX_ATTEMPTS'));
    return Number.isFinite(raw) && raw > 0 ? raw : 5;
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

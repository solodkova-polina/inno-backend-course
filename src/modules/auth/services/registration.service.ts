import {
  ConflictException,
  Inject,
  Injectable,
  Logger,
  Optional,
  ServiceUnavailableException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';
import { ConfigService } from '@config/config.service';
import {
  AUTH_CONSTANTS,
  ConfirmationMethod,
  MAIL_SERVICE_TOKEN,
  RBAC_SERVICE_TOKEN,
  UserStatus,
} from '../constants/auth.constants';
import { RegisterDto } from '../dto/register.dto';
import { ConfirmationAttemptEntity } from '../entities/confirmation-attempt.entity';
import { UserEntity } from '../entities/user.entity';
import * as authPortsInterface from '../interfaces/auth-ports.interface';
import { AuthAuditService } from './auth-audit.service';
import { PasswordHasherService } from './password-hasher.service';
import { TypeOrmRbacPolicyService } from '@/modules/authorization/services/typeorm-rbac-policy.service';

export type RegisterResult =
  | {
      httpStatus: 201;
      body: {
        id: string;
        email: string;
        status: UserStatus.ACTIVE;
      };
    }
  | {
      httpStatus: 202;
      body: {
        confirmationRequired: true;
        method: ConfirmationMethod;
        attemptId: string;
        expiresInSeconds: number;
        resendAfterSeconds: number;
      };
    };

@Injectable()
export class RegistrationService {
  private readonly logger = new Logger(RegistrationService.name);

  constructor(
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    @InjectRepository(ConfirmationAttemptEntity)
    private readonly attemptRepository: Repository<ConfirmationAttemptEntity>,
    private readonly passwordHasher: PasswordHasherService,
    private readonly configService: ConfigService,
    private readonly auditService: AuthAuditService,
    @Inject(MAIL_SERVICE_TOKEN)
    private readonly mailService: authPortsInterface.MailPort,
    private readonly rbacPolicyService: TypeOrmRbacPolicyService,
    @Optional()
    @Inject(RBAC_SERVICE_TOKEN)
    private readonly rbacService?: authPortsInterface.RbacPort,
  ) {}

  async register(dto: RegisterDto, ip?: string): Promise<RegisterResult> {
    const { email, password } = dto;

    const exists = await this.userRepository.exists({ where: { email } });
    if (exists) {
      this.auditService.log({
        event: 'REGISTER_FAILED',
        email,
        reason: 'EMAIL_ALREADY_EXISTS',
        ip,
      });
      throw new ConflictException({
        code: 'EMAIL_ALREADY_EXISTS',
        message: 'Пользователь с таким email уже существует',
      });
    }

    const passwordHash = await this.passwordHasher.hashPassword(password);

    const confirmationEnabled = this.isRegistrationConfirmationEnabled();
    const method = this.getConfirmationMethod();

    const secretData = confirmationEnabled
      ? this.passwordHasher.generateConfirmationSecret(method)
      : null;

    let persisted: {
      user: UserEntity;
      attempt: ConfirmationAttemptEntity | null;
    };

    try {
      persisted = await this.persistRegistration({
        email,
        passwordHash,
        confirmationEnabled,
        method,
        secretHash: secretData?.secretHash ?? null,
      });
    } catch (error) {
      if (this.isUniqueViolationError(error)) {
        this.auditService.log({
          event: 'REGISTER_FAILED',
          email,
          reason: 'EMAIL_ALREADY_EXISTS',
          ip,
        });
        throw new ConflictException({
          code: 'EMAIL_ALREADY_EXISTS',
          message: 'Пользователь с таким email уже существует',
        });
      }
      throw error;
    }

    if (!confirmationEnabled) {
      this.auditService.log({
        event: 'REGISTER_SUCCESS',
        email: persisted.user.email,
        userId: persisted.user.id,
        ip,
      });

      return {
        httpStatus: 201,
        body: {
          id: persisted.user.id,
          email: persisted.user.email,
          status: UserStatus.ACTIVE,
        },
      };
    }

    try {
      await this.mailService.sendRegistrationConfirmation({
        to: persisted.user.email,
        method,
        secret: secretData!.rawSecret,
        expiresInSeconds: AUTH_CONSTANTS.EXPIRES_IN_SECONDS,
      });

      this.auditService.log({
        event: 'CONFIRMATION_MAIL_SENT',
        email: persisted.user.email,
        userId: persisted.user.id,
        attemptId: persisted.attempt!.id,
        method,
        ip,
      });

      this.auditService.log({
        event: 'REGISTER_SUCCESS',
        email: persisted.user.email,
        userId: persisted.user.id,
        attemptId: persisted.attempt!.id,
        method,
        ip,
      });
    } catch (mailError) {
      this.logger.error(
        `Failed to send confirmation email to ${persisted.user.email} (attemptId=${persisted.attempt!.id})`,
        mailError instanceof Error ? mailError.stack : String(mailError),
      );

      this.auditService.log({
        event: 'CONFIRMATION_MAIL_FAILED',
        email: persisted.user.email,
        userId: persisted.user.id,
        attemptId: persisted.attempt!.id,
        method,
        reason: 'MAIL_DELIVERY_FAILED',
        ip,
      });

      throw new ServiceUnavailableException({
        code: 'MAIL_DELIVERY_FAILED',
        message:
          'Не удалось отправить письмо подтверждения. Воспользуйтесь повторной отправкой.',
      });
    }

    return {
      httpStatus: 202,
      body: {
        confirmationRequired: true,
        method,
        attemptId: persisted.attempt!.id,
        expiresInSeconds: AUTH_CONSTANTS.EXPIRES_IN_SECONDS,
        resendAfterSeconds: AUTH_CONSTANTS.RESEND_AFTER_SECONDS,
      },
    };
  }

  @Transactional()
  protected async persistRegistration(params: {
    email: string;
    passwordHash: string;
    confirmationEnabled: boolean;
    method: ConfirmationMethod;
    secretHash: string | null;
  }): Promise<{
    user: UserEntity;
    attempt: ConfirmationAttemptEntity | null;
  }> {
    const user = this.userRepository.create({
      email: params.email,
      passwordHash: params.passwordHash,
      status: params.confirmationEnabled
        ? UserStatus.PENDING
        : UserStatus.ACTIVE,
    });

    const savedUser = await this.userRepository.save(user);

    if (!params.confirmationEnabled) {
      if (this.rbacPolicyService) {
        await this.rbacPolicyService.assignDefaultUserRoleInTransaction(
          this.userRepository.manager,
          savedUser.id,
        );
      }
      return { user: savedUser, attempt: null };
    }

    const now = Date.now();
    const attempt = this.attemptRepository.create({
      userId: savedUser.id,
      method: params.method,
      secretHash: params.secretHash!,
      expiresAt: new Date(now + AUTH_CONSTANTS.EXPIRES_IN_SECONDS * 1000),
      resendAt: new Date(now + AUTH_CONSTANTS.RESEND_AFTER_SECONDS * 1000),
      consumedAt: null,
    });

    const savedAttempt = await this.attemptRepository.save(attempt);
    return { user: savedUser, attempt: savedAttempt };
  }

  private isRegistrationConfirmationEnabled(): boolean {
    const raw = (this.configService as unknown as Record<string, unknown>)?.get
      ? (this.configService as unknown as { get: (k: string) => unknown }).get(
          'REGISTRATION_CONFIRMATION_ENABLED',
        )
      : process.env.REGISTRATION_CONFIRMATION_ENABLED;

    return raw === true || raw === 'true';
  }

  private getConfirmationMethod(): ConfirmationMethod {
    const raw = (this.configService as unknown as Record<string, unknown>)?.get
      ? (this.configService as unknown as { get: (k: string) => unknown }).get(
          'REGISTRATION_CONFIRMATION_METHOD',
        )
      : process.env.REGISTRATION_CONFIRMATION_METHOD;

    return raw === ConfirmationMethod.MAGIC_LINK
      ? ConfirmationMethod.MAGIC_LINK
      : ConfirmationMethod.OTP;
  }

  private isUniqueViolationError(error: unknown): boolean {
    if (error instanceof QueryFailedError) {
      const driverError = error.driverError as { code?: string } | undefined;
      return driverError?.code === '23505';
    }
    return false;
  }
}

import {
  BadRequestException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Logger,
  Optional,
  ServiceUnavailableException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';
import {
  AUTH_CONSTANTS,
  ConfirmationMethod,
  MAIL_SERVICE_TOKEN,
  RBAC_SERVICE_TOKEN,
  UserStatus,
} from '../constants/auth.constants';
import {
  ConfirmRegistrationDto,
  ResendConfirmationDto,
} from '../dto/confirm-registration.dto';
import { ConfirmationAttemptEntity } from '../entities/confirmation-attempt.entity';
import { UserEntity } from '../entities/user.entity';
import * as authPortsInterface from '../interfaces/auth-ports.interface';
import { AuthAuditService } from './auth-audit.service';
import { PasswordHasherService } from './password-hasher.service';

@Injectable()
export class ConfirmationService {
  private readonly logger = new Logger(ConfirmationService.name);

  constructor(
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    @InjectRepository(ConfirmationAttemptEntity)
    private readonly attemptRepository: Repository<ConfirmationAttemptEntity>,
    private readonly passwordHasher: PasswordHasherService,
    private readonly auditService: AuthAuditService,
    @Inject(MAIL_SERVICE_TOKEN)
    private readonly mailService: authPortsInterface.MailPort,
    @Optional()
    @Inject(RBAC_SERVICE_TOKEN)
    private readonly rbacService?: authPortsInterface.RbacPort,
  ) {}

  async confirm(
    dto: ConfirmRegistrationDto,
    ip?: string,
  ): Promise<{
    id: string;
    email: string;
    status: UserStatus.ACTIVE;
  }> {
    if ('token' in dto) {
      return this.confirmByMagicLink(dto.token, ip);
    }
    return this.confirmByOtp(dto.attemptId, dto.code, ip);
  }

  @Transactional()
  protected async confirmByOtp(
    attemptId: string,
    code: string,
    ip?: string,
  ): Promise<{ id: string; email: string; status: UserStatus.ACTIVE }> {
    const attempt = await this.attemptRepository
      .createQueryBuilder('attempt')
      .setLock('pessimistic_write')
      .where('attempt.id = :id', { id: attemptId })
      .getOne();

    if (!attempt || attempt.method !== ConfirmationMethod.OTP) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        attemptId,
        method: ConfirmationMethod.OTP,
        reason: 'ATTEMPT_NOT_FOUND_OR_WRONG_METHOD',
        ip,
      });
      throw this.invalidCodeError();
    }

    if (
      attempt.consumedAt !== null &&
      attempt.failedAttempts >= AUTH_CONSTANTS.MAX_OTP_ATTEMPTS
    ) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        userId: attempt.userId,
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'MAX_ATTEMPTS_EXCEEDED',
        ip,
      });
      throw this.tooManyAttemptsError();
    }

    if (attempt.consumedAt !== null) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        userId: attempt.userId,
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'ALREADY_CONSUMED',
        ip,
      });
      throw this.invalidCodeError();
    }

    const now = new Date();

    if (now > attempt.expiresAt) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        userId: attempt.userId,
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'EXPIRED',
        ip,
      });
      throw this.invalidCodeError();
    }

    const isMatch = this.passwordHasher.verifySecretHmac(
      code,
      attempt.secretHash,
    );

    if (!isMatch) {
      attempt.failedAttempts += 1;

      if (attempt.failedAttempts >= AUTH_CONSTANTS.MAX_OTP_ATTEMPTS) {
        attempt.consumedAt = now;
      }

      await this.attemptRepository.save(attempt);

      this.auditService.log({
        event: 'CONFIRM_FAILED',
        userId: attempt.userId,
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'INVALID_CODE',
        ip,
      });
      throw this.invalidCodeError();
    }

    return this.activateUserAndConsumeAttempt(attempt, now, ip);
  }

  @Transactional()
  protected async confirmByMagicLink(
    rawToken: string,
    ip?: string,
  ): Promise<{ id: string; email: string; status: UserStatus.ACTIVE }> {
    const tokenHmac = this.passwordHasher.computeSecretHmac(rawToken);

    const attempt = await this.attemptRepository
      .createQueryBuilder('attempt')
      .setLock('pessimistic_write')
      .where('attempt.secret_hash = :secretHash', { secretHash: tokenHmac })
      .getOne();

    if (
      !attempt ||
      attempt.method !== ConfirmationMethod.MAGIC_LINK ||
      attempt.consumedAt !== null
    ) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        attemptId: attempt?.id,
        method: ConfirmationMethod.MAGIC_LINK,
        reason: 'INVALID_OR_CONSUMED_TOKEN',
        ip,
      });
      throw this.invalidCodeError();
    }

    const now = new Date();
    if (now > attempt.expiresAt) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        userId: attempt.userId,
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'EXPIRED',
        ip,
      });
      throw this.invalidCodeError();
    }

    return this.activateUserAndConsumeAttempt(attempt, now, ip);
  }

  private async activateUserAndConsumeAttempt(
    attempt: ConfirmationAttemptEntity,
    now: Date,
    ip?: string,
  ): Promise<{ id: string; email: string; status: UserStatus.ACTIVE }> {
    const user = await this.userRepository.findOne({
      where: { id: attempt.userId },
    });

    if (!user) {
      this.auditService.log({
        event: 'CONFIRM_FAILED',
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'USER_NOT_FOUND',
        ip,
      });
      throw this.invalidCodeError();
    }

    attempt.consumedAt = now;
    await this.attemptRepository.save(attempt);

    if (user.status !== UserStatus.ACTIVE) {
      user.status = UserStatus.ACTIVE;
      await this.userRepository.save(user);
    }

    if (this.rbacService) {
      await this.rbacService.assignDefaultUserRole(
        user.id,
        this.userRepository.manager,
      );
    }

    this.auditService.log({
      event: 'CONFIRM_SUCCESS',
      userId: user.id,
      email: user.email,
      attemptId: attempt.id,
      method: attempt.method,
      ip,
    });

    return {
      id: user.id,
      email: user.email,
      status: UserStatus.ACTIVE,
    };
  }

  async resend(
    dto: ResendConfirmationDto,
    ip?: string,
  ): Promise<{
    confirmationRequired: true;
    method: ConfirmationMethod;
    attemptId: string;
    expiresInSeconds: number;
    resendAfterSeconds: number;
  }> {
    const { updatedAttempt, rawSecret } = await this.rotateConfirmationAttempt(
      dto.email,
      ip,
    );

    try {
      await this.mailService.sendRegistrationConfirmation({
        to: dto.email,
        method: updatedAttempt.method,
        secret: rawSecret,
        expiresInSeconds: AUTH_CONSTANTS.EXPIRES_IN_SECONDS,
      });

      this.auditService.log({
        event: 'CONFIRMATION_MAIL_SENT',
        email: dto.email,
        userId: updatedAttempt.userId,
        attemptId: updatedAttempt.id,
        method: updatedAttempt.method,
        ip,
      });

      this.auditService.log({
        event: 'RESEND_SUCCESS',
        email: dto.email,
        userId: updatedAttempt.userId,
        attemptId: updatedAttempt.id,
        method: updatedAttempt.method,
        ip,
      });
    } catch (mailError) {
      this.logger.error(
        `Failed to resend confirmation email to ${dto.email} (attemptId=${updatedAttempt.id})`,
        mailError instanceof Error ? mailError.stack : String(mailError),
      );

      this.auditService.log({
        event: 'CONFIRMATION_MAIL_FAILED',
        email: dto.email,
        userId: updatedAttempt.userId,
        attemptId: updatedAttempt.id,
        method: updatedAttempt.method,
        reason: 'MAIL_DELIVERY_FAILED',
        ip,
      });

      throw new ServiceUnavailableException({
        code: 'MAIL_DELIVERY_FAILED',
        message: 'Не удалось отправить письмо подтверждения. Попробуйте позже.',
      });
    }

    return {
      confirmationRequired: true,
      method: updatedAttempt.method,
      attemptId: updatedAttempt.id,
      expiresInSeconds: AUTH_CONSTANTS.EXPIRES_IN_SECONDS,
      resendAfterSeconds: AUTH_CONSTANTS.RESEND_AFTER_SECONDS,
    };
  }

  @Transactional()
  protected async rotateConfirmationAttempt(
    email: string,
    ip?: string,
  ): Promise<{
    updatedAttempt: ConfirmationAttemptEntity;
    rawSecret: string;
  }> {
    const user = await this.userRepository.findOne({
      where: { email },
    });

    if (!user || user.status !== UserStatus.PENDING) {
      this.auditService.log({
        event: 'RESEND_FAILED',
        email,
        userId: user?.id,
        reason: 'USER_NOT_PENDING_OR_NOT_FOUND',
        ip,
      });
      throw this.invalidCodeError();
    }

    const attempt = await this.attemptRepository
      .createQueryBuilder('attempt')
      .setLock('pessimistic_write')
      .where('attempt.user_id = :userId', { userId: user.id })
      .orderBy('attempt.created_at', 'DESC')
      .getOne();

    if (!attempt) {
      this.auditService.log({
        event: 'RESEND_FAILED',
        email,
        userId: user.id,
        reason: 'ATTEMPT_NOT_FOUND',
        ip,
      });
      throw this.invalidCodeError();
    }

    const now = new Date();

    if (now < attempt.resendAt) {
      this.auditService.log({
        event: 'RESEND_FAILED',
        email,
        userId: user.id,
        attemptId: attempt.id,
        method: attempt.method,
        reason: 'RESEND_TOO_FREQUENT',
        ip,
      });
      throw new HttpException(
        {
          code: 'RESEND_TOO_FREQUENT',
          message:
            'Повторная отправка доступна не чаще одного раза в 60 секунд',
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const { rawSecret, secretHash } =
      this.passwordHasher.generateConfirmationSecret(attempt.method);

    attempt.secretHash = secretHash;
    attempt.failedAttempts = 0;
    attempt.consumedAt = null;
    attempt.expiresAt = new Date(
      now.getTime() + AUTH_CONSTANTS.EXPIRES_IN_SECONDS * 1000,
    );
    attempt.resendAt = new Date(
      now.getTime() + AUTH_CONSTANTS.RESEND_AFTER_SECONDS * 1000,
    );

    const updatedAttempt = await this.attemptRepository.save(attempt);

    return { updatedAttempt, rawSecret };
  }

  private invalidCodeError(): BadRequestException {
    return new BadRequestException({
      code: 'INVALID_CONFIRMATION_CODE',
      message: 'Неверный или просроченный код/токен подтверждения',
    });
  }

  private tooManyAttemptsError(): HttpException {
    return new HttpException(
      {
        code: 'CONFIRMATION_ATTEMPTS_EXCEEDED',
        message: 'Исчерпано максимальное количество попыток ввода кода',
      },
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }
}

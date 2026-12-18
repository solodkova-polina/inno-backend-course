import { Injectable, Logger } from '@nestjs/common';
import * as nodemailer from 'nodemailer';
import type { Transporter } from 'nodemailer';
import { ConfigService } from '@config/config.service';
import { ConfirmationMethod } from '../constants/auth.constants';
import { LoginConfirmationMethod } from '../entities/login-challenges.entity';
import {
  MailPort,
  SendConfirmationPayload,
  SendLoginChallengePayload,
} from '../interfaces/auth-ports.interface';

@Injectable()
export class SmtpMailService implements MailPort {
  private readonly logger = new Logger(SmtpMailService.name);
  private readonly transporter: Transporter;
  private readonly fromAddress: string;

  constructor(private readonly configService: ConfigService) {
    const host = this.configService.get('SMTP_HOST');
    const port = Number(this.configService.get('SMTP_PORT') ?? 587);
    const secure = String(this.configService.get('SMTP_SECURE')) === 'true';
    const user = this.configService.get('SMTP_USER');
    const pass = this.configService.get('SMTP_PASS');

    this.fromAddress =
      this.configService.get('SMTP_FROM') || 'no-reply@example.com';

    this.transporter = nodemailer.createTransport({
      host,
      port,
      secure,
      ...(user && pass ? { auth: { user, pass } } : {}),
    });
  }

  async sendRegistrationConfirmation(
    payload: SendConfirmationPayload,
  ): Promise<void> {
    const isOtp = payload.method === ConfirmationMethod.OTP;
    const subject = isOtp
      ? 'Код подтверждения регистрации'
      : 'Подтверждение регистрации';

    const text = isOtp
      ? `Ваш код подтверждения: ${payload.secret}. Срок действия: ${payload.expiresInSeconds} сек.`
      : `Для подтверждения регистрации используйте токен/ссылку: ${payload.secret}. Срок действия: ${payload.expiresInSeconds} сек.`;

    await this.transporter.sendMail({
      from: this.fromAddress,
      to: payload.to,
      subject,
      text,
    });

    this.logger.log(`Registration confirmation email sent (${payload.method})`);
  }

  async sendLoginChallenge(payload: SendLoginChallengePayload): Promise<void> {
    const isOtp = payload.method === LoginConfirmationMethod.OTP;
    const subject = isOtp ? 'Код подтверждения входа' : 'Ссылка для входа';

    const text = isOtp
      ? `Ваш одноразовый код для входа: ${payload.secret}. Срок действия: ${payload.expiresInSeconds} сек.`
      : `Для входа перейдите по ссылке: ${payload.magicLinkUrl ?? payload.secret}. Срок действия: ${payload.expiresInSeconds} сек.`;

    await this.transporter.sendMail({
      from: this.fromAddress,
      to: payload.to,
      subject,
      text,
    });

    this.logger.log(
      `Login challenge email sent (challengeId=${payload.challengeId}, method=${payload.method})`,
    );
  }
}

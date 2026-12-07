import { Injectable, Logger } from '@nestjs/common';
import {
  MailPort,
  SendConfirmationPayload,
} from '../interfaces/auth-ports.interface';

@Injectable()
export class StubMailService implements MailPort {
  private readonly logger = new Logger(StubMailService.name);

  // Используется исключительно в интеграционных/e2e тестах для чтения отправленного секрета
  public readonly sentMessages: Array<{
    to: string;
    method: string;
    secret: string;
    expiresInSeconds: number;
  }> = [];

  sendRegistrationConfirmation(
    payload: SendConfirmationPayload,
  ): Promise<void> {
    this.sentMessages.push({ ...payload });
    this.logger.debug(
      `[MAIL STUB] Dispatched ${payload.method} confirmation (TTL: ${payload.expiresInSeconds}s)`,
    );
    return Promise.resolve();
  }
}

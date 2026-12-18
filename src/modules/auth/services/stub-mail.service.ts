import { Injectable, Logger } from '@nestjs/common';
import {
  MailPort,
  SendConfirmationPayload,
  SendLoginChallengePayload,
} from '../interfaces/auth-ports.interface';

@Injectable()
export class StubMailService implements MailPort {
  private readonly logger = new Logger(StubMailService.name);

  public readonly sentMessages: Array<{
    to: string;
    method: string;
    secret: string;
    expiresInSeconds: number;
    challengeId?: string;
    magicLinkUrl?: string;
  }> = [];

  sendRegistrationConfirmation(
    payload: SendConfirmationPayload,
  ): Promise<void> {
    this.sentMessages.push({ ...payload });
    this.logger.debug(
      `[MAIL STUB] Dispatched ${payload.method} registration confirmation (TTL: ${payload.expiresInSeconds}s)`,
    );
    return Promise.resolve();
  }

  sendLoginChallenge(payload: SendLoginChallengePayload): Promise<void> {
    this.sentMessages.push({ ...payload });
    this.logger.debug(
      `[MAIL STUB] Dispatched ${payload.method} login challenge for challengeId=${payload.challengeId} (TTL: ${payload.expiresInSeconds}s)`,
    );
    return Promise.resolve();
  }
}

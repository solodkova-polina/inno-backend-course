import { ConfirmationMethod } from '../constants/auth.constants';
import { LoginConfirmationMethod } from '../entities/login-challenges.entity';

export interface RbacPort {
  assignDefaultUserRole(userId: string, manager?): Promise<void>;
}

export interface SendConfirmationPayload {
  to: string;
  method: ConfirmationMethod;
  secret: string;
  expiresInSeconds: number;
}

export interface SendLoginChallengePayload {
  to: string;
  challengeId: string;
  method: LoginConfirmationMethod;
  secret: string;
  magicLinkUrl?: string;
  expiresInSeconds: number;
}

export interface MailPort {
  sendRegistrationConfirmation(payload: SendConfirmationPayload): Promise<void>;
  sendLoginChallenge(payload: SendLoginChallengePayload): Promise<void>;
}

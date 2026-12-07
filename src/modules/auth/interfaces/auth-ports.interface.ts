import { ConfirmationMethod } from '../constants/auth.constants';

export interface RbacPort {
  assignDefaultUserRole(userId: string): Promise<void>;
}

export interface SendConfirmationPayload {
  to: string;
  method: ConfirmationMethod;
  secret: string;
  expiresInSeconds: number;
}

export interface MailPort {
  sendRegistrationConfirmation(payload: SendConfirmationPayload): Promise<void>;
}

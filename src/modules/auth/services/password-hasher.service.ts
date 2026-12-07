import { Injectable } from '@nestjs/common';
import * as crypto from 'node:crypto';
import { promisify } from 'node:util';
import { ConfirmationMethod } from '../constants/auth.constants';

const scryptAsync = promisify(crypto.scrypt);

@Injectable()
export class PasswordHasherService {
  private readonly hmacSecret: string;

  constructor() {
    this.hmacSecret =
      process.env.CONFIRMATION_HMAC_SECRET ||
      'change-me-in-production-hmac-key';
  }

  async hashPassword(password: string): Promise<string> {
    const salt = crypto.randomBytes(16).toString('hex');
    const derivedKey = (await scryptAsync(password, salt, 64)) as Buffer;
    return `scrypt$${salt}$${derivedKey.toString('hex')}`;
  }

  computeSecretHmac(rawSecret: string): string {
    return crypto
      .createHmac('sha256', this.hmacSecret)
      .update(rawSecret)
      .digest('hex');
  }

  verifySecretHmac(rawSecret: string, expectedHmacHex: string): boolean {
    const actualHmacHex = this.computeSecretHmac(rawSecret);
    const actualBuf = Buffer.from(actualHmacHex, 'hex');
    const expectedBuf = Buffer.from(expectedHmacHex, 'hex');

    if (actualBuf.length !== expectedBuf.length) {
      return false;
    }

    return crypto.timingSafeEqual(actualBuf, expectedBuf);
  }

  generateConfirmationSecret(method: ConfirmationMethod): {
    rawSecret: string;
    secretHash: string;
  } {
    const rawSecret =
      method === ConfirmationMethod.OTP
        ? crypto.randomInt(0, 1_000_000).toString().padStart(6, '0')
        : crypto.randomBytes(32).toString('base64url');

    const secretHash = this.computeSecretHmac(rawSecret);

    return { rawSecret, secretHash };
  }
}

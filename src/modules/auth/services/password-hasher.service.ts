import * as crypto from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { ConfirmationMethod } from '../constants/auth.constants';
import * as argon2 from 'argon2';

@Injectable()
export class PasswordHasherService {
  private static readonly DUMMY_PASSWORD_HASH =
    '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZTEyMw$RdescudvJCsgt3ub+b+dWRWJTmaaJObG';

  private readonly hmacSecret: string;

  constructor() {
    this.hmacSecret =
      process.env.CONFIRMATION_HMAC_SECRET ||
      'change-me-in-production-hmac-key';
  }

  async hashPassword(password: string): Promise<string> {
    return argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 4,
    });
  }

  async verifyPassword(
    plainPassword: string,
    storedHash: string,
  ): Promise<boolean> {
    try {
      return await argon2.verify(storedHash, plainPassword);
    } catch {
      return false;
    }
  }

  async verifyDummy(plainPassword: string): Promise<void> {
    await this.verifyPassword(
      plainPassword,
      PasswordHasherService.DUMMY_PASSWORD_HASH,
    );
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

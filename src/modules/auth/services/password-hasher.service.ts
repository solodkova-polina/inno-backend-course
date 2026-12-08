import * as crypto from 'node:crypto';
import { promisify } from 'node:util';
import { Injectable } from '@nestjs/common';
import { ConfirmationMethod } from '../constants/auth.constants';

const scryptAsync = promisify(crypto.scrypt);

@Injectable()
export class PasswordHasherService {
  private static readonly DUMMY_PASSWORD_HASH =
    'scrypt$000102030405060708090a0b0c0d0e0f$' + '00'.repeat(64);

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

  async verifyPassword(
    plainPassword: string,
    storedHash: string,
  ): Promise<boolean> {
    const parts = storedHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') {
      return false;
    }

    const [, salt, expectedKeyHex] = parts;
    const expectedKeyBuf = Buffer.from(expectedKeyHex, 'hex');
    if (expectedKeyBuf.length !== 64) {
      return false;
    }

    const derivedKey = (await scryptAsync(plainPassword, salt, 64)) as Buffer;
    return crypto.timingSafeEqual(derivedKey, expectedKeyBuf);
  }

  async verifyDummy(plainPassword: string): Promise<void> {
    try {
      await this.verifyPassword(
        plainPassword,
        PasswordHasherService.DUMMY_PASSWORD_HASH,
      );
    } catch {
      console.log('Ошибка');
    }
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

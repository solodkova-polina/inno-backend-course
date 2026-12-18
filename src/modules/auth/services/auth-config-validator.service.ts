import { Injectable, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@config/config.service';

const FORBIDDEN_SECRET_PATTERNS = [
  'changeme',
  'secret',
  'test',
  'default',
  'password',
  'example',
  '12345678',
  'qwerty',
  'abcdef',
];

@Injectable()
export class AuthConfigValidatorService implements OnModuleInit {
  constructor(private readonly configService: ConfigService) {}

  onModuleInit(): void {
    this.validateAll();
  }

  validateAll(): void {
    const accessSecret = this.validateSecretKey('JWT_ACCESS_SECRET');
    const refreshSecret = this.validateSecretKey('JWT_REFRESH_SECRET');
    const challengeKey = this.validateSecretKey('LOGIN_CHALLENGE_HMAC_KEY');

    if (
      accessSecret === refreshSecret ||
      accessSecret === challengeKey ||
      refreshSecret === challengeKey
    ) {
      throw new Error(
        'Security configuration error: JWT_ACCESS_SECRET, JWT_REFRESH_SECRET, and LOGIN_CHALLENGE_HMAC_KEY must all be distinct.',
      );
    }

    this.validateRequiredNonEmpty('JWT_ISSUER');
    this.validateRequiredNonEmpty('JWT_AUDIENCE');
    this.validateRequiredNonEmpty('FRONTEND_URL');

    const rawMethod = this.getConfigValue('LOGIN_EMAIL_CONFIRMATION_METHOD');
    if (
      rawMethod !== undefined &&
      rawMethod !== '' &&
      rawMethod !== 'otp' &&
      rawMethod !== 'magic_link'
    ) {
      const formatted =
        typeof rawMethod === 'string' ? rawMethod : JSON.stringify(rawMethod);
      throw new Error(
        `Security configuration error: LOGIN_EMAIL_CONFIRMATION_METHOD must be "otp" or "magic_link", got "${formatted}".`,
      );
    }
  }

  private validateSecretKey(key: string): string {
    const value = this.validateRequiredNonEmpty(key);

    if (Buffer.byteLength(value, 'utf8') < 32) {
      throw new Error(
        `Security configuration error: ${key} must be at least 32 bytes long.`,
      );
    }

    const lower = value.toLowerCase();
    for (const pattern of FORBIDDEN_SECRET_PATTERNS) {
      if (lower.includes(pattern)) {
        throw new Error(
          `Security configuration error: ${key} contains forbidden weak/test pattern "${pattern}".`,
        );
      }
    }

    if (new Set(value).size < 8) {
      throw new Error(
        `Security configuration error: ${key} has insufficient character diversity.`,
      );
    }

    return value;
  }

  private validateRequiredNonEmpty(key: string): string {
    const raw = this.getConfigValue(key);
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      throw new Error(
        `Security configuration error: required key ${key} is missing or empty.`,
      );
    }
    return raw.trim();
  }

  private getConfigValue(key: string): unknown {
    const cfg = this.configService as unknown as {
      get?: (k: string) => unknown;
    };
    return typeof cfg?.get === 'function' ? cfg.get(key) : process.env[key];
  }
}

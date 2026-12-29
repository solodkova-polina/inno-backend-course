import * as crypto from 'node:crypto';
import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  UnauthorizedException,
} from '@nestjs/common';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { ConfigService } from '@config/config.service';
import { AuthController } from '../auth.controller';
import { UserStatus } from '../constants/auth.constants';
import {
  LoginChallengeEntity,
  LoginConfirmationMethod,
} from '../entities/login-challenges.entity';
import { RefreshSessionEntity } from '../entities/refresh-sessions.entity';
import { UserEntity } from '../entities/user.entity';
import { AuthenticatedRequest, JwtAuthGuard } from '../guards/jwt-auth.guard';
import { AuthAuditService } from '../services/auth-audit.service';
import { AuthConfigValidatorService } from '../services/auth-config-validator.service';
import { AuthCookieService } from '../services/auth-cookie.service';
import { ConfirmationService } from '../services/confirmation.service';
import { JwtTokenService } from '../services/jwt-token.service';
import { LoginChallengeService } from '../services/login-challenge.service';
import { LoginService } from '../services/login.service';
import { PasswordHasherService } from '../services/password-hasher.service';
import { RegistrationService } from '../services/registration.service';
import { StubMailService } from '../services/stub-mail.service';
import { TokenSessionService } from '../services/token-session.service';

jest.mock('typeorm-transactional', () => ({
  Transactional: () => () => undefined,
  initializeTransactionalContext: jest.fn(),
}));

const VALID_ENV: Record<string, unknown> = {
  FRONTEND_URL: 'https://app.example.com',
  JWT_ISSUER: 'mnt-auth',
  JWT_AUDIENCE: 'mnt-api',
  JWT_ACCESS_SECRET:
    '9f8e7d6c5b4a392817263544536271809a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
  JWT_REFRESH_SECRET:
    '1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe0f',
  LOGIN_CHALLENGE_HMAC_KEY:
    '5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
  JWT_ACCESS_TTL_SECONDS: 900,
  JWT_REFRESH_TTL_SECONDS: 604800,
  LOGIN_EMAIL_CONFIRMATION_ENABLED: false,
  LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp',
  LOGIN_CHALLENGE_TTL_SECONDS: 300,
  LOGIN_CHALLENGE_MAX_ATTEMPTS: 3,
  REFRESH_COOKIE_NAME: '__Host-refresh_token',
  COOKIE_SECURE: true,
};

function createMockConfigService(overrides: Record<string, unknown> = {}): {
  service: ConfigService;
  store: Record<string, unknown>;
} {
  const store: Record<string, unknown> = { ...VALID_ENV, ...overrides };
  const service = {
    get: jest.fn((key: string) => store[key]),
  } as unknown as ConfigService;

  return { service, store };
}

function createInMemoryRepository<T extends { id: string }>() {
  const items = new Map<string, T>();

  const repo = {
    items,
    create: jest.fn(
      (data: Partial<T>) =>
        ({
          id: data.id ?? crypto.randomUUID(),
          createdAt: new Date(),
          ...data,
        }) as unknown as T,
    ),
    save: jest.fn((entity: T): Promise<T> => {
      const id = entity.id ?? crypto.randomUUID();
      const saved = { ...entity, id };
      items.set(id, saved);
      return Promise.resolve(saved);
    }),
    findOne: jest.fn((options: { where?: Partial<T> }) => {
      const where = options?.where ?? {};
      for (const item of items.values()) {
        const matches = Object.entries(where).every(
          ([k, v]) => (item as Record<string, unknown>)[k] === v,
        );
        if (matches) {
          return { ...item };
        }
      }
      return null;
    }),
    update: jest.fn(
      (
        criteria: Record<string, unknown>,
        partial: Partial<T>,
      ): Promise<void> => {
        for (const [id, item] of items.entries()) {
          const matches = Object.entries(criteria).every(([k, v]) => {
            const currentVal = (item as Record<string, unknown>)[k];
            if (v && typeof v === 'object' && '_type' in v) {
              return currentVal === null;
            }
            return currentVal === v;
          });
          if (matches) {
            items.set(id, { ...item, ...partial });
          }
        }
        return Promise.resolve();
      },
    ),
  };

  return repo;
}

describe('Auth Module: Login, 2FA Challenge, Refresh Rotation & Logout', () => {
  describe('AuthConfigValidatorService (Fail-Fast Startup Check)', () => {
    it('passes validation with valid 32+ byte distinct secrets', () => {
      const { service } = createMockConfigService();
      const validator = new AuthConfigValidatorService(service);
      expect(() => validator.onModuleInit()).not.toThrow();
    });

    it('throws when any secret is shorter than 32 bytes', () => {
      const { service } = createMockConfigService({
        JWT_ACCESS_SECRET: 'short_key_less_than_32_bytes',
      });
      const validator = new AuthConfigValidatorService(service);
      expect(() => validator.onModuleInit()).toThrow(/at least 32 bytes/i);
    });

    it('throws when JWT_ACCESS_SECRET equals JWT_REFRESH_SECRET or LOGIN_CHALLENGE_HMAC_KEY', () => {
      const sharedKey =
        '9f8e7d6c5b4a392817263544536271809a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
      const { service } = createMockConfigService({
        JWT_ACCESS_SECRET: sharedKey,
        JWT_REFRESH_SECRET: sharedKey,
      });
      const validator = new AuthConfigValidatorService(service);
      expect(() => validator.onModuleInit()).toThrow(/must all be distinct/i);
    });

    it('throws when secret contains forbidden test/default words', () => {
      const { service } = createMockConfigService({
        LOGIN_CHALLENGE_HMAC_KEY:
          'my_super_secret_key_for_testing_purposes_123456',
      });
      const validator = new AuthConfigValidatorService(service);
      expect(() => validator.onModuleInit()).toThrow(/forbidden weak\/test/i);
    });
  });

  describe('End-to-End Auth Controller & Services Flow', () => {
    let configStore: Record<string, unknown>;
    let configService: ConfigService;
    let userRepo: ReturnType<typeof createInMemoryRepository<UserEntity>>;
    let challengeRepo: ReturnType<
      typeof createInMemoryRepository<LoginChallengeEntity>
    >;
    let sessionRepo: ReturnType<
      typeof createInMemoryRepository<RefreshSessionEntity>
    >;
    let passwordHasher: PasswordHasherService;
    let mailService: StubMailService;
    let jwtTokenService: JwtTokenService;
    let tokenSessionService: TokenSessionService;
    let loginService: LoginService;
    let loginChallengeService: LoginChallengeService;
    let authCookieService: AuthCookieService;
    let jwtAuthGuard: JwtAuthGuard;
    let controller: AuthController;

    let activeUser: UserEntity;
    const rawPassword = 'StrongPassword123';

    beforeEach(async () => {
      const mockCfg = createMockConfigService();
      configService = mockCfg.service;
      configStore = mockCfg.store;

      userRepo = createInMemoryRepository<UserEntity>();
      challengeRepo = createInMemoryRepository<LoginChallengeEntity>();
      sessionRepo = createInMemoryRepository<RefreshSessionEntity>();

      passwordHasher = new PasswordHasherService();
      mailService = new StubMailService();
      const auditService = new AuthAuditService();

      jwtTokenService = new JwtTokenService(configService);
      tokenSessionService = new TokenSessionService(
        sessionRepo as never,
        userRepo as never,
        jwtTokenService,
        configService,
        auditService,
      );
      loginService = new LoginService(
        userRepo as never,
        challengeRepo as never,
        passwordHasher,
        tokenSessionService,
        configService,
        auditService,
        mailService,
      );
      loginChallengeService = new LoginChallengeService(
        challengeRepo as never,
        userRepo as never,
        tokenSessionService,
        configService,
        auditService,
        mailService,
      );
      authCookieService = new AuthCookieService(configService);
      jwtAuthGuard = new JwtAuthGuard(jwtTokenService);

      controller = new AuthController(
        {} as RegistrationService,
        {} as ConfirmationService,
        loginService,
        loginChallengeService,
        tokenSessionService,
        authCookieService,
      );

      const passwordHash = await passwordHasher.hashPassword(rawPassword);
      activeUser = await userRepo.save(
        userRepo.create({
          id: crypto.randomUUID(),
          email: 'user@example.com',
          passwordHash,
          status: UserStatus.ACTIVE,
        }),
      );
    });

    function createMockReply() {
      const cookiesSet: Array<{
        name: string;
        value: string;
        options: Record<string, unknown>;
      }> = [];
      const cookiesCleared: Array<{
        name: string;
        options: Record<string, unknown>;
      }> = [];
      let statusCode = 200;

      const reply = {
        code: jest.fn((code: number) => {
          statusCode = code;
          return reply;
        }),
        setCookie: jest.fn(
          (name: string, value: string, options: Record<string, unknown>) => {
            cookiesSet.push({ name, value, options });
            return reply;
          },
        ),
        clearCookie: jest.fn(
          (name: string, options: Record<string, unknown>) => {
            cookiesCleared.push({ name, options });
            return reply;
          },
        ),
      } as unknown as FastifyReply;

      return {
        reply,
        getStatusCode: () => statusCode,
        cookiesSet,
        cookiesCleared,
      };
    }

    it('1. Direct login (2FA disabled): issues access JWT without roles and sets host-only HttpOnly Secure SameSite=Strict cookie', async () => {
      configStore.LOGIN_EMAIL_CONFIRMATION_ENABLED = false;
      const mockReply = createMockReply();

      const body = await controller.login(
        { email: 'USER@example.com', password: rawPassword },
        '127.0.0.1',
        'Jest-Test-Agent/1.0',
        mockReply.reply,
      );

      expect(mockReply.getStatusCode()).toBe(200);
      expect(body).toHaveProperty('accessToken');
      expect(body).toHaveProperty('expiresIn', 900);

      const accessToken = (body as { accessToken: string }).accessToken;
      const decodedPayload = JSON.parse(
        Buffer.from(accessToken.split('.')[1], 'base64url').toString('utf8'),
      ) as Record<string, unknown>;

      expect(decodedPayload.sub).toBe(activeUser.id);
      expect(decodedPayload.token_use).toBe('access');
      expect(decodedPayload.iss).toBe('mnt-auth');
      expect(decodedPayload.aud).toBe('mnt-api');
      expect(decodedPayload.roles).toBeUndefined();
      expect(decodedPayload.role).toBeUndefined();

      expect(mockReply.cookiesSet).toHaveLength(2);
      const accessCookie = mockReply.cookiesSet.find(
        (c) => c.name === 'access_token',
      )!;
      const refreshCookie = mockReply.cookiesSet.find(
        (c) => c.name === '__Host-refresh_token',
      )!;
      expect(accessCookie.options).toEqual({
        httpOnly: true,
        secure: true,
        sameSite: 'strict',
        path: '/',
        maxAge: 900,
      });
      expect(refreshCookie.options).toEqual({
        httpOnly: true,
        secure: true,
        sameSite: 'strict',
        path: '/auth',
        maxAge: 604800,
      });
      expect(refreshCookie.options.domain).toBeUndefined();
    });

    it('2. Login rejects wrong password, unknown email, and PENDING user', async () => {
      const dummySpy = jest.spyOn(passwordHasher, 'verifyDummy');
      const mockReply = createMockReply();

      await expect(
        controller.login(
          { email: 'unknown@example.com', password: rawPassword },
          '127.0.0.1',
          undefined,
          mockReply.reply,
        ),
      ).rejects.toThrow(UnauthorizedException);
      expect(dummySpy).toHaveBeenCalledTimes(1);

      await expect(
        controller.login(
          { email: 'user@example.com', password: 'WrongPassword123' },
          '127.0.0.1',
          undefined,
          mockReply.reply,
        ),
      ).rejects.toThrow(UnauthorizedException);

      await userRepo.save(
        userRepo.create({
          id: crypto.randomUUID(),
          email: 'pending@example.com',
          passwordHash: activeUser.passwordHash,
          status: UserStatus.PENDING,
        }),
      );

      await expect(
        controller.login(
          { email: 'pending@example.com', password: rawPassword },
          '127.0.0.1',
          undefined,
          mockReply.reply,
        ),
      ).rejects.toThrow(ForbiddenException);
    });

    it('3. 2FA OTP login flow: returns 202, preserves original method even if config changes, and issues tokens on confirm', async () => {
      configStore.LOGIN_EMAIL_CONFIRMATION_ENABLED = true;
      configStore.LOGIN_EMAIL_CONFIRMATION_METHOD = 'otp';

      const loginReply = createMockReply();
      const loginResponse = await controller.login(
        { email: 'user@example.com', password: rawPassword },
        '127.0.0.1',
        'Mozilla/5.0',
        loginReply.reply,
      );

      expect(loginReply.getStatusCode()).toBe(202);
      expect(loginReply.cookiesSet).toHaveLength(0);
      expect(loginResponse).toMatchObject({
        challengeRequired: true,
        method: LoginConfirmationMethod.OTP,
      });

      const challengeId = (loginResponse as { challengeId: string })
        .challengeId;
      expect(mailService.sentMessages).toHaveLength(1);
      const otpCode = mailService.sentMessages[0].secret;
      expect(otpCode).toMatch(/^\d{6}$/);

      configStore.LOGIN_EMAIL_CONFIRMATION_METHOD = 'magic_link';

      const storedChallenge = challengeRepo.items.get(challengeId)!;
      storedChallenge.lastSentAt = new Date(Date.now() - 120_000);
      challengeRepo.items.set(challengeId, storedChallenge);

      const resendResponse = await controller.resendLogin(
        { challengeId },
        '127.0.0.1',
      );
      expect(resendResponse.body.method).toBe(LoginConfirmationMethod.OTP);
      expect(mailService.sentMessages).toHaveLength(2);
      const newOtpCode = mailService.sentMessages[1].secret;
      expect(newOtpCode).toMatch(/^\d{6}$/);

      const confirmReply = createMockReply();
      await controller.confirmLogin(
        { challengeId, code: newOtpCode },
        '127.0.0.1',
        'Mozilla/5.0',
        confirmReply.reply,
      );

      expect(confirmReply.cookiesSet).toHaveLength(2);

      await expect(
        controller.confirmLogin(
          { challengeId, code: newOtpCode },
          '127.0.0.1',
          'Mozilla/5.0',
          confirmReply.reply,
        ),
      ).rejects.toThrow(BadRequestException);
    });

    it('4. 2FA Magic Link flow & max attempts lockout', async () => {
      configStore.LOGIN_EMAIL_CONFIRMATION_ENABLED = true;
      configStore.LOGIN_EMAIL_CONFIRMATION_METHOD = 'magic_link';

      const loginReply = createMockReply();
      const loginRes = (await controller.login(
        { email: 'user@example.com', password: rawPassword },
        '127.0.0.1',
        undefined,
        loginReply.reply,
      )) as { challengeId: string; method: string };

      expect(loginRes.method).toBe(LoginConfirmationMethod.MAGIC_LINK);
      const sent = mailService.sentMessages[0];
      expect(sent.magicLinkUrl).toContain(
        'https://app.example.com/auth/login/confirm',
      );

      for (let i = 0; i < 3; i++) {
        await expect(
          controller.confirmLogin(
            {
              challengeId: loginRes.challengeId,
              token: 'invalid_token_value_123456',
            },
            '127.0.0.1',
            undefined,
            createMockReply().reply,
          ),
        ).rejects.toThrow(UnauthorizedException);
      }

      await expect(
        controller.confirmLogin(
          { challengeId: loginRes.challengeId, token: sent.secret },
          '127.0.0.1',
          undefined,
          createMockReply().reply,
        ),
      ).rejects.toThrow(HttpException);
    });

    it('5. Refresh rotation & Reuse Detection revokes entire session family', async () => {
      configStore.LOGIN_EMAIL_CONFIRMATION_ENABLED = false;
      const loginReply = createMockReply();

      await controller.login(
        { email: 'user@example.com', password: rawPassword },
        '127.0.0.1',
        'Chrome',
        loginReply.reply,
      );

      const initialRefreshToken = loginReply.cookiesSet.find(
        (c) => c.name === '__Host-refresh_token',
      )!.value;

      const refreshReply1 = createMockReply();
      const refreshReq1 = {
        cookies: { '__Host-refresh_token': initialRefreshToken },
      } as unknown as FastifyRequest;

      await controller.refresh(
        refreshReq1,
        '127.0.0.1',
        'Chrome',
        refreshReply1.reply,
      );

      const rotatedRefreshToken = refreshReply1.cookiesSet.find(
        (c) => c.name === '__Host-refresh_token',
      )!.value;
      expect(rotatedRefreshToken).not.toBe(initialRefreshToken);

      const attackerReply = createMockReply();
      const attackerReq = {
        cookies: { '__Host-refresh_token': initialRefreshToken },
      } as unknown as FastifyRequest;

      await expect(
        controller.refresh(
          attackerReq,
          '10.0.0.99',
          'AttackerBot',
          attackerReply.reply,
        ),
      ).rejects.toThrow(UnauthorizedException);

      const victimReply = createMockReply();
      const victimReq = {
        cookies: { '__Host-refresh_token': rotatedRefreshToken },
      } as unknown as FastifyRequest;

      await expect(
        controller.refresh(victimReq, '127.0.0.1', 'Chrome', victimReply.reply),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('6. Idempotent Logout: revokes session when cookie is valid, and always succeeds with cookie clear even without cookie', async () => {
      configStore.LOGIN_EMAIL_CONFIRMATION_ENABLED = false;
      const loginReply = createMockReply();

      await controller.login(
        { email: 'user@example.com', password: rawPassword },
        '127.0.0.1',
        'Safari',
        loginReply.reply,
      );

      const refreshToken = loginReply.cookiesSet[0].value;

      const logoutReply1 = createMockReply();
      await controller.logout(
        {
          cookies: { '__Host-refresh_token': refreshToken },
        } as unknown as FastifyRequest,
        '127.0.0.1',
        logoutReply1.reply,
      );

      expect(logoutReply1.cookiesCleared).toHaveLength(2);
      expect(logoutReply1.cookiesCleared.map((c) => c.name)).toEqual(
        expect.arrayContaining(['access_token', '__Host-refresh_token']),
      );
      await expect(
        controller.refresh(
          {
            cookies: { '__Host-refresh_token': refreshToken },
          } as unknown as FastifyRequest,
          '127.0.0.1',
          'Safari',
          createMockReply().reply,
        ),
      ).rejects.toThrow(UnauthorizedException);

      const logoutReply2 = createMockReply();
      await expect(
        controller.logout(
          {
            cookies: { '__Host-refresh_token': refreshToken },
          } as unknown as FastifyRequest,
          '127.0.0.1',
          logoutReply2.reply,
        ),
      ).resolves.toBeUndefined();
      expect(logoutReply2.cookiesCleared).toHaveLength(2);

      const logoutReply3 = createMockReply();
      await expect(
        controller.logout(
          { cookies: {} } as unknown as FastifyRequest,
          '127.0.0.1',
          logoutReply3.reply,
        ),
      ).resolves.toBeUndefined();
      expect(logoutReply3.cookiesCleared).toHaveLength(2);
    });

    it('7. JwtAuthGuard attaches ONLY userId to request.user and rejects refresh tokens', async () => {
      configStore.LOGIN_EMAIL_CONFIRMATION_ENABLED = false;
      const loginReply = createMockReply();

      await controller.login(
        { email: 'user@example.com', password: rawPassword },
        '127.0.0.1',
        undefined,
        loginReply.reply,
      );

      const refreshToken = loginReply.cookiesSet.find(
        (c) => c.name === '__Host-refresh_token',
      )!.value;

      const accessToken = loginReply.cookiesSet.find(
        (c) => c.name === 'access_token',
      )!.value;

      const validReq = {
        headers: { authorization: `Bearer ${accessToken}` },
      } as unknown as AuthenticatedRequest;

      const canActivate = jwtAuthGuard.canActivate({
        switchToHttp: () => ({ getRequest: () => validReq }),
      } as never);

      expect(canActivate).toBe(true);
      expect(validReq.user).toEqual({ userId: activeUser.id });

      const refreshAsBearerReq = {
        headers: { authorization: `Bearer ${refreshToken}` },
      } as unknown as AuthenticatedRequest;

      expect(() =>
        jwtAuthGuard.canActivate({
          switchToHttp: () => ({ getRequest: () => refreshAsBearerReq }),
        } as never),
      ).toThrow(UnauthorizedException);
    });
  });
});

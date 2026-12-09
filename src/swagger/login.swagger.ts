import { applyDecorators } from '@nestjs/common';
import {
  ApiBody,
  ApiCookieAuth,
  ApiOperation,
  ApiResponse,
} from '@nestjs/swagger';

export function ApiLogin() {
  return applyDecorators(
    ApiOperation({
      summary: 'Вход в систему по email и паролю',
      description:
        'Если 2FA отключена — возвращает 200 OK с accessToken и устанавливает HttpOnly refresh-cookie. ' +
        'Если 2FA включена — возвращает 202 Accepted с challengeId и отправляет OTP или Magic Link на email.',
    }),
    ApiBody({
      schema: {
        type: 'object',
        required: ['email', 'password'],
        properties: {
          email: {
            type: 'string',
            format: 'email',
            example: 'user@example.com',
          },
          password: {
            type: 'string',
            minLength: 8,
            example: 'StrongPassword123',
          },
        },
      },
    }),
    ApiResponse({
      status: 200,
      description:
        'Успешный вход (2FA отключена). Refresh-токен установлен в HttpOnly cookie.',
      headers: {
        'Set-Cookie': {
          description:
            '__Host-refresh_token=<token>; Path=/auth; HttpOnly; Secure; SameSite=Strict',
          schema: { type: 'string' },
        },
      },
      schema: {
        example: {
          accessToken: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
          expiresIn: 900,
        },
      },
    }),
    ApiResponse({
      status: 202,
      description:
        'Требуется подтверждение второго фактора (OTP или Magic Link).',
      schema: {
        example: {
          challengeRequired: true,
          challengeId: '550e8400-e29b-41d4-a716-446655440000',
          method: 'otp',
          expiresInSeconds: 300,
          resendAfterSeconds: 60,
        },
      },
    }),
    ApiResponse({ status: 401, description: 'Неверный email или пароль' }),
    ApiResponse({ status: 403, description: 'Учётная запись не активирована' }),
  );
}

export function ApiConfirmLogin() {
  return applyDecorators(
    ApiOperation({
      summary: 'Подтверждение второго фактора входа (OTP или Magic Link)',
      description:
        'Передайте challengeId и либо 6-значный code (для otp), либо token (для magic_link).',
    }),
    ApiBody({
      schema: {
        oneOf: [
          {
            type: 'object',
            required: ['challengeId', 'code'],
            properties: {
              challengeId: {
                type: 'string',
                format: 'uuid',
                example: '550e8400-e29b-41d4-a716-446655440000',
              },
              code: {
                type: 'string',
                minLength: 6,
                maxLength: 6,
                example: '482910',
              },
            },
          },
          {
            type: 'object',
            required: ['challengeId', 'token'],
            properties: {
              challengeId: {
                type: 'string',
                format: 'uuid',
                example: '550e8400-e29b-41d4-a716-446655440000',
              },
              token: {
                type: 'string',
                example: 'dGhpcy1pcy1hLXNlY3VyZS1tYWdpYy1saW5rLXRva2Vu',
              },
            },
          },
        ],
      },
    }),
    ApiResponse({
      status: 200,
      description:
        'Вход подтверждён. Выдан accessToken, refresh-токен установлен в HttpOnly cookie.',
      headers: {
        'Set-Cookie': {
          description:
            '__Host-refresh_token=<token>; Path=/auth; HttpOnly; Secure; SameSite=Strict',
          schema: { type: 'string' },
        },
      },
      schema: {
        example: {
          accessToken: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
          expiresIn: 900,
        },
      },
    }),
    ApiResponse({
      status: 400,
      description: 'Попытка уже использована или истёк срок действия',
    }),
    ApiResponse({
      status: 401,
      description: 'Неверный код или токен подтверждения',
    }),
    ApiResponse({
      status: 429,
      description: 'Исчерпано максимальное количество попыток',
    }),
  );
}

export function ApiResendLogin() {
  return applyDecorators(
    ApiOperation({
      summary: 'Повторная отправка кода или ссылки подтверждения входа',
    }),
    ApiBody({
      schema: {
        type: 'object',
        required: ['challengeId'],
        properties: {
          challengeId: {
            type: 'string',
            format: 'uuid',
            example: '550e8400-e29b-41d4-a716-446655440000',
          },
        },
      },
    }),
    ApiResponse({
      status: 202,
      description: 'Новый код или ссылка отправлены на email.',
      schema: {
        example: {
          challengeRequired: true,
          challengeId: '550e8400-e29b-41d4-a716-446655440000',
          method: 'otp',
          expiresInSeconds: 300,
          resendAfterSeconds: 60,
        },
      },
    }),
    ApiResponse({
      status: 429,
      description: 'Повторная отправка доступна позже (cooldown не истёк)',
    }),
  );
}

export function ApiRefresh() {
  return applyDecorators(
    ApiCookieAuth('__Host-refresh_token'),
    ApiOperation({
      summary: 'Ротация refresh-токена и выпуск новой пары токенов',
      description:
        'Читает refresh-токен из HttpOnly cookie, отзывает текущую сессию и выдаёт новую пару токенов. ' +
        'При повторном использовании старого токена отзывает всю семью сессий.',
    }),
    ApiResponse({
      status: 200,
      description: 'Новая пара токенов выпущена.',
      headers: {
        'Set-Cookie': {
          description: 'Новый ротированный refresh-токен в HttpOnly cookie',
          schema: { type: 'string' },
        },
      },
      schema: {
        example: {
          accessToken: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
          expiresIn: 900,
        },
      },
    }),
    ApiResponse({
      status: 401,
      description:
        'Отсутствует, истёк, отозван или повторно использован refresh-токен',
    }),
  );
}

export function ApiLogout() {
  return applyDecorators(
    ApiCookieAuth('__Host-refresh_token'),
    ApiOperation({
      summary: 'Выход из системы (идемпотентный)',
      description:
        'Отзывает активную сессию (если cookie валидна) и всегда очищает refresh-cookie.',
    }),
    ApiResponse({
      status: 204,
      description: 'Сессия завершена, refresh-cookie очищена.',
    }),
  );
}

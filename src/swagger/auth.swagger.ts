/* eslint-disable @typescript-eslint/no-unsafe-call */
import { applyDecorators } from '@nestjs/common';
import { ApiBody, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import { AUTH_CONSTANTS } from '../modules/auth/constants/auth.constants';

export const ApiAuthController = () => applyDecorators(ApiTags('Auth'));

export const ApiRegister = () =>
  applyDecorators(
    ApiOperation({
      summary: 'Регистрация нового пользователя по email и паролю',
    }),
    ApiBody({
      description: 'Данные для регистрации нового аккаунта',
      schema: {
        type: 'object',
        required: ['email', 'password'],
        properties: {
          email: {
            type: 'string',
            format: 'email',
            maxLength: 255,
            description:
              'Email пользователя (обрезаются пробелы и приводится к нижнему регистру)',
            example: 'user@example.com',
          },
          password: {
            type: 'string',
            minLength: AUTH_CONSTANTS.MIN_PASSWORD_LENGTH,
            maxLength: AUTH_CONSTANTS.MAX_PASSWORD_LENGTH,
            description: `Пароль (${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH}–${AUTH_CONSTANTS.MAX_PASSWORD_LENGTH} символов, минимум 1 буква любого алфавита и 1 цифра)`,
            example: 'Secret123',
          },
        },
      },
    }),
    ApiResponse({
      status: 201,
      description: 'Аккаунт создан и сразу активен',
      schema: {
        example: {
          id: '550e8400-e29b-41d4-a716-446655440000',
          email: 'user@example.com',
          status: 'active',
        },
      },
    }),
    ApiResponse({
      status: 202,
      description:
        'Аккаунт создан в статусе pending, отправлено письмо подтверждения',
      schema: {
        example: {
          attemptId: '550e8400-e29b-41d4-a716-446655440000',
          email: 'user@example.com',
          status: 'pending',
          expiresInSeconds: 600,
        },
      },
    }),
    ApiResponse({
      status: 400,
      description: 'Ошибка валидации email или пароля',
    }),
    ApiResponse({ status: 409, description: 'Email уже зарегистрирован' }),
    ApiResponse({
      status: 429,
      description: 'Превышен лимит запросов на регистрацию',
    }),
    ApiResponse({
      status: 503,
      description: 'Аккаунт pending сохранён, но письмо не отправлено',
    }),
  );

export const ApiConfirmRegistration = () =>
  applyDecorators(
    ApiOperation({
      summary: 'Подтверждение регистрации по OTP-коду или токену magic link',
    }),
    ApiBody({
      description:
        'Подтверждение одним из двух способов: пара attemptId + code ИЛИ token',
      examples: {
        otp: {
          summary: '1. По 6-значному OTP-коду',
          value: {
            attemptId: '550e8400-e29b-41d4-a716-446655440000',
            code: '123456',
          },
        },
        magicLink: {
          summary: '2. По токену из Magic Link',
          value: {
            token: 'dGhpc2lzYXJhbmRvbTMyYnl0ZXN0b2tlbmV4YW1wbGU',
          },
        },
      },
      schema: {
        oneOf: [
          {
            title: 'OTP Confirmation',
            type: 'object',
            required: ['attemptId', 'code'],
            properties: {
              attemptId: {
                type: 'string',
                format: 'uuid',
                description:
                  'UUID попытки регистрации, полученный при /auth/register',
                example: '550e8400-e29b-41d4-a716-446655440000',
              },
              code: {
                type: 'string',
                pattern: '^\\d{6}$',
                minLength: 6,
                maxLength: 6,
                description: '6-значный цифровой код из письма',
                example: '123456',
              },
            },
          },
          {
            title: 'Magic Link Confirmation',
            type: 'object',
            required: ['token'],
            properties: {
              token: {
                type: 'string',
                minLength: 16,
                maxLength: 256,
                description:
                  'Токен подтверждения из ссылки в письме (16–256 символов)',
                example: 'dGhpc2lzYXJhbmRvbTMyYnl0ZXN0b2tlbmV4YW1wbGU',
              },
            },
          },
        ],
      },
    }),
    ApiResponse({
      status: 200,
      description: 'Email подтверждён, аккаунт переведён в статус active',
      schema: {
        example: {
          id: '550e8400-e29b-41d4-a716-446655440000',
          email: 'user@example.com',
          status: 'active',
        },
      },
    }),
    ApiResponse({
      status: 400,
      description: 'Неверный, просроченный или уже использованный код/токен',
    }),
    ApiResponse({
      status: 429,
      description: 'Исчерпаны 5 попыток ввода OTP-кода',
    }),
  );

export const ApiResendConfirmation = () =>
  applyDecorators(
    ApiOperation({
      summary: 'Повторная отправка кода или ссылки подтверждения',
    }),
    ApiBody({
      description: 'Email аккаунта, ожидающего подтверждения',
      schema: {
        type: 'object',
        required: ['email'],
        properties: {
          email: {
            type: 'string',
            format: 'email',
            maxLength: 255,
            description:
              'Email зарегистрированного неподтверждённого пользователя',
            example: 'user@example.com',
          },
        },
      },
    }),
    ApiResponse({
      status: 202,
      description: 'Новое письмо отправлено, TTL и счётчик попыток сброшены',
      schema: {
        example: {
          attemptId: '550e8400-e29b-41d4-a716-446655440000',
          email: 'user@example.com',
          status: 'pending',
          expiresInSeconds: 600,
        },
      },
    }),
    ApiResponse({
      status: 400,
      description: 'Некорректный email или аккаунт не ожидает подтверждения',
    }),
    ApiResponse({
      status: 429,
      description: 'Повторный запрос раньше чем через 60 секунд',
    }),
    ApiResponse({ status: 503, description: 'Ошибка отправки письма' }),
  );

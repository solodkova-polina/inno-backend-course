import * as Joi from 'joi';
import { AUTH_CONSTANTS } from '../constants/auth.constants';

export interface LoginDto {
  email: string;
  password: string;
}

export interface ConfirmLoginChallengeDto {
  challengeId: string;
  code?: string;
  token?: string;
}

export interface ResendLoginChallengeDto {
  challengeId: string;
}

export const loginSchema = Joi.object<LoginDto>({
  email: Joi.string()
    .trim()
    .lowercase()
    .email({ tlds: { allow: false } })
    .max(255)
    .required()
    .messages({
      'string.base': 'Email должен быть строкой',
      'string.empty': 'Email обязателен',
      'string.email': 'Некорректный формат email',
      'any.required': 'Email обязателен',
    }),

  password: Joi.string()
    .min(1)
    .max(AUTH_CONSTANTS.MAX_PASSWORD_LENGTH)
    .required()
    .messages({
      'string.base': 'Пароль должен быть строкой',
      'string.empty': 'Пароль обязателен',
      'any.required': 'Пароль обязателен',
    }),
}).options({
  abortEarly: false,
  stripUnknown: true,
});

export const confirmLoginChallengeSchema = Joi.object<ConfirmLoginChallengeDto>(
  {
    challengeId: Joi.string().uuid().required().messages({
      'string.guid': 'Некорректный формат challengeId',
      'any.required': 'challengeId обязателен',
    }),
    code: Joi.string().trim().min(4).max(32).optional(),
    token: Joi.string().trim().min(16).max(256).optional(),
  },
)
  .xor('code', 'token')
  .messages({
    'object.xor':
      'Необходимо передать либо code (для OTP), либо token (для magic_link)',
    'object.missing': 'Необходимо передать code или token',
  })
  .options({
    abortEarly: false,
    stripUnknown: true,
  });

export const resendLoginChallengeSchema = Joi.object<ResendLoginChallengeDto>({
  challengeId: Joi.string().uuid().required().messages({
    'string.guid': 'Некорректный формат challengeId',
    'any.required': 'challengeId обязателен',
  }),
}).options({
  abortEarly: false,
  stripUnknown: true,
});

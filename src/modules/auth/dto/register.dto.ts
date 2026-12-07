import * as Joi from 'joi';
import { AUTH_CONSTANTS } from '../constants/auth.constants';

export interface RegisterDto {
  email: string;
  password: string;
}

export const registerSchema = Joi.object<RegisterDto>({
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
    .min(AUTH_CONSTANTS.MIN_PASSWORD_LENGTH)
    .max(AUTH_CONSTANTS.MAX_PASSWORD_LENGTH)
    .pattern(/\p{L}/u, 'letter')
    .pattern(/\p{N}/u, 'digit')
    .required()
    .messages({
      'string.base': 'Пароль должен быть строкой',
      'string.empty': 'Пароль обязателен',
      'string.min': `Пароль должен содержать минимум ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} символов`,
      'string.max': `Пароль не должен превышать ${AUTH_CONSTANTS.MAX_PASSWORD_LENGTH} символов`,
      'string.pattern.name':
        'Пароль должен содержать минимум одну букву любого алфавита и одну цифру',
      'any.required': 'Пароль обязателен',
    }),
}).options({
  abortEarly: false,
  stripUnknown: true,
});

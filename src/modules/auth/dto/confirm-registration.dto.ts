import * as Joi from 'joi';

export type ConfirmRegistrationDto =
  | {
      attemptId: string;
      code: string;
    }
  | {
      token: string;
    };

export interface ResendConfirmationDto {
  email: string;
}

const otpConfirmSchema = Joi.object({
  attemptId: Joi.string().uuid().required().messages({
    'string.guid': 'Некорректный идентификатор попытки',
    'any.required': 'Необходимо указать attemptId',
  }),
  code: Joi.string()
    .pattern(/^\d{6}$/)
    .required()
    .messages({
      'string.pattern.base': 'Код подтверждения должен состоять из 6 цифр',
      'any.required': 'Необходимо указать код подтверждения',
    }),
});

const magicLinkConfirmSchema = Joi.object({
  token: Joi.string().trim().min(16).max(256).required().messages({
    'string.empty': 'Токен подтверждения не может быть пустым',
    'any.required': 'Необходимо указать токен подтверждения',
  }),
});

export const confirmRegistrationSchema = Joi.alternatives()
  .try(otpConfirmSchema, magicLinkConfirmSchema)
  .options({
    abortEarly: false,
    stripUnknown: true,
  });

export const resendConfirmationSchema = Joi.object<ResendConfirmationDto>({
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
}).options({
  abortEarly: false,
  stripUnknown: true,
});

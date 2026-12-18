import { BadRequestException, Injectable, PipeTransform } from '@nestjs/common';
import type { AnySchema } from 'joi';

@Injectable()
export class JoiValidationPipe<T> implements PipeTransform<unknown, T> {
  constructor(private readonly schema: AnySchema<T>) {}

  transform(value: unknown): T {
    const result = this.schema.validate(value ?? {});

    if (result.error) {
      throw new BadRequestException({
        code: 'VALIDATION_ERROR',
        message: 'Ошибка валидации входных данных',
        details: result.error.details.map((d) => ({
          field: d.path.join('.'),
          message: d.message,
        })),
      });
    }

    return result.value;
  }
}

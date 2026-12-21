import { BadRequestException } from '@nestjs/common';

const USER_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;

export function assertValidUserId(userId: string): string {
  if (typeof userId !== 'string' || !USER_ID_REGEX.test(userId)) {
    throw new BadRequestException({
      code: 'INVALID_USER_ID',
      message:
        'userId must be 1 to 128 ASCII characters containing only letters, digits, _ or -',
    });
  }
  return userId;
}

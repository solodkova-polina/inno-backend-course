import { HttpException, HttpStatus, Injectable } from '@nestjs/common';
import { UserReadScope } from './users-audit.service';

export const USER_READ_LIMITS: Record<UserReadScope, number> = {
  self: 120,
  foreign: 60,
};

const WINDOW_MS = 60_000;

@Injectable()
export class UsersRateLimitService {
  private readonly buckets = new Map<string, number[]>();

  consume(actorUserId: string, scope: UserReadScope): void {
    const limit = USER_READ_LIMITS[scope];
    const now = Date.now();
    const cutoff = now - WINDOW_MS;
    const key = `${actorUserId}:${scope}`;

    const timestamps = (this.buckets.get(key) ?? []).filter((t) => t > cutoff);

    if (timestamps.length >= limit) {
      this.buckets.set(key, timestamps);
      throw new HttpException(
        {
          code: 'RATE_LIMIT_EXCEEDED',
          message: `Too many ${scope} user read requests. Limit is ${limit} per minute.`,
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    timestamps.push(now);
    this.buckets.set(key, timestamps);
  }
}

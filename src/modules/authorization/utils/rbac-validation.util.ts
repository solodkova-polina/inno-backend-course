import { BadRequestException } from '@nestjs/common';

export const RBAC_IDENTIFIER_REGEX = /^[a-z][a-z0-9._-]{0,63}$/;

export function normalizeRbacName(value: unknown, field = 'name'): string {
  if (typeof value !== 'string') {
    throw new BadRequestException(`${field} must be a string`);
  }
  const normalized = value.trim().toLowerCase();
  if (!RBAC_IDENTIFIER_REGEX.test(normalized)) {
    throw new BadRequestException(
      `${field} must match ${RBAC_IDENTIFIER_REGEX.source}`,
    );
  }
  return normalized;
}

export function normalizeRbacDescription(
  value: unknown,
): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== 'string') {
    throw new BadRequestException('description must be a string');
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > 500) {
    throw new BadRequestException('description must be at most 500 characters');
  }
  return trimmed;
}

export function normalizeUniqueActions(
  actions: unknown,
  options: { required: boolean },
): string[] {
  if (actions === undefined || actions === null) {
    if (options.required) {
      throw new BadRequestException('actions must be a non-empty array');
    }
    return [];
  }
  if (!Array.isArray(actions)) {
    throw new BadRequestException('actions must be an array');
  }
  if (options.required && actions.length === 0) {
    throw new BadRequestException('actions must not be empty');
  }
  if (actions.length > 64) {
    throw new BadRequestException('actions must contain at most 64 items');
  }

  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of actions) {
    const normalized = normalizeRbacName(item, 'action');
    if (seen.has(normalized)) {
      throw new BadRequestException(`Duplicate action: ${normalized}`);
    }
    seen.add(normalized);
    result.push(normalized);
  }
  return result;
}

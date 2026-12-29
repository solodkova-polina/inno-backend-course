import { Readable } from 'node:stream';

export const PHOTO_STORAGE_PORT_TOKEN = Symbol('PHOTO_STORAGE_PORT_TOKEN');

export type PhotoReadResult =
  | { status: 'found'; stream: Readable }
  | { status: 'not_found' }
  | { status: 'unavailable'; reason?: string };

export type PhotoDeleteResult =
  | { status: 'deleted' }
  | { status: 'not_found' }
  | { status: 'unavailable'; reason?: string };

export interface PhotoStoragePort {
  read(key: string): Promise<PhotoReadResult>;
  delete(key: string): Promise<PhotoDeleteResult>;
}

import { Injectable, Logger } from '@nestjs/common';
import { createReadStream } from 'node:fs';
import { access, unlink } from 'node:fs/promises';
import { constants } from 'node:fs';
import { resolve, sep } from 'node:path';
import { ConfigService } from '@config/config.service';
import {
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStoragePort,
} from '../interfaces/photo-storage-port.interface';

@Injectable()
export class LocalPhotoStorageService implements PhotoStoragePort {
  private readonly logger = new Logger(LocalPhotoStorageService.name);
  private readonly baseDir: string;

  constructor(private readonly configService: ConfigService) {
    const rawDir =
      (this.configService as unknown as { get?: (k: string) => unknown }).get?.(
        'LOCAL_PHOTO_STORAGE_DIR',
      ) ?? process.env.LOCAL_PHOTO_STORAGE_DIR;

    const dir =
      typeof rawDir === 'string' && rawDir.trim().length > 0
        ? rawDir.trim()
        : './storage/photos';

    this.baseDir = resolve(process.cwd(), dir);
  }

  async read(key: string): Promise<PhotoReadResult> {
    const safePath = this.resolveSafePath(key);
    if (!safePath) {
      return { status: 'not_found' };
    }

    try {
      await access(safePath, constants.R_OK);
      const stream = createReadStream(safePath);
      return { status: 'found', stream };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT') {
        return { status: 'not_found' };
      }

      this.logger.error(
        `Local photo storage read error: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
      return { status: 'unavailable', reason: code ?? 'FS_ERROR' };
    }
  }

  async delete(key: string): Promise<PhotoDeleteResult> {
    const safePath = this.resolveSafePath(key);
    if (!safePath) {
      return { status: 'not_found' };
    }

    try {
      await unlink(safePath);
      return { status: 'deleted' };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT') {
        return { status: 'not_found' };
      }

      this.logger.error(
        `Local photo storage delete error: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
      return { status: 'unavailable', reason: code ?? 'FS_ERROR' };
    }
  }

  private resolveSafePath(key: string): string | null {
    if (
      !key ||
      key.includes('\0') ||
      key.includes('..') ||
      key.includes('\\') ||
      key.startsWith('/') ||
      !/^[a-zA-Z0-9._/-]+$/.test(key)
    ) {
      return null;
    }

    const fullPath = resolve(this.baseDir, key);
    if (!fullPath.startsWith(`${this.baseDir}${sep}`)) {
      return null;
    }

    return fullPath;
  }
}

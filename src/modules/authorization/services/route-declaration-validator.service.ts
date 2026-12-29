import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { DiscoveryService, MetadataScanner, Reflector } from '@nestjs/core';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import {
  ALLOW_RECEIPT_KEY,
  IS_PUBLIC_KEY,
  PermissionRequirement,
  REQUIRE_PERMISSION_KEY,
  ReceiptRequirement,
} from '../constants/authorization.constants';

const PERMISSION_NAME_REGEX = /^[a-z][a-z0-9_.-]{1,63}$/;

@Injectable()
export class RouteDeclarationValidatorService implements OnApplicationBootstrap {
  private readonly logger = new Logger(RouteDeclarationValidatorService.name);

  constructor(
    private readonly discoveryService: DiscoveryService,
    private readonly metadataScanner: MetadataScanner,
    private readonly reflector: Reflector,
  ) {}

  onApplicationBootstrap(): void {
    const controllers = this.discoveryService.getControllers();
    const errors: string[] = [];

    for (const wrapper of controllers) {
      const instance: unknown = wrapper.instance;
      const metatype = wrapper.metatype;

      if (typeof instance !== 'object' || instance === null || !metatype) {
        continue;
      }

      const prototype = Object.getPrototypeOf(instance) as object;
      const methodNames = this.metadataScanner.getAllMethodNames(prototype);

      for (const methodName of methodNames) {
        const handler = (instance as Record<string, unknown>)[methodName];
        if (typeof handler !== 'function') continue;

        const hasPath = Reflect.hasMetadata(PATH_METADATA, handler);
        const hasMethod = Reflect.hasMetadata(METHOD_METADATA, handler);
        if (!hasPath || !hasMethod) continue;

        const routeId = `${metatype.name}.${methodName}`;

        const isPublic = this.reflector.getAllAndOverride<boolean>(
          IS_PUBLIC_KEY,
          [handler, metatype],
        );
        const permissionReq = this.reflector.getAllAndOverride<
          PermissionRequirement | undefined
        >(REQUIRE_PERMISSION_KEY, [handler, metatype]);
        const receiptReq = this.reflector.getAllAndOverride<
          ReceiptRequirement | undefined
        >(ALLOW_RECEIPT_KEY, [handler, metatype]);

        if (!isPublic && !permissionReq && !receiptReq) {
          errors.push(
            `${routeId}: missing @Public(), @RequirePermission(), or @AllowReceipt()`,
          );
          continue;
        }

        if (isPublic && (permissionReq || receiptReq)) {
          errors.push(
            `${routeId}: @Public() cannot be combined with @RequirePermission() or @AllowReceipt()`,
          );
          continue;
        }

        if (permissionReq) {
          if (
            !PERMISSION_NAME_REGEX.test(permissionReq.permission) ||
            !PERMISSION_NAME_REGEX.test(permissionReq.action)
          ) {
            errors.push(
              `${routeId}: invalid permission@action format (${permissionReq.permission}@${permissionReq.action})`,
            );
          }
        }
      }
    }

    if (errors.length > 0) {
      for (const err of errors) {
        this.logger.error(`Invalid route authorization metadata -> ${err}`);
      }
      throw new Error(
        `Authorization route validation failed (${errors.length} error(s)). See logs for details.`,
      );
    }

    this.logger.log('All HTTP route authorization declarations are valid.');
  }
}

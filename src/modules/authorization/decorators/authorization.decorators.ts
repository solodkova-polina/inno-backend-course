import { SetMetadata } from '@nestjs/common';
import {
  ALLOW_RECEIPT_KEY,
  IS_PUBLIC_KEY,
  PermissionRequirement,
  REQUIRE_PERMISSION_KEY,
  ReceiptRequirement,
} from '../constants/authorization.constants';

/**
 * Явно помечает маршрут как публичный.
 * Access JWT и RBAC пропускаются.
 */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);

/**
 * Требует от активного пользователя пару permission@action в актуальном снимке RBAC.
 */
export const RequirePermission = (permission: string, action: string) =>
  SetMetadata(REQUIRE_PERMISSION_KEY, {
    permission: permission.trim().toLowerCase(),
    action: action.trim().toLowerCase(),
  } satisfies PermissionRequirement);

/**
 * Разрешает доступ по заголовку-квитанции (например, 'Deletion-Receipt').
 * Если заголовок присутствует — access и RBAC пропускаются.
 * Если заголовка нет — срабатывает рядом объявленный @RequirePermission().
 */
export const AllowReceipt = (headerName: string) =>
  SetMetadata(ALLOW_RECEIPT_KEY, {
    headerName: headerName.trim().toLowerCase(),
  } satisfies ReceiptRequirement);

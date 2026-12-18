import {
  ArgumentsHost,
  BadRequestException,
  Catch,
  ExceptionFilter,
} from '@nestjs/common';
import { FastifyReply, FastifyRequest } from 'fastify';
import { AuthAuditService } from '../services/auth-audit.service';

@Catch(BadRequestException)
export class AuthAuditExceptionFilter implements ExceptionFilter {
  constructor(private readonly auditService: AuthAuditService) {}

  catch(exception: BadRequestException, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const req = ctx.getRequest<FastifyRequest>();
    const reply = ctx.getResponse<FastifyReply>();
    const responseBody = exception.getResponse() as Record<string, unknown>;

    // Логируем только ошибки валидации пайпа (остальные уже залогированы в сервисах)
    if (responseBody?.code === 'VALIDATION_ERROR') {
      const url = req.url;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const rawEmail =
        typeof body.email === 'string'
          ? body.email.trim().toLowerCase()
          : undefined;

      if (url.endsWith('/auth/register')) {
        this.auditService.log({
          event: 'REGISTER_FAILED',
          email: rawEmail,
          reason: 'VALIDATION_ERROR',
          ip: req.ip,
        });
      } else if (url.endsWith('/auth/register/confirm')) {
        this.auditService.log({
          event: 'CONFIRM_FAILED',
          reason: 'VALIDATION_ERROR',
          ip: req.ip,
        });
      } else if (url.endsWith('/auth/register/resend')) {
        this.auditService.log({
          event: 'RESEND_FAILED',
          email: rawEmail,
          reason: 'VALIDATION_ERROR',
          ip: req.ip,
        });
      }
    }

    reply.status(exception.getStatus()).send(responseBody);
  }
}

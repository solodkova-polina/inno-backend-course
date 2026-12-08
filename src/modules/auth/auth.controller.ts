/* eslint-disable @typescript-eslint/no-unsafe-call */
import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Ip,
  Post,
  Res,
  UseFilters,
  UsePipes,
} from '@nestjs/common';
import { RouteConfig } from '@nestjs/platform-fastify';
import type { FastifyReply } from 'fastify';
import {
  ApiAuthController,
  ApiConfirmRegistration,
  ApiRegister,
  ApiResendConfirmation,
} from '../../swagger/auth.swagger';
import type {
  ConfirmRegistrationDto,
  ResendConfirmationDto,
} from './dto/confirm-registration.dto';
import {
  confirmRegistrationSchema,
  resendConfirmationSchema,
} from './dto/confirm-registration.dto';
import * as registerDto from './dto/register.dto';
import { AuthAuditExceptionFilter } from './filtres/auth-audit-exception.filter';
import { JoiValidationPipe } from './pipes/joi-validation.pipe';
import { ConfirmationService } from './services/confirmation.service';
import { RegistrationService } from './services/registration.service';

@ApiAuthController()
@UseFilters(AuthAuditExceptionFilter)
@Controller('auth')
export class AuthController {
  constructor(
    private readonly registrationService: RegistrationService,
    private readonly confirmationService: ConfirmationService,
  ) {}

  @Post('register')
  @ApiRegister()
  @RouteConfig({
    rateLimit: {
      max: Number(process.env.REGISTRATION_RATE_LIMIT_MAX ?? 5),
      timeWindow: Number(
        process.env.REGISTRATION_RATE_LIMIT_WINDOW_MS ?? 60_000,
      ),
    },
  })
  @UsePipes(new JoiValidationPipe(registerDto.registerSchema))
  async register(
    @Body() dto: registerDto.RegisterDto,
    @Ip() ip: string,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const result = await this.registrationService.register(dto, ip);
    reply.code(result.httpStatus);
    return result.body;
  }

  @Post('register/confirm')
  @ApiConfirmRegistration()
  @HttpCode(HttpStatus.OK)
  @UsePipes(new JoiValidationPipe(confirmRegistrationSchema))
  async confirm(@Body() dto: ConfirmRegistrationDto, @Ip() ip: string) {
    return this.confirmationService.confirm(dto, ip);
  }

  @Post('register/resend')
  @ApiResendConfirmation()
  @RouteConfig({
    rateLimit: {
      max: Number(process.env.RESEND_RATE_LIMIT_MAX ?? 3),
      timeWindow: Number(process.env.RESEND_RATE_LIMIT_WINDOW_MS ?? 60_000),
    },
  })
  @HttpCode(HttpStatus.ACCEPTED)
  @UsePipes(new JoiValidationPipe(resendConfirmationSchema))
  async resend(@Body() dto: ResendConfirmationDto, @Ip() ip: string) {
    return this.confirmationService.resend(dto, ip);
  }
}

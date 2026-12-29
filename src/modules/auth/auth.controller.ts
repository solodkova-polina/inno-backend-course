import {
  Body,
  Controller,
  Headers,
  HttpCode,
  HttpStatus,
  Ip,
  Post,
  Req,
  Res,
  UseFilters,
  UsePipes,
} from '@nestjs/common';
import { RouteConfig } from '@nestjs/platform-fastify';
import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  ApiAuthController,
  ApiConfirmRegistration,
  ApiRegister,
  ApiResendConfirmation,
} from '@swagger/auth.swagger';
import {
  ApiConfirmLogin,
  ApiLogout,
  ApiLogin,
  ApiRefresh,
  ApiResendLogin,
} from '@swagger/login.swagger';
import type {
  ConfirmRegistrationDto,
  ResendConfirmationDto,
} from './dto/confirm-registration.dto';
import {
  confirmRegistrationSchema,
  resendConfirmationSchema,
} from './dto/confirm-registration.dto';
import * as loginDto from './dto/login.dto';
import * as registerDto from './dto/register.dto';
import { AuthAuditExceptionFilter } from './filtres/auth-audit-exception.filter';
import { JoiValidationPipe } from './pipes/joi-validation.pipe';
import { AuthCookieService } from './services/auth-cookie.service';
import { ConfirmationService } from './services/confirmation.service';
import { LoginChallengeService } from './services/login-challenge.service';
import { LoginService } from './services/login.service';
import { RegistrationService } from './services/registration.service';
import { TokenSessionService } from './services/token-session.service';
import { Public } from '../authorization/decorators/authorization.decorators';

@ApiAuthController()
@Public()
@UseFilters(AuthAuditExceptionFilter)
@Controller('auth')
export class AuthController {
  constructor(
    private readonly registrationService: RegistrationService,
    private readonly confirmationService: ConfirmationService,
    private readonly loginService: LoginService,
    private readonly loginChallengeService: LoginChallengeService,
    private readonly tokenSessionService: TokenSessionService,
    private readonly authCookieService: AuthCookieService,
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

  @Post('login')
  @ApiLogin()
  @RouteConfig({
    rateLimit: {
      max: Number(process.env.LOGIN_RATE_LIMIT_MAX ?? 10),
      timeWindow: Number(process.env.LOGIN_RATE_LIMIT_WINDOW_MS ?? 60_000),
    },
  })
  @UsePipes(new JoiValidationPipe(loginDto.loginSchema))
  async login(
    @Body() dto: loginDto.LoginDto,
    @Ip() ip: string,
    @Headers('user-agent') userAgent: string | undefined,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const result = await this.loginService.login(dto, ip, userAgent ?? null);

    if (result.httpStatus === 200) {
      this.authCookieService.setAccessCookie(
        reply,
        result.body.accessToken,
        result.body.expiresIn,
      );
      this.authCookieService.setRefreshCookie(
        reply,
        result.refreshToken,
        result.refreshExpiresInSeconds,
      );
    }

    reply.code(result.httpStatus);
    return result.body;
  }

  @Post('login/confirm')
  @ApiConfirmLogin()
  @RouteConfig({
    rateLimit: {
      max: Number(process.env.LOGIN_CONFIRM_RATE_LIMIT_MAX ?? 10),
      timeWindow: Number(
        process.env.LOGIN_CONFIRM_RATE_LIMIT_WINDOW_MS ?? 60_000,
      ),
    },
  })
  @HttpCode(HttpStatus.OK)
  @UsePipes(new JoiValidationPipe(loginDto.confirmLoginChallengeSchema))
  async confirmLogin(
    @Body() dto: loginDto.ConfirmLoginChallengeDto,
    @Ip() ip: string,
    @Headers('user-agent') userAgent: string | undefined,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const secret = (dto.code ?? dto.token)!;
    const result = await this.loginChallengeService.confirm(
      { challengeId: dto.challengeId, secret },
      ip,
      userAgent ?? null,
    );

    this.authCookieService.setAccessCookie(
      reply,
      result.body.accessToken,
      result.body.expiresIn,
    );
    this.authCookieService.setRefreshCookie(
      reply,
      result.refreshToken,
      result.refreshExpiresInSeconds,
    );

    return result.body;
  }

  @Post('login/resend')
  @ApiResendLogin()
  @RouteConfig({
    rateLimit: {
      max: Number(process.env.RESEND_RATE_LIMIT_MAX ?? 3),
      timeWindow: Number(process.env.RESEND_RATE_LIMIT_WINDOW_MS ?? 60_000),
    },
  })
  @HttpCode(HttpStatus.ACCEPTED)
  @UsePipes(new JoiValidationPipe(loginDto.resendLoginChallengeSchema))
  async resendLogin(
    @Body() dto: loginDto.ResendLoginChallengeDto,
    @Ip() ip: string,
  ) {
    return this.loginChallengeService.resend(dto.challengeId, ip);
  }

  @Post('refresh')
  @ApiRefresh()
  @HttpCode(HttpStatus.NO_CONTENT)
  async refresh(
    @Req() request: FastifyRequest,
    @Ip() ip: string,
    @Headers('user-agent') userAgent: string | undefined,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const rawRefreshToken = this.authCookieService.extractRefreshToken(request);

    const tokens = await this.tokenSessionService.rotateSession({
      rawRefreshToken,
      ip,
      userAgent: userAgent ?? null,
    });

    this.authCookieService.setAccessCookie(
      reply,
      tokens.accessToken,
      tokens.accessExpiresInSeconds,
    );
    this.authCookieService.setRefreshCookie(
      reply,
      tokens.refreshToken,
      tokens.refreshExpiresInSeconds,
    );
  }

  @Post('logout')
  @ApiLogout()
  @HttpCode(HttpStatus.NO_CONTENT)
  async logout(
    @Req() request: FastifyRequest,
    @Ip() ip: string,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const rawRefreshToken = this.authCookieService.extractRefreshToken(request);

    await this.tokenSessionService.logout(rawRefreshToken, ip);
    this.authCookieService.clearAccessCookie(reply);
    this.authCookieService.clearRefreshCookie(reply);
  }
}

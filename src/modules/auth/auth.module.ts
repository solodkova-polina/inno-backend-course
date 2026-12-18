import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { ConfigModule } from '@config/config.module';
import { ConfigService } from '@config/config.service';
import { AuthController } from './auth.controller';
import { MAIL_SERVICE_TOKEN } from './constants/auth.constants';
import { ConfirmationAttemptEntity } from './entities/confirmation-attempt.entity';
import { LoginChallengeEntity } from './entities/login-challenges.entity';
import { RefreshSessionEntity } from './entities/refresh-sessions.entity';
import { UserEntity } from './entities/user.entity';
import { AuthAuditExceptionFilter } from './filtres/auth-audit-exception.filter';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { AuthAuditService } from './services/auth-audit.service';
import { AuthConfigValidatorService } from './services/auth-config-validator.service';
import { AuthCookieService } from './services/auth-cookie.service';
import { ConfirmationService } from './services/confirmation.service';
import { JwtTokenService } from './services/jwt-token.service';
import { LoginChallengeService } from './services/login-challenge.service';
import { LoginService } from './services/login.service';
import { PasswordHasherService } from './services/password-hasher.service';
import { RegistrationService } from './services/registration.service';
import { SmtpMailService } from './services/smtp-mail.service';
import { StubMailService } from './services/stub-mail.service';
import { TokenSessionService } from './services/token-session.service';

@Module({
  imports: [
    ConfigModule,
    TypeOrmModule.forFeature([
      UserEntity,
      ConfirmationAttemptEntity,
      LoginChallengeEntity,
      RefreshSessionEntity,
    ]),
  ],
  controllers: [AuthController],
  providers: [
    AuthConfigValidatorService,
    PasswordHasherService,
    RegistrationService,
    ConfirmationService,
    JwtTokenService,
    TokenSessionService,
    LoginService,
    LoginChallengeService,
    AuthCookieService,
    JwtAuthGuard,
    AuthAuditService,
    AuthAuditExceptionFilter,
    {
      provide: MAIL_SERVICE_TOKEN,
      inject: [ConfigService],
      useFactory: (configService: ConfigService) => {
        const smtpHost = configService.get('SMTP_HOST');
        return smtpHost
          ? new SmtpMailService(configService)
          : new StubMailService();
      },
    },
  ],
  exports: [
    RegistrationService,
    ConfirmationService,
    LoginService,
    LoginChallengeService,
    TokenSessionService,
    JwtTokenService,
    JwtAuthGuard,
    TypeOrmModule,
  ],
})
export class AuthModule {}

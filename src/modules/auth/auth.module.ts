import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { ConfigModule } from '@config/config.module';
import { AuthController } from './auth.controller';
import { MAIL_SERVICE_TOKEN } from './constants/auth.constants';
import { ConfirmationAttemptEntity } from './entities/confirmation-attempt.entity';
import { UserEntity } from './entities/user.entity';
import { ConfirmationService } from './services/confirmation.service';
import { PasswordHasherService } from './services/password-hasher.service';
import { RegistrationService } from './services/registration.service';
import { StubMailService } from './services/stub-mail.service';
import { AuthAuditExceptionFilter } from './filtres/auth-audit-exception.filter';
import { AuthAuditService } from './services/auth-audit.service';

@Module({
  imports: [
    ConfigModule,
    TypeOrmModule.forFeature([UserEntity, ConfirmationAttemptEntity]),
  ],
  controllers: [AuthController],
  providers: [
    PasswordHasherService,
    RegistrationService,
    ConfirmationService,
    AuthAuditService,
    AuthAuditExceptionFilter,
    {
      provide: MAIL_SERVICE_TOKEN,
      useClass: StubMailService,
    },
  ],
  exports: [RegistrationService, ConfirmationService, TypeOrmModule],
})
export class AuthModule {}

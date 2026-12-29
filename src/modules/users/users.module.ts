import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { UserEntity } from '../auth/entities/user.entity';
import { UsersController } from './controllers/users.controller';
import { PHOTO_STORAGE_PORT_TOKEN } from './interfaces/photo-storage-port.interface';
import { LocalPhotoStorageService } from './services/local-photo-storage.service';
import { UsersAuditService } from './services/users-audit.service';
import { UsersRateLimitService } from './services/users-rate-limit.service';
import { UsersService } from './services/users.service';

@Module({
  imports: [TypeOrmModule.forFeature([UserEntity])],
  controllers: [UsersController],
  providers: [
    UsersService,
    UsersAuditService,
    UsersRateLimitService,
    LocalPhotoStorageService,
    {
      provide: PHOTO_STORAGE_PORT_TOKEN,
      useExisting: LocalPhotoStorageService,
    },
  ],
  exports: [UsersService, PHOTO_STORAGE_PORT_TOKEN],
})
export class UsersModule {}

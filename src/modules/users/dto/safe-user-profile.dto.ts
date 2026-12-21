import { ApiProperty } from '@nestjs/swagger';
import { UserStatus } from '../../auth/constants/auth.constants';

export class SafeUserProfileDto {
  @ApiProperty({ example: '550e8400-e29b-41d4-a716-446655440000' })
  id!: string;

  @ApiProperty({ example: 'alice@example.com' })
  email!: string;

  @ApiProperty({ type: String, nullable: true, example: 'Alice' })
  displayName!: string | null;

  @ApiProperty({
    type: String,
    nullable: true,
    example:
      'https://api.example.com/users/550e8400-e29b-41d4-a716-446655440000/photo',
  })
  photoUrl!: string | null;

  @ApiProperty({ enum: UserStatus, example: UserStatus.ACTIVE })
  status!: UserStatus;

  @ApiProperty({ example: '2026-01-01T00:00:00.000Z' })
  createdAt!: string;

  @ApiProperty({ example: '2026-01-01T00:00:00.000Z' })
  updatedAt!: string;
}

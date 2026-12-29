import { UserStatus } from '../../auth/constants/auth.constants';

export interface SafeUserProfile {
  id: string;
  email: string;
  displayName: string | null;
  photoUrl: string | null;
  status: UserStatus;
  createdAt: string;
  updatedAt: string;
}

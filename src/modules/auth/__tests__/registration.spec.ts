import { registerSchema, type RegisterDto } from '../dto/register.dto';
import { PasswordHasherService } from '../services/password-hasher.service';

describe('Registration Validation & Crypto', () => {
  const hasher = new PasswordHasherService();

  it('normalizes email (trim + lowercase) and preserves +tag', () => {
    const result = registerSchema.validate({
      email: '  User+Tag@Example.COM  ',
      password: '  пароль123  ',
    });
    const value = result.value as RegisterDto;

    expect(result.error).toBeUndefined();
    expect(value.email).toBe('user+tag@example.com');
    expect(value.password).toBe('  пароль123  ');
  });

  it('rejects password exceeding max length without silent truncation', () => {
    const tooLongPassword = 'a1'.repeat(70);
    const { error } = registerSchema.validate({
      email: 'test@example.com',
      password: tooLongPassword,
    });

    expect(error).toBeDefined();
  });

  it('accepts unicode letters and digits in password', () => {
    const { error } = registerSchema.validate({
      email: 'test@example.com',
      password: 'пароль12',
    });

    expect(error).toBeUndefined();
  });

  it('generates salted non-reversible password hash', async () => {
    const hash1 = await hasher.hashPassword('Secret123');
    const hash2 = await hasher.hashPassword('Secret123');

    expect(hash1).not.toContain('Secret123');
    expect(hash1).not.toBe(hash2);
  });
});

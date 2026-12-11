import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { authenticator } from 'otplib';

const ISSUER = 'MPMS';

function encryptionKey(): Buffer {
  const secret = process.env.APP_SECRET_KEY;
  if (!secret || secret.trim().length < 32) {
    throw new Error('APP_SECRET_KEY phải được cấu hình với ít nhất 32 ký tự để bật xác thực 2 lớp.');
  }
  return createHash('sha256').update(secret).digest();
}

export function newTotpSecret(): string {
  return authenticator.generateSecret();
}

export function createTotpUri(secret: string, accountName: string): string {
  return authenticator.keyuri(accountName, ISSUER, secret);
}

export function verifyTotpCode(code: string, secret: string): boolean {
  return /^\d{6}$/.test(code) && authenticator.check(code, secret);
}

export function encryptTotpSecret(secret: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), encrypted].map((part) => part.toString('base64url')).join('.');
}

export function decryptTotpSecret(encryptedSecret: string): string {
  const [encodedIv, encodedTag, encodedData] = encryptedSecret.split('.');
  if (!encodedIv || !encodedTag || !encodedData) throw new Error('Khóa 2FA được lưu không hợp lệ.');
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(encodedIv, 'base64url'));
  decipher.setAuthTag(Buffer.from(encodedTag, 'base64url'));
  return Buffer.concat([
    decipher.update(Buffer.from(encodedData, 'base64url')),
    decipher.final(),
  ]).toString('utf8');
}

export function createRecoveryCode(): string {
  const raw = randomBytes(8).toString('hex').toUpperCase();
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12)}`;
}

export function hashRecoveryCode(code: string): string {
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update(`${salt}:${code.replaceAll('-', '').toUpperCase()}`).digest('hex');
  return `${salt}:${hash}`;
}

export function recoveryCodeMatches(code: string, storedHash: string): boolean {
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;
  const actual = createHash('sha256')
    .update(`${salt}:${code.replaceAll('-', '').toUpperCase()}`)
    .digest();
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

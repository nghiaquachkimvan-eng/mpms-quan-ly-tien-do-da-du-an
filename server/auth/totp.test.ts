import test from 'node:test';
import assert from 'node:assert/strict';
import { authenticator } from 'otplib';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  hashRecoveryCode,
  recoveryCodeMatches,
  verifyTotpCode,
} from './totp.ts';

test('TOTP accepts current RFC-compatible six-digit authenticator codes', () => {
  const secret = authenticator.generateSecret();
  const code = authenticator.generate(secret);
  assert.equal(verifyTotpCode(code, secret), true);
  assert.equal(verifyTotpCode('12345', secret), false);
  assert.equal(verifyTotpCode('abcdef', secret), false);
});

test('TOTP secrets are encrypted with AES-GCM and require the application key', () => {
  const previous = process.env.APP_SECRET_KEY;
  process.env.APP_SECRET_KEY = 'test-application-secret-key-32-chars';
  try {
    const secret = authenticator.generateSecret();
    const encrypted = encryptTotpSecret(secret);
    assert.equal(encrypted.includes(secret), false);
    assert.equal(decryptTotpSecret(encrypted), secret);
  } finally {
    if (previous === undefined) delete process.env.APP_SECRET_KEY;
    else process.env.APP_SECRET_KEY = previous;
  }
});

test('recovery codes are checked against salted hashes', () => {
  const recoveryCode = 'a1b2-c3d4-e5f6-7890';
  const hash = hashRecoveryCode(recoveryCode);
  assert.notEqual(hash, recoveryCode);
  assert.equal(recoveryCodeMatches(recoveryCode, hash), true);
  assert.equal(recoveryCodeMatches('0000-0000-0000-0000', hash), false);
});
